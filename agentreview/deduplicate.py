"""Cross-tool finding deduplication.

Built-in agents and Semgrep can both flag the same underlying issue (e.g., SQL injection)
but with different rule IDs. This module merges such duplicates into a single finding
while preserving all detection sources.

Deduplication rules:
- Only merge findings from DIFFERENT agents (not same agent twice)
- Only merge when CWEs match exactly (no category fallback)
- Only merge when line ranges overlap (same line or multi-line overlap)
- If both findings have reliable columns, their column ranges must overlap
- If exactly one has reliable columns: merge only when cardinality is 1:1 (unambiguous)
- If neither has reliable columns: never merge on line number alone
- Quality findings never merge with Security or Bug findings
- Unmapped/missing CWE values never match
"""

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Optional

from .models import Finding


# Map built-in rule IDs to their primary CWE
RULE_CWE = {
    "SEC001": "CWE-798",   # hardcoded credentials
    "SEC002": "CWE-95",    # eval/exec
    "SEC003": "CWE-78",    # shell injection
    "SEC004": "CWE-89",    # SQL injection
    "SEC005": "CWE-502",   # unsafe deserialization
    "SEC006": "CWE-327",   # weak hash
    "SEC007": "CWE-295",   # TLS verify disabled
    "SEC008": "CWE-489",   # debug mode
    "SEC010": "CWE-79",    # XSS sinks
    "SEC011": "CWE-338",   # predictable random
    "SEC012": "CWE-319",   # cleartext HTTP
    "SEC013": "CWE-614",   # cookie flags
    "BUG001": "CWE-1188",  # mutable default
    "BUG002": "CWE-396",   # bare except
    "BUG003": "CWE-390",   # swallowed exception
    "BUG004": "CWE-697",   # is with literal
    "BUG005": "CWE-697",   # == None
    "BUG006": "CWE-772",   # open without with
    "BUG007": "CWE-561",   # unreachable code
    "BUG008": "CWE-369",   # division by zero
    "BUG009": "CWE-1079",  # syntax error
}


# Common Semgrep rule suffixes -> CWE mapping
# Semgrep rule IDs are like "python.lang.security.sql.execute-format-string" -> "execute-format-string"
SEMGREP_RULE_CWE = {
    # SQL injection
    "sql-injection": "CWE-89",
    "execute-format-string": "CWE-89",
    "execute-percent-format": "CWE-89",
    "execute-fstring": "CWE-89",
    "avoid-pyyaml-load": "CWE-502",
    "pickle-loads": "CWE-502",
    "deserialization": "CWE-502",
    # Shell injection
    "shell-injection": "CWE-78",
    "subprocess-shell-true": "CWE-78",
    "os-system": "CWE-78",
    "os-popen": "CWE-78",
    # Code injection
    "eval": "CWE-95",
    "exec": "CWE-95",
    # Weak crypto
    "md5": "CWE-327",
    "sha1": "CWE-327",
    "weak-crypto": "CWE-327",
    # TLS
    "verify-false": "CWE-295",
    "ssl-verify-false": "CWE-295",
    # Debug
    "debug-true": "CWE-489",
    "flask-debug": "CWE-489",
    # Hardcoded secrets
    "hardcoded-secret": "CWE-798",
    "hardcoded-password": "CWE-798",
    "hardcoded-api-key": "CWE-798",
    # XSS
    "xss": "CWE-79",
    "innerhtml": "CWE-79",
    "document-write": "CWE-79",
    # Insecure random
    "insecure-random": "CWE-338",
    "random-choice": "CWE-338",
    # Cleartext HTTP
    "cleartext-http": "CWE-319",
    "http-instead-of-https": "CWE-319",
    # Cookie flags
    "cookie-secure": "CWE-614",
    "cookie-httponly": "CWE-1004",
    # Mutable default
    "mutable-default": "CWE-1188",
    # Bare except
    "bare-except": "CWE-396",
    # Is literal
    "is-literal": "CWE-697",
    # == None
    "eq-none": "CWE-697",
}


# Agent category for isolation
AGENT_CATEGORY = {
    "security": "security",
    "semgrep": "security",
    "bug": "bug",
    "style": "style",
    "quality": "quality",
}


def _agent_category(agent: str) -> str:
    """Get the category of an agent for merge isolation."""
    return AGENT_CATEGORY.get(agent, "other")


def _semgrep_rule_cwe(rule_id: str) -> str:
    """Extract CWE from a Semgrep rule ID like 'SEMGREP:avoid-pyyaml-load'."""
    if not rule_id.startswith("SEMGREP:"):
        return ""
    suffix = rule_id.split(":", 1)[1].lower()
    # Try exact match first
    if suffix in SEMGREP_RULE_CWE:
        return SEMGREP_RULE_CWE[suffix]
    # Try partial match on known patterns
    for pattern, cwe in SEMGREP_RULE_CWE.items():
        if pattern in suffix:
            return cwe
    return ""


def _finding_cwe(finding: Finding) -> str:
    """Get the CWE for a finding, from its cwe field or rule mapping.

    Returns empty string if no CWE can be determined (never falls back to category).
    """
    if finding.cwe:
        return finding.cwe.upper()
    if finding.rule.startswith("SEMGREP:"):
        return _semgrep_rule_cwe(finding.rule)
    return RULE_CWE.get(finding.rule, "")


def _normalize_snippet(snippet: str) -> str:
    """Normalize a code snippet for comparison."""
    # Remove extra whitespace, comments, and normalize quotes
    snippet = re.sub(r"\s+", " ", snippet.strip())
    snippet = re.sub(r"#.*$", "", snippet)  # Remove Python comments
    snippet = re.sub(r"//.*$", "", snippet)  # Remove JS comments
    return snippet.lower()


def _snippet_similarity(a: str, b: str) -> float:
    """Simple token overlap similarity between two snippets (0.0 to 1.0)."""
    if not a or not b:
        return 0.0
    a_tokens = set(_normalize_snippet(a).split())
    b_tokens = set(_normalize_snippet(b).split())
    if not a_tokens or not b_tokens:
        return 0.0
    intersection = a_tokens & b_tokens
    union = a_tokens | b_tokens
    return len(intersection) / len(union)


def _lines_overlap(f1: Finding, f2: Finding) -> bool:
    """Check if two findings have overlapping line ranges."""
    start1 = f1.line
    end1 = f1.end_line if f1.end_line > f1.line else f1.line
    start2 = f2.line
    end2 = f2.end_line if f2.end_line > f2.line else f2.line
    # Ranges overlap if they share at least one line
    return not (end1 < start2 or end2 < start1)


def _has_reliable_columns(f: Finding) -> bool:
    """A finding has reliable column info if col > 0 and end_col >= col."""
    col = getattr(f, "col", 0)
    end_col = getattr(f, "end_col", 0)
    return col > 0 and end_col >= col


def _col_ranges_overlap(f1: Finding, f2: Finding) -> bool:
    """Check if two findings on the same line have overlapping column ranges.

    Returns True if the column ranges [col, end_col] overlap.
    Requires BOTH findings to have reliable column info.
    If either lacks reliable columns, returns False (cannot safely match).
    """
    if not (_has_reliable_columns(f1) and _has_reliable_columns(f2)):
        return False

    col1 = f1.col
    end_col1 = f1.end_col
    col2 = f2.col
    end_col2 = f2.end_col

    # Check range overlap: [col1, end_col1] overlaps [col2, end_col2]
    return not (end_col1 < col2 or end_col2 < col1)


def _snippet_contains(broad: str, specific: str) -> bool:
    """Check if the specific snippet is meaningfully contained in the broad snippet."""
    if not broad or not specific:
        return False
    broad_norm = _normalize_snippet(broad)
    specific_norm = _normalize_snippet(specific)
    # Specific must be a substantial part of broad (at least 30% of tokens)
    specific_tokens = set(specific_norm.split())
    broad_tokens = set(broad_norm.split())
    if not specific_tokens or not broad_tokens:
        return False
    overlap = len(specific_tokens & broad_tokens)
    return overlap / len(specific_tokens) >= 0.3


def _canonical_key(f: Finding) -> tuple:
    """Canonical sort key for deterministic ordering."""
    return (
        f.line,
        f.end_line if f.end_line > f.line else f.line,
        getattr(f, "col", 0),
        getattr(f, "end_col", 0),
        _finding_cwe(f) or "ZZZ",
        f.agent,
        f.rule,
    )


def _can_merge(f1: Finding, f2: Finding) -> bool:
    """Check if two findings can potentially be merged (pre-cardinality check)."""
    # Different agents required
    if f1.agent == f2.agent:
        return False
    # Same category isolation: quality never merges with security/bug
    cat1 = _agent_category(f1.agent)
    cat2 = _agent_category(f2.agent)
    if cat1 != cat2:
        return False
    # Line overlap required
    if not _lines_overlap(f1, f2):
        return False

    f1_reliable = _has_reliable_columns(f1)
    f2_reliable = _has_reliable_columns(f2)

    if f1_reliable and f2_reliable:
        # Both reliable: require column range overlap
        if f1.line == f2.line and not _col_ranges_overlap(f1, f2):
            return False
        return True

    if f1_reliable != f2_reliable:
        # One reliable, one broad: allow edge, but cardinality will be checked later
        broad = f1 if not f1_reliable else f2
        specific = f2 if f2_reliable else f1
        return _snippet_contains(broad.snippet, specific.snippet)

    # Neither reliable: no edge
    return False


def _build_bipartite_edges(group: list, left_agent: str, right_agent: str) -> dict:
    """Build bipartite adjacency list for two agents within a CWE group.

    Returns dict mapping left_idx -> list of right_idx where edge exists.
    """
    left_findings = [f for f in group if f.agent == left_agent]
    right_findings = [f for f in group if f.agent == right_agent]

    edges = defaultdict(list)

    # For cardinality check: count how many specific candidates each broad finding has
    broad_to_specific = defaultdict(list)
    specific_to_broad = defaultdict(list)

    for li, lf in enumerate(left_findings):
        for ri, rf in enumerate(right_findings):
            if _can_merge(lf, rf):
                lf_reliable = _has_reliable_columns(lf)
                rf_reliable = _has_reliable_columns(rf)

                if lf_reliable and rf_reliable:
                    # Both reliable: direct edge
                    edges[li].append(ri)
                elif lf_reliable != rf_reliable:
                    # One reliable, one broad: record for cardinality check
                    if not lf_reliable:
                        broad_to_specific[li].append(ri)
                        specific_to_broad[ri].append(li)
                    else:
                        broad_to_specific[ri].append(li)
                        specific_to_broad[li].append(ri)
                # Neither reliable: no edge

    # Add broad-specific edges only if cardinality is exactly 1:1
    for bi, specific_list in broad_to_specific.items():
        if len(specific_list) == 1:
            si = specific_list[0]
            # Check reverse cardinality too
            if len(specific_to_broad.get(si, [])) == 1:
                edges[bi].append(si)

    return edges


def _hopcroft_karp(edges: dict, n_left: int, n_right: int) -> dict:
    """Hopcroft-Karp maximum bipartite matching.

    Returns dict mapping left_idx -> matched right_idx (or -1 if unmatched).
    """
    # Pair arrays
    pair_u = [-1] * n_left
    pair_v = [-1] * n_right
    dist = [0] * n_left

    INF = 10**9

    def bfs():
        q = deque()
        for u in range(n_left):
            if pair_u[u] == -1:
                dist[u] = 0
                q.append(u)
            else:
                dist[u] = INF
        found = False
        while q:
            u = q.popleft()
            for v in edges.get(u, []):
                pu = pair_v[v]
                if pu != -1 and dist[pu] == INF:
                    dist[pu] = dist[u] + 1
                    q.append(pu)
                elif pu == -1:
                    found = True
        return found

    def dfs(u):
        for v in edges.get(u, []):
            pu = pair_v[v]
            if pu == -1 or (dist[pu] == dist[u] + 1 and dfs(pu)):
                pair_u[u] = v
                pair_v[v] = u
                return True
        dist[u] = INF
        return False

    while bfs():
        for u in range(n_left):
            if pair_u[u] == -1:
                dfs(u)

    return pair_u


@dataclass
class DedupeResult:
    """Result of cross-tool deduplication."""
    findings: list  # Deduplicated findings
    merged_count: int  # How many findings were merged


def cross_tool_deduplicate(findings: list, ctx_code: str = "", ctx_lines: Optional[list] = None) -> DedupeResult:
    """Merge findings from different tools that represent the same vulnerability.

    Two findings are considered duplicates if:
    1. They come from DIFFERENT agents
    2. They have the SAME CWE (exact match, no category fallback)
    3. Their line ranges OVERLAP (same line or multi-line overlap)
    4. If both have reliable columns: their column ranges overlap
       If exactly one has reliable columns: merge only when cardinality is 1:1
       If neither has reliable columns: never merge

    The merged finding preserves:
    - The highest severity
    - All detection sources (agents)
    - The most detailed explanation
    - The original CWE from either finding
    """
    if len(findings) <= 1:
        return DedupeResult(findings=findings, merged_count=0)

    # Sort for deterministic ordering
    findings = sorted(findings, key=_canonical_key)

    # Group by CWE - only exact CWE matches, no category fallback
    by_cwe = defaultdict(list)
    for f in findings:
        cwe = _finding_cwe(f)
        if not cwe:
            # Findings without a CWE are never cross-merged
            continue
        by_cwe[cwe].append(f)

    merged = []
    merged_count = 0

    for cwe, group in by_cwe.items():
        if len(group) == 1:
            merged.append(group[0])
            continue

        # Separate findings by agent
        by_agent = defaultdict(list)
        for f in group:
            by_agent[f.agent].append(f)

        # Only cross-merge between different agents of SAME category
        agent_list = list(by_agent.keys())
        if len(agent_list) == 1:
            merged.extend(group)
            continue

        # Filter to only mergeable categories
        mergeable_agents = [a for a in agent_list if _agent_category(a) == _agent_category(agent_list[0])]
        if len(mergeable_agents) <= 1:
            # Other agents in different categories: keep them separate
            for a in agent_list:
                merged.extend(by_agent[a])
            continue

        # For each pair of agents in same category, do maximum bipartite matching
        used = set()
        all_in_group = list(group)

        # Build match groups by finding connected components in the matching graph
        match_groups = []

        for i, agent_a in enumerate(mergeable_agents):
            for agent_b in mergeable_agents[i+1:]:
                edges = _build_bipartite_edges(group, agent_a, agent_b)
                left_findings = [f for f in group if f.agent == agent_a]
                right_findings = [f for f in group if f.agent == agent_b]

                if not edges:
                    continue

                matching = _hopcroft_karp(edges, len(left_findings), len(right_findings))

                # Build match groups from matching
                for li, ri in enumerate(matching):
                    if ri == -1:
                        continue
                    lf = left_findings[li]
                    rf = right_findings[ri]
                    if id(lf) in used or id(rf) in used:
                        continue

                    # Find or create match group containing these two
                    mg = None
                    for g in match_groups:
                        if id(lf) in {id(f) for f in g} or id(rf) in {id(f) for f in g}:
                            mg = g
                            break

                    if mg is None:
                        mg = [lf, rf]
                        match_groups.append(mg)
                    else:
                        if id(lf) not in {id(f) for f in mg}:
                            mg.append(lf)
                        if id(rf) not in {id(f) for f in mg}:
                            mg.append(rf)

                    used.add(id(lf))
                    used.add(id(rf))

        # Add unmatched findings as singletons
        for f in all_in_group:
            if id(f) not in used:
                match_groups.append([f])

        # Merge each group
        for match_group in match_groups:
            if len(match_group) == 1:
                merged.append(match_group[0])
            else:
                merged_finding = _merge_findings(match_group)
                merged.append(merged_finding)
                merged_count += len(match_group) - 1

    # Add back findings that had no CWE (never merged)
    for f in findings:
        if not _finding_cwe(f):
            merged.append(f)

    return DedupeResult(findings=merged, merged_count=merged_count)


def _agent_priority(agent: str) -> int:
    """Priority for primary agent selection (lower = preferred).
    Built-in agents preferred over external ones for stable output.
    """
    if agent in ("security", "bug", "style"):
        return 0
    if agent == "semgrep":
        return 1
    return 2


def _merge_findings(findings: list) -> Finding:
    """Merge multiple findings into one, preserving all metadata."""
    # Pick the finding with highest severity as base
    severity_order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    # Tiebreaker: prefer built-in agents (security, bug, style) over semgrep
    base = max(findings, key=lambda f: (
        severity_order.get(f.severity, 0),
        -_agent_priority(f.agent)
    ))

    # Collect all agents
    all_agents = sorted({f.agent for f in findings})

    # Pick the most detailed explanation
    best_why = max((f.why for f in findings if f.why), key=len, default="")
    best_detail = max((f.detail for f in findings if f.detail), key=len, default="")

    # For suggestion: prefer Semgrep's concrete fix over generic knowledge base fix
    semgrep_fixes = [f.suggestion for f in findings if f.rule.startswith("SEMGREP:") and f.suggestion]
    if semgrep_fixes:
        best_suggestion = max(semgrep_fixes, key=len)
    else:
        best_suggestion = max((f.suggestion for f in findings if f.suggestion), key=len, default="")

    # Pick non-empty CWE (prefer explicit CWE on finding)
    cwe = next((f.cwe for f in findings if f.cwe), "")

    # Use the earliest line and widest range
    min_line = min(f.line for f in findings)
    max_end = max(f.end_line if f.end_line > f.line else f.line for f in findings)

    # For column: prefer reliable column (more specific). If multiple, use min.
    reliable_cols = [f.col for f in findings if _has_reliable_columns(f)]
    best_col = min(reliable_cols) if reliable_cols else 0

    # For end_col: prefer reliable, use max for widest range
    reliable_end_cols = [f.end_col for f in findings if _has_reliable_columns(f)]
    best_end_col = max(reliable_end_cols) if reliable_end_cols else best_col

    # Merge corroborated_by: list OTHER agents that detected this
    all_corroborated = set()
    for f in findings:
        all_corroborated.update(f.corroborated_by)
    # Only other agents corroborate, not the primary agent itself
    all_corroborated.update(a for a in all_agents if a != base.agent)

    # Create merged finding with confidence boosted exactly once (+0.05 per additional source)
    base_confidence = max(f.confidence for f in findings)
    merged_confidence = round(min(0.99, base_confidence + 0.05 * (len(findings) - 1)), 2)

    merged = Finding(
        agent=base.agent,  # Primary agent (highest severity)
        rule=base.rule,    # Primary rule
        severity=base.severity,
        line=min_line,
        col=best_col,
        end_line=max_end if max_end > min_line else 0,
        end_col=best_end_col,
        title=base.title,
        detail=best_detail or base.detail,
        snippet=base.snippet,
        confidence=merged_confidence,
        cwe=cwe,
        why=best_why or base.why,
        suggestion=best_suggestion or base.suggestion,
        corroborated_by=sorted(all_corroborated),
        library=base.library or {},
    )

    # Mark as already deduplication-boosted so Judge doesn't double-boost
    merged.library["_dedup_boosted"] = True

    # Store original agents for UI display
    merged.library["_detected_by"] = all_agents
    merged.library["_merged_count"] = len(findings)

    return merged
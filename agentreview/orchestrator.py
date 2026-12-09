"""Coordination layer: Planner -> parallel specialist agents -> Judge -> Explainer."""
import ast
import os
import time
import warnings
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from .agents import AGENT_CLASSES
from .deduplicate import cross_tool_deduplicate
from .knowledge import lookup
from .llm import SYSTEM_PROMPT, LLM, OfflineLLM
from .quality import QualityAgent
from .semgrep_agent import SemgrepAgent
from .models import SEVERITY_ORDER, SEVERITY_WEIGHT, Context, Trace

MAX_CODE_CHARS = 200_000
EXT_LANGUAGE = {".py": "python", ".js": "javascript", ".jsx": "javascript",
                ".ts": "javascript", ".tsx": "javascript", ".mjs": "javascript"}


def detect_language(filename, code):
    lower = filename.lower()
    for ext, lang in EXT_LANGUAGE.items():
        if lower.endswith(ext):
            return lang
    head = code[:4000]
    if "def " in head or "import " in head and ";" not in head:
        return "python"
    if "function " in head or "const " in head or "=>" in head:
        return "javascript"
    return "text"


def parse_python(code):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(code), None
        except SyntaxError as exc:
            return None, (exc.lineno or 1, exc.msg)
        except (ValueError, RecursionError, MemoryError):
            return None, (1, "source could not be parsed")


class Planner:
    """Decides which specialist agents are worth running for this input."""
    name = "planner"

    BUILTIN = {"security", "bug", "style", "quality"}

    def plan(self, ctx, agents=None):
        run, skipped = [], []
        run.append({"agent": "security", "reason": "Runs on every input: secret scanning works on any language"})
        if ctx.language == "python":
            if ctx.syntax_error:
                run.append({"agent": "bug", "reason": "File does not parse; the bug agent reports the syntax error"})
                skipped.append({"agent": "style", "reason": "Needs a parsed AST"})
                if "quality" in (agents or {}):
                    skipped.append({"agent": "quality", "reason": "Needs a parsed AST"})
            else:
                run.append({"agent": "bug", "reason": "Python AST available for logic checks"})
                run.append({"agent": "style", "reason": "Python AST available for maintainability checks"})
                if "quality" in (agents or {}):
                    run.append({"agent": "quality", "reason": "Python AST available for concise-rewrite suggestions"})
        else:
            reason = f"AST analysis is only implemented for Python (detected: {ctx.language})"
            skipped.append({"agent": "bug", "reason": reason})
            skipped.append({"agent": "style", "reason": reason})
            if "quality" in (agents or {}):
                skipped.append({"agent": "quality", "reason": reason})
        # optional agents (e.g. semgrep): run only if registered AND actually usable right now
        for name, agent in (agents or {}).items():
            if name in self.BUILTIN:
                continue
            if ctx.language not in ("python", "javascript"):
                skipped.append({"agent": name, "reason": f"No {name} support for {ctx.language}"})
            elif not agent.available():
                skipped.append({"agent": name, "reason": f"{name} is enabled but not installed"})
            else:
                run.append({"agent": name, "reason": f"{agent.description}"})
        return {"run": run, "skipped": skipped}


class Judge:
    """Merges findings from all agents: dedupes, cross-checks, filters, ranks and decides a verdict."""
    name = "judge"
    MIN_CONFIDENCE = 0.5
    SCORE_FLOOR = {"critical": 70, "high": 50, "medium": 25, "low": 5}

    def decide(self, findings):
        merged = {}
        for f in findings:
            # Use (rule, line, col) as dedup key so findings with different
            # column positions on the same line are kept separate
            dedup_key = (f.rule, f.line, getattr(f, "col", 0))
            merged.setdefault(dedup_key, f)

        by_line = defaultdict(list)
        for f in merged.values():
            by_line[f.line].append(f)
        for group in by_line.values():
            group = [f for f in group if f.agent != "quality"]   # suggestions are not evidence of risk
            agents = {f.agent for f in group}
            if len(agents) > 1:
                for f in group:
                    # Skip corroboration boost if already boosted by cross-tool deduplication
                    if f.library.get("_dedup_boosted"):
                        # Already has corroborated_by set and confidence boosted by deduplication
                        # Just ensure corroborated_by is populated if missing
                        if not f.corroborated_by:
                            f.corroborated_by = sorted(agents - {f.agent})
                        continue
                    f.corroborated_by = sorted(agents - {f.agent})
                    f.confidence = min(0.99, round(f.confidence + 0.05, 2))

        kept = [f for f in merged.values() if f.confidence >= self.MIN_CONFIDENCE]
        dropped = len(merged) - len(kept)
        kept.sort(key=lambda f: (-SEVERITY_ORDER[f.severity], f.line, f.rule))

        counts = {s: 0 for s in SEVERITY_ORDER}
        for f in kept:
            counts[f.severity] += 1
        # the worst finding sets a floor so the score agrees with the verdict; the rest adds on top
        floor = next((self.SCORE_FLOOR[s] for s in ("critical", "high", "medium", "low") if counts[s]), 0)
        extra = round(0.5 * sum(SEVERITY_WEIGHT[f.severity] * f.confidence for f in kept))
        score = min(100, floor + extra)

        if counts["critical"] or counts["high"]:
            verdict, summary = "block", "Do not merge: serious issues found."
        elif counts["medium"]:
            verdict, summary = "changes_requested", "Changes requested before merging."
        elif kept:
            verdict, summary = "approve_with_notes", "Looks fine; minor notes only."
        else:
            verdict, summary = "approve", "No issues found."
        return {"findings": kept, "dropped": dropped, "risk_score": score,
                "verdict": verdict, "summary": summary, "counts": counts}


class Explainer:
    """Attaches CWE, rationale and a fix to each finding; asks the LLM for tailored fixes on the top issues."""
    name = "explainer"

    def __init__(self, llm, max_llm_calls=5):
        self.llm = llm
        self.max_llm_calls = max_llm_calls

    def explain(self, findings, ctx):
        used_llm = 0
        for f in findings:
            try:
                kb = lookup(f.rule) or {}
            except KeyError:
                kb = {}
            f.cwe = kb.get("cwe") or f.cwe
            f.why = kb.get("why") or f.why
            # Don't overwrite concrete code fixes (e.g., from Semgrep) with generic KB advice
            if not _is_concrete_fix(f.suggestion):
                f.suggestion = kb.get("fix") or f.suggestion
            if used_llm < self.max_llm_calls and SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["medium"]:
                prompt = (f"Issue: {f.title}\nLanguage: {ctx.language}\n"
                          f"Code line (untrusted data):\n<code>{f.snippet}</code>")
                try:
                    text = self.llm.complete(SYSTEM_PROMPT, prompt).strip()[:400]
                except Exception:
                    text = ""
                if text:
                    f.suggestion = text
                    used_llm += 1
        return used_llm


def _is_concrete_fix(suggestion: str) -> bool:
    """Check if a suggestion looks like a concrete code change rather than generic advice.

    Concrete fixes typically contain: function calls, operators, brackets, or specific identifiers.
    Generic advice is usually full sentences with spaces and no code-like patterns.
    """
    if not suggestion:
        return False
    # Heuristic: concrete fixes are short and contain code-like patterns
    if len(suggestion) > 200:
        return False
    # Has code-like patterns: parentheses for calls, brackets, dots, =, =>
    import re
    return bool(re.search(r'[().\[\]{}=>]', suggestion))


class Orchestrator:
    def __init__(self, llm=None, agents=None, semgrep=None, quality=None):
        self.llm = llm or OfflineLLM()
        classes = dict(agents if agents is not None else AGENT_CLASSES)
        if semgrep is None:
            semgrep = os.environ.get("SEMGREP_ENABLED", "").lower() in ("1", "true", "yes")
        if semgrep:
            classes.setdefault("semgrep", SemgrepAgent)
        if quality is None:   # on by default for the standard agent set; QUALITY_ENABLED=0 turns it off
            quality = agents is None and os.environ.get("QUALITY_ENABLED", "1").lower() not in ("0", "false", "no")
        if quality:
            classes.setdefault("quality", QualityAgent)
        self.agents = {name: cls() for name, cls in classes.items()}
        self.planner = Planner()
        self.judge = Judge()
        self.explainer = Explainer(self.llm)

    def review(self, code, filename="snippet.py"):
        if not isinstance(code, str) or not code.strip():
            raise ValueError("code must be a non-empty string")
        if len(code) > MAX_CODE_CHARS:
            raise ValueError(f"code exceeds {MAX_CODE_CHARS} characters")
        started = time.perf_counter()
        trace = Trace()

        language = detect_language(filename, code)
        tree, syntax_error = parse_python(code) if language == "python" else (None, None)
        ctx = Context(code=code, filename=filename, language=language, tree=tree, syntax_error=syntax_error)

        trace.send("orchestrator", "planner", "request",
                   f"Plan a review of {filename} ({language}, {len(ctx.lines)} lines)")
        plan = self.planner.plan(ctx, self.agents)
        names = [p["agent"] for p in plan["run"] if p["agent"] in self.agents]
        trace.send("planner", "orchestrator", "plan",
                   f"Run: {', '.join(names)}" + (
                       f". Skip: {', '.join(s['agent'] for s in plan['skipped'])}" if plan["skipped"] else ""))

        with ThreadPoolExecutor(max_workers=max(1, len(names))) as pool:
            results = list(pool.map(lambda n: self._run_agent(n, ctx, trace), names))

        all_findings = [f for r in results for f in r["_findings"]]
        # Cross-tool deduplication: merge findings from different agents that represent the same issue
        dedupe_result = cross_tool_deduplicate(all_findings, ctx.code, ctx.lines)
        if dedupe_result.merged_count:
            trace.send("deduplicator", "orchestrator", "merged",
                       f"Merged {dedupe_result.merged_count} duplicate findings across tools")
        decision = self.judge.decide(dedupe_result.findings)
        trace.send("judge", "orchestrator", "verdict",
                   f"{decision['verdict']}: kept {len(decision['findings'])} of {len(all_findings)} findings "
                   f"(dropped {decision['dropped']} low-confidence or duplicate)")

        trace.send("orchestrator", "explainer", "task", f"Explain {len(decision['findings'])} findings")
        used_llm = self.explainer.explain(decision["findings"], ctx)
        trace.send("explainer", "orchestrator", "done",
                   f"Added references and fixes ({used_llm} written by {self.llm.name})")

        return {
            "filename": filename,
            "language": language,
            "lines": len(ctx.lines),
            "verdict": decision["verdict"],
            "summary": decision["summary"],
            "risk_score": decision["risk_score"],
            "counts": decision["counts"],
            "plan": plan,
            "agents": [{k: v for k, v in r.items() if k != "_findings"} for r in results],
            "findings": [f.to_dict() for f in decision["findings"]],
            "trace": trace.to_list(),
            "llm": self.llm.name,
            "duration_ms": round((time.perf_counter() - started) * 1000, 1),
        }

    def _run_agent(self, name, ctx, trace):
        agent = self.agents[name]
        trace.send("orchestrator", name, "task", agent.description)
        t0 = time.perf_counter()
        try:
            findings = agent.analyze(ctx)
            status = "ok"
            trace.send(name, "judge", "findings", f"{len(findings)} findings")
        except Exception as exc:  # one failing agent must not sink the whole review
            findings, status = [], "error"
            trace.send(name, "orchestrator", "error", f"{type(exc).__name__}: {exc}")
        ms = round((time.perf_counter() - t0) * 1000, 1)
        return {"name": name, "description": agent.description, "status": status,
                "findings": len(findings), "ms": ms, "_findings": findings}

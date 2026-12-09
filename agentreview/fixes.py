"""Automatic fixes: turn findings into small, reviewable patches.

Concepts used here (each is explained where it appears):
  * An EDIT is data ("replace lines 5-9 with these lines"), not a string hack, so edits can be
    checked for overlap, sorted and applied safely.
  * A GATE decides whether a patch is trusted. A patch is only offered if, after applying it,
      1. the file still parses,
      2. the targeted finding is gone (that rule has exactly one fewer finding),
      3. no rule has MORE findings than before (nothing new was introduced), and
      4. the risk score did not go up.
    The gate re-runs the real reviewer, so it uses the same rules a human would be judged by.
  * ROUNDS: fixing one thing can reveal or move another, so we repeat (review -> fix -> review)
    until nothing more applies or a round limit is hit. Each round is gated again.
  * Nothing touches the disk unless apply_to_file() is called, and it writes a backup first.
"""
import ast
import difflib
import io
import os
import re
import tokenize
import warnings
from dataclasses import dataclass, field

MAX_ROUNDS = 5

# Quality rules whose suggestion is a drop-in replacement of lines start..end. The other quality
# rules (QUAL002/006/007/008/009) are templates that need the developer's judgement.
QUALITY_DROP_IN = {"QUAL001", "QUAL003", "QUAL004", "QUAL005"}


@dataclass
class Edit:
    """Replace lines[start-1:end] with `lines` (1-based, inclusive). end == start-1 means insert before `start`."""
    start: int
    end: int
    lines: list


@dataclass
class Fix:
    rule: str
    line: int
    description: str
    edits: list
    safe: bool = True      # safe = behaviour-preserving apart from the flaw it removes
    note: str = ""         # caveat shown to the reviewer
    imports: list = field(default_factory=list)


# ------------------------------------------------------------------ small helpers

def _parse(code):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return ast.parse(code)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return None


def _sub_one(line, pattern, repl):
    new, n = re.subn(pattern, repl, line)
    return new if n == 1 else None


def _line_fix(rule, lineno, lines, new_line, description, **kw):
    if new_line is None or new_line == lines[lineno - 1]:
        return None
    return Fix(rule, lineno, description, [Edit(lineno, lineno, [new_line])], **kw)


def _has_comment(lines, start, end):
    """True if a real '#' comment token sits inside lines start..end (strings containing '#' don't count)."""
    block = "\n".join(lines[start - 1:end]) + "\n"
    try:
        return any(t.type == tokenize.COMMENT for t in tokenize.generate_tokens(io.StringIO(block).readline))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return True  # cannot tell, so be conservative


# ------------------------------------------------------------------ fixers: one per rule
# A fixer receives (finding, lines, tree) and returns a Fix or None. Returning None is always fine:
# a missed fix is cheap, a wrong one destroys trust.

def fix_eq_none(f, lines, tree):
    line = lines[f.line - 1]
    new = _sub_one(line, r"\s*==\s*None\b", " is None") or _sub_one(line, r"\s*!=\s*None\b", " is not None")
    return _line_fix("BUG005", f.line, lines, new, "Compare to None with 'is' / 'is not'")


def fix_is_literal(f, lines, tree):
    line = lines[f.line - 1]
    new = _sub_one(line, r"\bis\s+not\s+(?=['\"\d])", "!= ") or _sub_one(line, r"\bis\s+(?=['\"\d])", "== ")
    return _line_fix("BUG004", f.line, lines, new, "Compare values with ==/!= instead of 'is'")


def fix_bare_except(f, lines, tree):
    new = _sub_one(lines[f.line - 1], r"\bexcept\s*:", "except Exception:")
    return _line_fix("BUG002", f.line, lines, new, "Catch Exception instead of using a bare except", safe=False,
                     note="KeyboardInterrupt and SystemExit will no longer be swallowed (usually what you want).")


def fix_yaml_load(f, lines, tree):
    line = lines[f.line - 1]
    if "Loader" in line:
        return None
    return _line_fix("SEC005", f.line, lines, _sub_one(line, r"\byaml\.load\(", "yaml.safe_load("),
                     "Use yaml.safe_load",
                     note="YAML documents that use Python-specific tags will now be rejected, which is the point.")


def fix_verify_false(f, lines, tree):
    line = lines[f.line - 1]
    new = _sub_one(line, r",\s*verify\s*=\s*False", "") or _sub_one(line, r"verify\s*=\s*False\s*,\s*", "")
    return _line_fix("SEC007", f.line, lines, new, "Re-enable TLS certificate verification", safe=False,
                     note="Requests to hosts with self-signed certificates will now fail; configure a CA bundle.")


def fix_debug_true(f, lines, tree):
    return _line_fix("SEC008", f.line, lines, _sub_one(lines[f.line - 1], r"debug\s*=\s*True", "debug=False"),
                     "Turn debug mode off")


def fix_weak_hash(f, lines, tree):
    new = _sub_one(lines[f.line - 1], r"\bhashlib\.(?:md5|sha1)\(", "hashlib.sha256(")
    return _line_fix("SEC006", f.line, lines, new, "Use SHA-256 instead of a weak hash", safe=False,
                     note="Digest values change, so previously stored hashes will no longer match. "
                          "Use bcrypt/argon2 if this hashes passwords.")


ASSIGN_RE = re.compile(r"""^(?P<lhs>\s*[^=#]+?\s*=\s*)(?P<q>['"]).*(?P=q)(?P<tail>\s*(?:#.*)?)$""")
NAME_RE = re.compile(r"""(?i)\b(\w*?(?:password|passwd|secret|api_?key|token|auth_?key|private_?key)\w*)""")


def fix_hardcoded_secret(f, lines, tree):
    line = lines[f.line - 1]
    m, name = ASSIGN_RE.match(line), NAME_RE.search(line)
    if not m or not name:
        return None
    env = re.sub(r"\W", "_", name.group(1)).upper()
    new = f'{m.group("lhs")}os.environ["{env}"]{m.group("tail")}'
    return _line_fix("SEC001", f.line, lines, new, f"Read the secret from the {env} environment variable",
                     safe=False, imports=["os"],
                     note=f"Set {env} in your environment (and rotate the exposed value) or the app will fail to start.")


EMPTY = {"[]": "[]", "{}": "{}", "set()": "set()", "list()": "[]", "dict()": "{}"}


def fix_mutable_default(f, lines, tree):
    source = "\n".join(lines)
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        a = fn.args
        pairs = list(zip(a.args[len(a.args) - len(a.defaults):], a.defaults)) + \
            [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d is not None]
        for arg, default in pairs:
            if default.lineno != f.line:
                continue
            text = ast.get_source_segment(source, default)
            if text not in EMPTY or default.end_lineno != default.lineno:
                return None                     # only empty literals: keeps the fix trivially correct
            first = fn.body[0]
            has_doc = isinstance(first, ast.Expr) and isinstance(getattr(first, "value", None), ast.Constant) \
                and isinstance(first.value.value, str)
            if has_doc and len(fn.body) == 1:
                return None
            anchor = fn.body[1] if has_doc else first
            if anchor.lineno == fn.lineno:
                return None                     # one-line def: nowhere sensible to insert the guard
            indent = " " * anchor.col_offset
            line = lines[f.line - 1]
            new_def = line[:default.col_offset] + "None" + line[default.end_col_offset:]
            guard = [f"{indent}if {arg.arg} is None:", f"{indent}    {arg.arg} = {EMPTY[text]}"]
            return Fix("BUG001", f.line, f"Default '{arg.arg}' to None and create it inside the function",
                       [Edit(f.line, f.line, [new_def]), Edit(anchor.lineno, anchor.lineno - 1, guard)])
    return None


def fix_quality_rewrite(f, lines, tree):
    """Replace lines line..end_line with the quality agent's rewrite, re-indented to match."""
    if f.rule not in QUALITY_DROP_IN or f.end_line < f.line or f.end_line > len(lines):
        return None
    if not f.suggestion.strip() or any(ln.lstrip().startswith(("import ", "from ")) for ln in f.suggestion.splitlines()):
        return None
    first = lines[f.line - 1]
    indent = first[:len(first) - len(first.lstrip())]
    new_lines = [(indent + ln) if ln.strip() else ln for ln in f.suggestion.splitlines()]
    note = "Comments inside the replaced block are removed." if _has_comment(lines, f.line, f.end_line) else ""
    return Fix(f.rule, f.line, f.title, [Edit(f.line, f.end_line, new_lines)], safe=not note, note=note)


FIXERS = {
    "BUG001": fix_mutable_default, "BUG002": fix_bare_except, "BUG004": fix_is_literal,
    "BUG005": fix_eq_none, "SEC001": fix_hardcoded_secret, "SEC005": fix_yaml_load,
    "SEC006": fix_weak_hash, "SEC007": fix_verify_false, "SEC008": fix_debug_true,
    **{rule: fix_quality_rewrite for rule in QUALITY_DROP_IN},
}


# ------------------------------------------------------------------ applying edits

def _import_edit(tree, lines, name):
    """Edit that inserts `import <name>` after the docstring and __future__ imports; None if already imported."""
    for node in tree.body:
        if isinstance(node, ast.Import) and any(a.name == name and not a.asname for a in node.names):
            return None
    body, index = tree.body, 0
    if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
            and isinstance(body[0].value.value, str):
        index = 1
    while index < len(body) and isinstance(body[index], ast.ImportFrom) and body[index].module == "__future__":
        index += 1
    where = body[index].lineno if index < len(body) else len(lines) + 1
    return Edit(where, where - 1, [f"import {name}"])


def _overlaps(a, b):
    if a.end < a.start and b.end < b.start:        # two insertions
        return a.start == b.start
    a_end, b_end = max(a.end, a.start), max(b.end, b.start)
    return not (a_end < b.start or b_end < a.start)


def apply_fixes(code, fixes):
    """Apply non-conflicting fixes. Returns (patched_code, applied, skipped).

    Edits are applied from the BOTTOM of the file upwards, so earlier line numbers stay valid
    while we splice. That is the whole trick behind safely applying many edits at once.
    """
    lines = code.split("\n")
    tree = _parse(code)
    accepted, applied, skipped, imports = [], [], [], []
    for fix in sorted(fixes, key=lambda x: x.line):
        if any(_overlaps(e, a) for e in fix.edits for a in accepted):
            skipped.append({"rule": fix.rule, "line": fix.line, "reason": "overlaps another fix (next round)"})
            continue
        accepted.extend(fix.edits)
        applied.append(fix)
        imports.extend(i for i in fix.imports if i not in imports)
    if tree is not None:
        for name in imports:
            edit = _import_edit(tree, lines, name)
            if edit:
                accepted.append(edit)
    for e in sorted(accepted, key=lambda e: (e.start, e.end), reverse=True):
        lines[e.start - 1:e.end] = e.lines
    return "\n".join(lines), applied, skipped


def make_diff(before, after, filename):
    name = re.split(r"[\\/]", filename)[-1] or "file.py"      # show 'app.py', not a full local path
    return "\n".join(difflib.unified_diff(before.split("\n"), after.split("\n"),
                                          f"a/{name}", f"b/{name}", lineterm="", n=2))


# ------------------------------------------------------------------ the gate

def _rule_counts(report, include_info=True):
    counts = {}
    for f in report["findings"]:
        if include_info or f["severity"] != "info":
            counts[f["rule"]] = counts.get(f["rule"], 0) + 1
    return counts


def passes_gate(before, after, rule):
    """before/after are review reports. See the module docstring for the four conditions."""
    if after["verdict"] == "block" and any(f["rule"] == "BUG009" for f in after["findings"]):
        return False                                                    # 1. must still parse
    b, a = _rule_counts(before), _rule_counts(after)
    if a.get(rule, 0) != b.get(rule, 0) - 1:                           # 2. the target finding is gone
        return False
    # 3. nothing new appeared. Info-level notes (e.g. "no docstring" once a function grows past 5
    #    lines) are hints, not problems, so they do not count against a fix.
    bn, an = _rule_counts(before, include_info=False), _rule_counts(after, include_info=False)
    if any(n > bn.get(r, 0) for r, n in an.items() if r != rule):
        return False
    return after["risk_score"] <= before["risk_score"]                 # 4. not riskier


# ------------------------------------------------------------------ the engine

class FixEngine:
    def __init__(self, orchestrator):
        """Pass an Orchestrator built with semgrep=False: the gate re-reviews many times, so keep it fast."""
        self.orch = orchestrator

    def propose(self, code, filename, report=None):
        """Gated fixes for the current code: [(Fix, report_after)]. Each is checked on its own."""
        tree = _parse(code)
        if tree is None:
            return []
        report = report or self.orch.review(code, filename)
        lines = code.split("\n")
        # rebuild lightweight finding objects from the report dict
        from .models import Finding
        results, seen = [], set()
        for fd in report["findings"]:
            fixer = FIXERS.get(fd["rule"])
            key = (fd["rule"], fd["line"])
            if not fixer or key in seen or not (1 <= fd["line"] <= len(lines)):
                continue
            seen.add(key)
            f = Finding(**{k: v for k, v in fd.items() if k in Finding.__dataclass_fields__})
            try:
                fix = fixer(f, lines, tree)
            except Exception:
                fix = None
            if not fix:
                continue
            patched, _, _ = apply_fixes(code, [fix])
            try:
                after = self.orch.review(patched, filename)
            except ValueError:
                continue
            if passes_gate(report, after, fd["rule"]):
                results.append((fix, after))
        return results

    def fix(self, code, filename="snippet.py", include_unsafe=False, max_rounds=MAX_ROUNDS):
        """Run gated rounds until nothing more applies. Never writes anything."""
        before = self.orch.review(code, filename)
        current, report = code, before
        applied = []
        for _ in range(max_rounds):
            usable = [fx for fx, _ in self.propose(current, filename, report) if fx.safe or include_unsafe]
            if not usable:
                break
            patched, done, _ = apply_fixes(current, usable)
            new_report = self.orch.review(patched, filename)
            if _regressed(report, new_report):
                # the combination misbehaved even though each fix passed alone: take them one at a time
                patched, done, _ = apply_fixes(current, usable[:1])
                new_report = self.orch.review(patched, filename)
                if _regressed(report, new_report):
                    break
            applied.extend(_describe(fx) for fx in done)
            current, report = patched, new_report
        # fixes that pass the gate but were not applied because they change behaviour; computed on the
        # FINAL code so the line numbers match the patched file
        held_back = [] if include_unsafe else [
            _describe(fx, "needs include_unsafe") for fx, _ in self.propose(current, filename, report) if not fx.safe]
        return {
            "filename": filename,
            "changed": current != code,
            "patched": current,
            "diff": make_diff(code, current, filename),
            "applied": applied,
            "held_back": held_back,
            "before": _summary(before),
            "after": _summary(report),
        }


def _regressed(before, after):
    if any(f["rule"] == "BUG009" for f in after["findings"]):
        return True
    b, a = _rule_counts(before, include_info=False), _rule_counts(after, include_info=False)
    return after["risk_score"] > before["risk_score"] or any(n > b.get(r, 0) for r, n in a.items())


def _describe(fix, status="applied"):
    return {"rule": fix.rule, "line": fix.line, "description": fix.description, "safe": fix.safe,
            "note": fix.note, "status": status}


def _summary(report):
    return {"verdict": report["verdict"], "risk_score": report["risk_score"],
            "findings": len(report["findings"]), "counts": report["counts"]}


# ------------------------------------------------------------------ writing to disk

def backup_path(path):
    """path.bak, or path.bak2, path.bak3 ... so an earlier backup is never overwritten."""
    candidate, n = path + ".bak", 1
    while os.path.exists(candidate):
        n += 1
        candidate = f"{path}.bak{n}"
    return candidate


def apply_to_file(path, original, patched):
    """Write `patched` to `path` after saving the current contents as a backup. Returns the backup path.

    Refuses if the file changed since it was reviewed, so a fix computed for old text can never
    overwrite newer work.
    """
    with open(path, encoding="utf-8", newline="") as fh:
        on_disk = fh.read()
    if on_disk.replace("\r\n", "\n") != original.replace("\r\n", "\n"):
        raise RuntimeError("file changed since it was reviewed; run again")
    backup = backup_path(path)
    with open(backup, "w", encoding="utf-8", newline="") as fh:
        fh.write(on_disk)
    newline = "\r\n" if "\r\n" in on_disk else "\n"
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(patched.replace("\n", newline))
    return backup

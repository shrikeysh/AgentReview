"""Semgrep integration: a specialist agent that wraps the `semgrep` CLI.

Design in three layers, so each can be tested alone:
  1. run_semgrep()        - the only code that touches the subprocess (hard to test, kept tiny)
  2. parse_semgrep_json() - a PURE function: Semgrep's JSON in, Finding objects out
  3. SemgrepAgent         - plugs 1 + 2 into the Agent interface the orchestrator expects

Semgrep is OPT-IN (SEMGREP_ENABLED=1 or Orchestrator(semgrep=True)). Two reasons: it needs the
binary installed, and its rules would change the output that the labelled regression cases pin down.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

from .agents import Agent
from .models import Context, Finding

# Semgrep's own severity words -> ours. Semgrep has no "critical"; ERROR is its top level.
SEVERITY_MAP = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}
# metadata.confidence is optional; when present it becomes our confidence number.
CONFIDENCE_MAP = {"HIGH": 0.9, "MEDIUM": 0.75, "LOW": 0.55}
DEFAULT_CONFIDENCE = 0.75
CWE_RE = re.compile(r"CWE-\d+", re.I)
LANG_EXT = {"python": ".py", "javascript": ".js"}
# NOT "auto": Semgrep rejects `--config auto` together with `--metrics=off` (confirmed on a real
# install: "Cannot create auto config when metrics are off"). Named registry packs work.
DEFAULT_CONFIG = {"python": "p/python", "javascript": "p/javascript"}


def semgrep_path():
    return shutil.which("semgrep")


def run_semgrep(code, ext, config, timeout=30):
    """Write the code to a temp file, run semgrep on it, return the parsed JSON dict.

    Security notes: arguments are a LIST (no shell), and the only user-controlled data is the file
    CONTENT. The filename is fixed, so a hostile filename can never become a command-line flag.
    """
    binary = semgrep_path()
    if not binary:
        raise RuntimeError("semgrep is not installed (pip install semgrep)")
    with tempfile.TemporaryDirectory() as tmp:
        target = os.path.join(tmp, "target" + ext)
        with open(target, "w", encoding="utf-8") as fh:
            fh.write(code)
        cmd = [binary, "--json", "--quiet", "--metrics=off", "--config", config, target]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    # exit 0 = scan finished (with --json, findings do NOT change the exit code); >=2 = real error
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"semgrep exited {proc.returncode}: {proc.stderr.strip()[:200]}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"semgrep produced invalid JSON: {exc}") from exc


def _first_cwe(metadata):
    """metadata.cwe may be a string, a list, or missing: 'CWE-89: Improper Neutralization...'."""
    raw = metadata.get("cwe")
    for item in (raw if isinstance(raw, list) else [raw]):
        match = CWE_RE.search(str(item or ""))
        if match:
            return match.group(0).upper()
    return ""


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def parse_semgrep_json(data, ctx):
    """Translate Semgrep's JSON report into Findings. Tolerant: skips malformed entries.

    Rule of thumb for parsing someone else's output: validate the SHAPE of every level you touch
    (is it a dict? a list?) instead of hoping, because one odd entry must not lose the whole scan.
    """
    results = _as_dict(data).get("results")
    findings = []
    for item in results if isinstance(results, list) else []:
        item = _as_dict(item)
        extra = _as_dict(item.get("extra"))
        metadata = _as_dict(extra.get("metadata"))
        try:
            start = _as_dict(item.get("start"))
            end = _as_dict(item.get("end"))
            line = int(start["line"])
            col = int(start.get("col", 0))
            end_line = int(end.get("line", line))
            end_col = int(end.get("col", 0)) if end.get("col") else col
            rule_id = str(item["check_id"]).rsplit(".", 1)[-1]   # 'python.lang.x.rule' -> 'rule'
        except (KeyError, TypeError, ValueError):
            continue
        message = " ".join(str(extra.get("message", "")).split())
        confidence = CONFIDENCE_MAP.get(str(metadata.get("confidence", "")).upper(), DEFAULT_CONFIDENCE)
        findings.append(Finding(
            agent="semgrep",
            rule=f"SEMGREP:{rule_id}",
            severity=SEVERITY_MAP.get(str(extra.get("severity", "")).upper(), "low"),
            line=line,
            end_line=end_line if end_line > line else 0,
            col=col,
            end_col=end_col,
            title=(message[:110] + "...") if len(message) > 110 else (message or rule_id),
            detail=message,
            # Use OUR copy of the source line. Recent Semgrep versions return the literal text
            # "requires login" in extra.lines for logged-out users.
            snippet=ctx.line_text(line),
            confidence=confidence,
            cwe=_first_cwe(metadata),
            suggestion=str(extra.get("fix", "") or ""),
        ))
    return findings


class SemgrepAgent(Agent):
    name = "semgrep"
    description = "Runs Semgrep's community rules (real static analysis) alongside the built-in checks"

    def __init__(self, runner=None, config=None):
        # `runner` lets tests inject a fake instead of the real subprocess
        self._runner = runner
        # an explicit config (argument or SEMGREP_CONFIG env var) overrides the per-language default
        self.config = config or os.environ.get("SEMGREP_CONFIG") or None

    def available(self):
        return self._runner is not None or semgrep_path() is not None

    def analyze(self, ctx: Context):
        ext = LANG_EXT.get(ctx.language)
        if ext is None:
            return []
        runner = self._runner or run_semgrep
        config = self.config or DEFAULT_CONFIG[ctx.language]
        return parse_semgrep_json(runner(ctx.code, ext, config), ctx)

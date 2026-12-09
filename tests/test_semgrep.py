"""Semgrep integration tests.

HONEST LIMIT: the real `semgrep` binary is not used here. The JSON fixture below is written by hand
to match Semgrep's documented `--json` schema (results[].check_id / start.line / extra.*), and the
subprocess layer is tested against a stub script. Run once against a real install to confirm:
    SEMGREP_ENABLED=1 python -m agentreview some_vulnerable_file.py
"""
import json
import os
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["QUIET"] = "1"

from agentreview import Orchestrator  # noqa: E402
from agentreview import semgrep_agent  # noqa: E402
from agentreview.models import Context  # noqa: E402
from agentreview.semgrep_agent import SemgrepAgent, parse_semgrep_json, run_semgrep  # noqa: E402

CODE = 'import yaml\n\ndef load(s):\n    return yaml.load(s)\n'

FIXTURE = {
    "results": [
        {
            "check_id": "python.lang.security.deserialization.avoid-pyyaml-load",
            "start": {"line": 4, "col": 12},
            "extra": {
                "message": "Detected a possible YAML deserialization vulnerability.\n  Use safe_load.",
                "severity": "ERROR",
                "lines": "requires login",
                "fix": "yaml.safe_load(s)",
                "metadata": {"cwe": ["CWE-502: Deserialization of Untrusted Data"],
                             "confidence": "HIGH"},
            },
        },
        {"check_id": "x.y.no-metadata", "start": {"line": 1},
         "extra": {"message": "plain finding", "severity": "WARNING"}},
        {"check_id": "broken-entry-missing-start", "extra": {}},          # must be skipped
        "not even a dict",                                                  # must be skipped
    ],
    "errors": [],
}


def ctx_for(code=CODE, filename="t.py"):
    return Context(code=code, filename=filename, language="python")


class ParserTests(unittest.TestCase):
    def test_fields_are_mapped(self):
        findings = parse_semgrep_json(FIXTURE, ctx_for())
        self.assertEqual(len(findings), 2)            # the two malformed entries were skipped
        f = findings[0]
        self.assertEqual((f.agent, f.rule, f.severity, f.line),
                         ("semgrep", "SEMGREP:avoid-pyyaml-load", "high", 4))
        self.assertEqual(f.cwe, "CWE-502")
        self.assertEqual(f.confidence, 0.9)
        self.assertEqual(f.suggestion, "yaml.safe_load(s)")

    def test_snippet_comes_from_our_source_not_semgrep(self):
        f = parse_semgrep_json(FIXTURE, ctx_for())[0]
        self.assertEqual(f.snippet, "return yaml.load(s)")   # not "requires login"

    def test_message_is_whitespace_normalised(self):
        f = parse_semgrep_json(FIXTURE, ctx_for())[0]
        self.assertNotIn("\n", f.detail)

    def test_defaults_when_metadata_missing(self):
        f = parse_semgrep_json(FIXTURE, ctx_for())[1]
        self.assertEqual((f.severity, f.cwe, f.confidence), ("medium", "", 0.75))

    def test_cwe_shapes(self):
        from agentreview.semgrep_agent import _first_cwe
        self.assertEqual(_first_cwe({"cwe": "CWE-89: SQLi"}), "CWE-89")
        self.assertEqual(_first_cwe({"cwe": ["cwe-78", "CWE-77"]}), "CWE-78")
        self.assertEqual(_first_cwe({}), "")
        self.assertEqual(_first_cwe({"cwe": None}), "")

    def test_garbage_input_yields_nothing(self):
        for bad in (None, [], "x", {"results": None}, {}):
            with self.subTest(bad=bad):
                self.assertEqual(parse_semgrep_json(bad, ctx_for()), [])


class PipelineTests(unittest.TestCase):
    """Semgrep results flowing through planner -> judge -> explainer."""

    @staticmethod
    def _orch(runner):
        return Orchestrator(agents={"security": __import__("agentreview.agents", fromlist=["x"]).SecurityAgent,
                                    "semgrep": lambda: SemgrepAgent(runner=runner)})

    def test_semgrep_finding_survives_to_report_with_its_own_cwe(self):
        r = self._orch(lambda *a: FIXTURE).review(CODE, "t.py")
        # With cross-tool deduplication, the SEC005 and Semgrep findings are merged
        line4 = [f for f in r["findings"] if f["line"] == 4]
        self.assertTrue(line4)
        f = line4[0]
        self.assertEqual(f["cwe"], "CWE-502")          # CWE preserved from either source
        self.assertEqual(f["suggestion"], "yaml.safe_load(s)")
        # Both detection sources should be recorded
        self.assertIn("security", f.get("library", {}).get("_detected_by", []))
        self.assertIn("semgrep", f.get("library", {}).get("_detected_by", []))
        self.assertEqual({a["name"]: a["status"] for a in r["agents"]},
                         {"security": "ok", "semgrep": "ok"})

    def test_two_tools_on_one_line_corroborate_each_other(self):
        r = self._orch(lambda *a: FIXTURE).review(CODE, "t.py")
        line4 = [f for f in r["findings"] if f["line"] == 4]
        self.assertEqual(len(line4), 1)  # Merged into one finding
        f = line4[0]
        # Both agents should be recorded as detection sources
        detected_by = f.get("library", {}).get("_detected_by", [])
        self.assertIn("security", detected_by)
        self.assertIn("semgrep", detected_by)
        # The corroborated_by field should list the OTHER agent (not the primary)
        # Primary agent is "security" (highest severity), so corroborated_by = ["semgrep"]
        self.assertEqual(f["corroborated_by"], ["semgrep"])

    def test_runner_failure_is_isolated(self):
        def boom(*a):
            raise RuntimeError("semgrep exited 2: bad config")
        r = self._orch(boom).review(CODE, "t.py")
        status = {a["name"]: a["status"] for a in r["agents"]}
        self.assertEqual(status["semgrep"], "error")
        self.assertTrue(any(f["agent"] == "security" for f in r["findings"]))

    def test_off_by_default(self):
        with mock.patch.dict(os.environ, {"SEMGREP_ENABLED": ""}):
            self.assertNotIn("semgrep", Orchestrator().agents)

    def test_enabled_but_not_installed_is_skipped_with_reason(self):
        with mock.patch.object(semgrep_agent, "semgrep_path", return_value=None):
            r = Orchestrator(semgrep=True).review(CODE, "t.py")
        skipped = {s["agent"]: s["reason"] for s in r["plan"]["skipped"]}
        self.assertIn("not installed", skipped["semgrep"])
        self.assertNotIn("semgrep", {a["name"] for a in r["agents"]})

    def test_text_files_skip_semgrep(self):
        r = self._orch(lambda *a: FIXTURE).review("just some prose here\n", "notes.txt")
        self.assertNotIn("semgrep", {a["name"] for a in r["agents"]})


class ConfigTests(unittest.TestCase):
    def test_default_config_is_never_auto(self):
        """Regression: real Semgrep errors on `--config auto` combined with `--metrics=off`."""
        seen = []
        agent = SemgrepAgent(runner=lambda code, ext, config: seen.append(config) or {"results": []})
        with mock.patch.dict(os.environ, {"SEMGREP_CONFIG": ""}):
            agent = SemgrepAgent(runner=lambda code, ext, config: seen.append(config) or {"results": []})
            agent.analyze(ctx_for())
            agent.analyze(Context(code="eval(x)", filename="a.js", language="javascript"))
        self.assertEqual(seen, ["p/python", "p/javascript"])

    def test_explicit_config_overrides_default(self):
        seen = []
        SemgrepAgent(runner=lambda c, e, cfg: seen.append(cfg) or {}, config="./rules").analyze(ctx_for())
        self.assertEqual(seen, ["./rules"])


@unittest.skipIf(os.name == "nt", "stub is a /bin/sh script; Windows is covered by a manual run")
class SubprocessPlumbingTests(unittest.TestCase):
    """Exercise run_semgrep against a stub `semgrep` executable placed first on PATH."""

    def _stub(self, tmp, body):
        path = os.path.join(tmp, "semgrep")
        with open(path, "w") as fh:
            fh.write("#!/bin/sh\n" + body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

    def _run(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            self._stub(tmp, body)
            with mock.patch.dict(os.environ, {"PATH": tmp + os.pathsep + os.environ["PATH"]}):
                return run_semgrep(CODE, ".py", "p/python")

    def test_success_parses_stdout_json(self):
        out = self._run("echo '%s'\n" % json.dumps({"results": []}))
        self.assertEqual(out, {"results": []})

    def test_expected_flags_and_target_file_content(self):
        # the stub fails (exit 9) unless the flags are right and the file holds our code
        body = ('case "$*" in *--json*--quiet*--metrics=off*--config\\ p/python*) ;; *) exit 9;; esac\n'
                'for last; do :; done\n'
                'grep -q "yaml.load" "$last" || exit 8\n'
                'echo \'{"results": []}\'\n')
        self.assertEqual(self._run(body), {"results": []})

    def test_error_exit_code_raises(self):
        with self.assertRaisesRegex(RuntimeError, "exited 2"):
            self._run("echo boom >&2\nexit 2\n")

    def test_invalid_json_raises(self):
        with self.assertRaisesRegex(RuntimeError, "invalid JSON"):
            self._run("echo not-json\n")

    def test_missing_binary_raises_clear_error(self):
        with mock.patch.object(semgrep_agent, "semgrep_path", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "not installed"):
                run_semgrep(CODE, ".py", "p/python")


if __name__ == "__main__":
    unittest.main()

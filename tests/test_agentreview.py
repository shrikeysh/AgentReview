"""Run from the project root:  python3 -m unittest discover -s tests -v"""
import json
import os
import sys
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["QUIET"] = "1"

from agentreview import MAX_CODE_CHARS, Orchestrator  # noqa: E402
from agentreview.agents import Agent  # noqa: E402
from agentreview.llm import LLM  # noqa: E402
from agentreview.models import Finding  # noqa: E402
from agentreview.orchestrator import Judge, detect_language  # noqa: E402
from devserver import create_server  # noqa: E402
from eval.dataset import CASES  # noqa: E402


class FakeLLM(LLM):
    name = "fake"

    def __init__(self, reply="Use a parameterised query.", fail=False):
        self.reply, self.fail, self.calls = reply, fail, []

    def complete(self, system, prompt):
        self.calls.append((system, prompt))
        if self.fail:
            raise RuntimeError("network down")
        return self.reply


class RuleRegressionTests(unittest.TestCase):
    """Every labelled case must produce exactly its expected rules."""

    def test_labelled_cases(self):
        orch = Orchestrator()
        for name, filename, code, expected in CASES:
            with self.subTest(case=name):
                report = orch.review(code, filename)
                found = {f["rule"] for f in report["findings"] if f["severity"] != "info"}
                self.assertEqual(found, expected)


class OrchestratorTests(unittest.TestCase):
    def test_report_shape_and_trace(self):
        r = Orchestrator().review("import os\nos.system(input())\n", "x.py")
        self.assertEqual(r["verdict"], "block")
        self.assertEqual({a["name"] for a in r["agents"]}, {"security", "bug", "style", "quality"})
        senders = {m["sender"] for m in r["trace"]}
        self.assertTrue({"orchestrator", "planner", "judge", "explainer", "security"} <= senders)
        self.assertTrue(all(f["cwe"] for f in r["findings"] if f["rule"].startswith("SEC")))

    def test_clean_code_is_approved(self):
        r = Orchestrator().review("def add(a, b):\n    return a + b\n", "ok.py")
        self.assertEqual((r["verdict"], r["findings"]), ("approve", []))

    def test_verdict_levels(self):
        o = Orchestrator()
        self.assertEqual(o.review("def f(x, a=[]):\n    return a\n")["verdict"], "changes_requested")
        self.assertEqual(o.review("def f(x):\n    return x == None\n")["verdict"], "approve_with_notes")

    def test_javascript_plan_skips_ast_agents(self):
        r = Orchestrator().review("const a = 1;\nel.innerHTML = a;\n", "x.js")
        self.assertEqual([a["name"] for a in r["agents"]], ["security"])
        self.assertEqual({s["agent"] for s in r["plan"]["skipped"]}, {"bug", "style", "quality"})

    def test_syntax_error_skips_style(self):
        r = Orchestrator().review("def f(:\n", "x.py")
        self.assertIn("style", {s["agent"] for s in r["plan"]["skipped"]})
        self.assertEqual(r["verdict"], "block")

    def test_input_limits(self):
        o = Orchestrator()
        with self.assertRaises(ValueError):
            o.review("   ")
        with self.assertRaises(ValueError):
            o.review("x" * (MAX_CODE_CHARS + 1))

    def test_failing_agent_does_not_sink_review(self):
        class Boom(Agent):
            name, description = "boom", "always fails"

            def analyze(self, ctx):
                raise RuntimeError("kaput")

        from agentreview.agents import SecurityAgent
        orch = Orchestrator(agents={"security": SecurityAgent, "bug": Boom})
        r = orch.review("eval(input())\n", "x.py")
        status = {a["name"]: a["status"] for a in r["agents"]}
        self.assertEqual(status, {"security": "ok", "bug": "error"})
        self.assertTrue(any(f["rule"] == "SEC002" for f in r["findings"]))
        self.assertTrue(any(m["kind"] == "error" for m in r["trace"]))

    def test_language_detection(self):
        self.assertEqual(detect_language("a.py", ""), "python")
        self.assertEqual(detect_language("a.tsx", ""), "javascript")
        self.assertEqual(detect_language("notes", "const x = () => 1"), "javascript")
        self.assertEqual(detect_language("notes", "hello world"), "text")


class JudgeTests(unittest.TestCase):
    def _f(self, agent, rule, sev, line, conf=0.8):
        return Finding(agent=agent, rule=rule, severity=sev, line=line, title=rule, confidence=conf)

    def test_dedupes_and_filters_low_confidence(self):
        d = Judge().decide([self._f("a", "R1", "high", 3), self._f("a", "R1", "high", 3),
                            self._f("a", "R2", "low", 4, conf=0.3)])
        self.assertEqual(len(d["findings"]), 1)
        self.assertEqual(d["dropped"], 1)

    def test_cross_agent_corroboration_raises_confidence(self):
        d = Judge().decide([self._f("security", "R1", "high", 7), self._f("bug", "R2", "medium", 7)])
        sec = next(f for f in d["findings"] if f.agent == "security")
        self.assertEqual(sec.corroborated_by, ["bug"])
        self.assertAlmostEqual(sec.confidence, 0.85)

    def test_score_matches_verdict_bands(self):
        high = Judge().decide([self._f("a", "R", "high", 1, conf=0.9)])
        med = Judge().decide([self._f("a", "R", "medium", 1)])
        self.assertTrue(50 <= high["risk_score"] < 70)
        self.assertTrue(25 <= med["risk_score"] < 50)
        self.assertEqual(Judge().decide([])["risk_score"], 0)

    def test_sorted_by_severity_and_score_capped(self):
        many = [self._f("a", f"R{i}", "critical", i, conf=0.95) for i in range(1, 30)]
        d = Judge().decide([self._f("a", "L", "low", 1)] + many)
        self.assertEqual(d["findings"][0].severity, "critical")
        self.assertEqual(d["risk_score"], 100)


class LLMTests(unittest.TestCase):
    CODE = 'def f(cur, u):\n    cur.execute("SELECT " + u)\n'

    def test_llm_suggestion_used_and_prompt_is_hardened(self):
        llm = FakeLLM("Bind the value with a placeholder.")
        r = Orchestrator(llm).review(self.CODE, "a.py")
        self.assertEqual(r["findings"][0]["suggestion"], "Bind the value with a placeholder.")
        system, prompt = llm.calls[0]
        self.assertIn("untrusted", system)
        self.assertIn("<code>", prompt)
        self.assertEqual(r["llm"], "fake")

    def test_llm_failure_falls_back_to_knowledge_base(self):
        r = Orchestrator(FakeLLM(fail=True)).review(self.CODE, "a.py")
        self.assertIn("parameterised", r["findings"][0]["suggestion"])

    def test_llm_calls_are_bounded(self):
        llm = FakeLLM()
        code = "\n".join(f'cur.execute("q" + a{i})' for i in range(20))
        Orchestrator(llm).review(code, "a.py")
        self.assertLessEqual(len(llm.calls), 5)


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(Orchestrator(), port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, body, raw=None):
        data = raw if raw is not None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + "/api/review", data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as res:
                return res.status, json.load(res)
        except urllib.error.HTTPError as err:
            return err.code, json.load(err)

    def test_review_endpoint(self):
        code, body = self.post({"code": "eval(input())", "filename": "x.py"})
        self.assertEqual(code, 200)
        self.assertEqual(body["verdict"], "block")

    def test_bad_requests(self):
        self.assertEqual(self.post({"code": ""})[0], 422)
        self.assertEqual(self.post({})[0], 422)
        self.assertEqual(self.post(None, raw=b"not json")[0], 422)
        self.assertEqual(self.post(None, raw=b"[1]")[0], 422)

    def test_health_and_index(self):
        with urllib.request.urlopen(self.base + "/api/health") as res:
            self.assertEqual(json.load(res)["status"], "ok")
        with urllib.request.urlopen(self.base + "/") as res:
            self.assertIn(b"AgentReview", res.read())


if __name__ == "__main__":
    unittest.main()

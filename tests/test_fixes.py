"""Auto-fix tests. Run from the project root:  python3 -m unittest discover -s tests -v

Three ideas are tested here:
  1. each fixer produces exactly the expected text,
  2. the GATE rejects patches that break syntax, add findings or raise risk,
  3. quality rewrites are BEHAVIOUR-PRESERVING: old and new code are executed on the same inputs.
"""
import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["QUIET"] = "1"

from agentreview import FixEngine, Orchestrator, apply_to_file  # noqa: E402
from agentreview import fixes as fx  # noqa: E402
from agentreview.__main__ import main as cli_main  # noqa: E402
from devserver import create_server  # noqa: E402
from eval.dataset import CASES  # noqa: E402


def engine():
    return FixEngine(Orchestrator(semgrep=False))


def fixed(code, unsafe=True):
    return engine().fix(code, "t.py", include_unsafe=unsafe)


class FixerTextTests(unittest.TestCase):
    CASES = [
        ("BUG005", "def f(x):\n    return x == None\n", "def f(x):\n    return x is None\n"),
        ("BUG005", "def f(x):\n    return x != None\n", "def f(x):\n    return x is not None\n"),
        ("BUG004", 'def f(x):\n    return x is "a"\n', 'def f(x):\n    return x == "a"\n'),
        ("SEC005", "import yaml\nyaml.load(s)\n", "import yaml\nyaml.safe_load(s)\n"),
        ("SEC008", "app.run(debug=True)\n", "app.run(debug=False)\n"),
        ("SEC007", 'import requests\nrequests.get("https://x.io", verify=False)\n',
         'import requests\nrequests.get("https://x.io")\n'),
        ("SEC006", "import hashlib\nhashlib.md5(b)\n", "import hashlib\nhashlib.sha256(b)\n"),
        ("BUG001", "def f(x, acc=[]):\n    acc.append(x)\n    return acc\n",
         "def f(x, acc=None):\n    if acc is None:\n        acc = []\n    acc.append(x)\n    return acc\n"),
        ("BUG002", "try:\n    g()\nexcept:\n    h()\n", "try:\n    g()\nexcept Exception:\n    h()\n"),
        ("SEC001", 'db_password = "correct-horse-battery"\n', 'import os\ndb_password = os.environ["DB_PASSWORD"]\n'),
    ]

    def test_each_fixer(self):
        for rule, before, after in self.CASES:
            with self.subTest(rule=rule):
                result = fixed(before)
                self.assertEqual(result["patched"], after)
                self.assertIn(rule, [a["rule"] for a in result["applied"]])

    def test_mutable_default_respects_docstring_and_indent(self):
        code = 'class A:\n    def f(self, x, acc={}):\n        """Doc."""\n        acc[x] = 1\n        return acc\n'
        out = fixed(code)["patched"]
        self.assertIn('"""Doc."""\n        if acc is None:\n            acc = {}\n        acc[x] = 1', out)
        ast.parse(out)

    def test_secret_fix_adds_import_after_docstring(self):
        out = fixed('"""Module doc."""\nAPI_TOKEN = "supersecretvalue123"\n')["patched"]
        self.assertTrue(out.startswith('"""Module doc."""\nimport os\n'))

    def test_existing_import_is_not_duplicated(self):
        out = fixed('import os\ndb_password = "correct-horse-battery"\n')["patched"]
        self.assertEqual(out.count("import os"), 1)


class SafetyTests(unittest.TestCase):
    def test_risky_fixes_are_held_back_by_default(self):
        code = "import hashlib\nh = hashlib.md5(b'x')\n"
        r = fixed(code, unsafe=False)
        self.assertFalse(r["changed"])
        self.assertEqual([h["rule"] for h in r["held_back"]], ["SEC006"])
        self.assertTrue(fixed(code, unsafe=True)["changed"])

    def test_safe_fix_applies_without_the_flag(self):
        r = fixed("def f(x):\n    return x == None\n", unsafe=False)
        self.assertTrue(r["changed"])
        self.assertEqual(r["held_back"], [])

    def test_clean_code_is_untouched(self):
        r = fixed("def add(a, b):\n    return a + b\n")
        self.assertFalse(r["changed"])
        self.assertEqual(r["diff"], "")

    def test_unparseable_code_is_untouched(self):
        r = fixed("def f(:\n    pass\n")
        self.assertFalse(r["changed"])

    def test_fixing_twice_changes_nothing_more(self):
        """Idempotent: the first run reaches a fixed point."""
        code = "def f(x, a=[]):\n    return x == None\n"
        once = fixed(code)["patched"]
        self.assertFalse(fixed(once)["changed"])

    def test_after_fix_the_risk_never_goes_up(self):
        for name, filename, code, _ in CASES:
            if not filename.endswith(".py"):
                continue
            with self.subTest(case=name):
                r = fixed(code)
                self.assertLessEqual(r["after"]["risk_score"], r["before"]["risk_score"])
                compile(r["patched"], name, "exec") if r["changed"] else None

    def test_every_fixer_in_the_eval_set_leaves_valid_python(self):
        for name, filename, code, _ in CASES:
            if filename.endswith(".py") and name != "syntax_error":
                with self.subTest(case=name):
                    ast.parse(fixed(code)["patched"])


class GateTests(unittest.TestCase):
    """The gate is the safety net: a buggy fixer must be caught, not trusted."""

    def run_with_broken_fixer(self, fixer):
        original = fx.FIXERS["BUG005"]
        fx.FIXERS["BUG005"] = fixer
        try:
            return fixed("def f(x):\n    return x == None\n")
        finally:
            fx.FIXERS["BUG005"] = original

    def test_patch_that_breaks_syntax_is_rejected(self):
        def bad(f, lines, tree):
            return fx.Fix("BUG005", f.line, "broken", [fx.Edit(f.line, f.line, ["    return x is ("])])
        self.assertFalse(self.run_with_broken_fixer(bad)["changed"])

    def test_patch_that_does_nothing_useful_is_rejected(self):
        def noop(f, lines, tree):
            return fx.Fix("BUG005", f.line, "no change to the flaw", [fx.Edit(f.line, f.line, ["    return x  == None"])])
        self.assertFalse(self.run_with_broken_fixer(noop)["changed"])

    def test_patch_that_introduces_a_new_finding_is_rejected(self):
        def sneaky(f, lines, tree):
            return fx.Fix("BUG005", f.line, "adds eval", [fx.Edit(f.line, f.line, ["    return eval(x)"])])
        self.assertFalse(self.run_with_broken_fixer(sneaky)["changed"])

    def test_new_info_note_does_not_block_a_fix(self):
        """Growing a function past 5 lines adds an info 'no docstring' note; that must not veto the fix."""
        code = "def get(conn, name, cache=[]):\n    cur = conn.cursor()\n    cur.run(name)\n    return cur\n"
        before = Orchestrator(semgrep=False).review(code, "t.py")
        self.assertNotIn("STY005", [f["rule"] for f in before["findings"]])
        r = fixed(code)
        self.assertIn("BUG001", [a["rule"] for a in r["applied"]])
        self.assertIn("STY005", [f["rule"] for f in Orchestrator(semgrep=False).review(r["patched"], "t.py")["findings"]])

    def test_gate_function_conditions(self):
        base = {"verdict": "changes_requested", "risk_score": 30,
                "findings": [{"rule": "A", "severity": "medium"}, {"rule": "B", "severity": "low"}]}
        ok = {"verdict": "approve", "risk_score": 10, "findings": [{"rule": "B", "severity": "low"}]}
        self.assertTrue(fx.passes_gate(base, ok, "A"))
        worse = dict(ok, risk_score=31)
        self.assertFalse(fx.passes_gate(base, worse, "A"))
        new = dict(ok, findings=[{"rule": "B", "severity": "low"}, {"rule": "C", "severity": "medium"}])
        self.assertFalse(fx.passes_gate(base, new, "A"))
        info_only = dict(ok, findings=[{"rule": "B", "severity": "low"}, {"rule": "C", "severity": "info"}])
        self.assertTrue(fx.passes_gate(base, info_only, "A"))
        still_there = dict(ok, findings=[{"rule": "A", "severity": "medium"}, {"rule": "B", "severity": "low"}])
        self.assertFalse(fx.passes_gate(base, still_there, "A"))
        broken = {"verdict": "block", "risk_score": 53, "findings": [{"rule": "BUG009", "severity": "high"}]}
        self.assertFalse(fx.passes_gate(base, broken, "A"))


class BehaviourPreservedTests(unittest.TestCase):
    """Run the original and the patched code on the same inputs; results must be identical."""

    def both(self, code, call):
        patched = fixed(code)["patched"]
        self.assertNotEqual(patched, code, "expected a fix to apply")
        results = []
        for source in (code, patched):
            ns = {}
            exec(compile(source, "x", "exec"), ns)
            results.append(call(ns))
        self.assertEqual(results[0], results[1])

    def test_sum_loop(self):
        code = "def total(xs):\n    total = 0\n    for x in xs:\n        total += x\n    return total\n"
        self.both(code, lambda ns: [ns["total"](v) for v in ([], [1, 2, 3], [0.5, 0.25])])

    def test_list_comprehension_with_condition(self):
        code = ("def f(xs):\n    out = []\n    for x in xs:\n        if x % 2:\n"
                "            out.append(x * 3)\n    return out\n")
        self.both(code, lambda ns: [ns["f"](v) for v in ([], [1, 2, 3, 4, 5])])

    def test_any_flag(self):
        code = ("def f(xs):\n    found = False\n    for x in xs:\n        if x < 0:\n"
                "            found = True\n            break\n    return found\n")
        self.both(code, lambda ns: [ns["f"](v) for v in ([], [1], [1, -1], [-5, 2])])

    def test_range_len_loop(self):
        code = ("def f(xs):\n    seen = []\n    for i in range(len(xs)):\n"
                "        seen.append(xs[i])\n    return seen\n")
        patched = fixed(code)["patched"]
        # the append loop becomes a comprehension; either way the output must match
        ns1, ns2 = {}, {}
        exec(code, ns1)
        exec(patched, ns2)
        self.assertEqual(ns1["f"]([3, 4]), ns2["f"]([3, 4]))

    def test_quality_fix_is_reindented_inside_nested_code(self):
        code = ("class A:\n    def f(self, xs):\n        total = 0\n        for x in xs:\n"
                "            total += x\n        return total\n")
        patched = fixed(code)["patched"]
        self.assertIn("        total = sum(x for x in xs)", patched)
        ast.parse(patched)

    def test_comment_inside_block_is_flagged_as_unsafe(self):
        code = ("def f(xs):\n    total = 0\n    for x in xs:\n        # keep this note\n"
                "        total += x\n    return total\n")
        r = fixed(code, unsafe=False)
        self.assertFalse(r["changed"])
        self.assertEqual(r["held_back"][0]["rule"], "QUAL004")
        self.assertIn("Comments", r["held_back"][0]["note"])
        self.assertTrue(fixed(code, unsafe=True)["changed"])

    def test_template_quality_rules_are_not_auto_applied(self):
        code = "import sys\na = sys.argv[1]\nb = sys.argv[2]\n"
        self.assertFalse(fixed(code)["changed"])


class ApplyToFileTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "m.py")

    def tearDown(self):
        self.dir.cleanup()

    def write(self, text, newline="\n"):
        with open(self.path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text.replace("\n", newline))

    def read(self, path=None):
        with open(path or self.path, encoding="utf-8", newline="") as fh:
            return fh.read()

    def test_backup_then_write(self):
        self.write("x = 1\n")
        backup = apply_to_file(self.path, "x = 1\n", "x = 2\n")
        self.assertEqual(self.read(), "x = 2\n")
        self.assertEqual(self.read(backup), "x = 1\n")

    def test_backups_are_never_overwritten(self):
        self.write("a\n")
        first = apply_to_file(self.path, "a\n", "b\n")
        second = apply_to_file(self.path, "b\n", "c\n")
        self.assertNotEqual(first, second)
        self.assertEqual(self.read(first), "a\n")
        self.assertEqual(self.read(second), "b\n")

    def test_refuses_when_file_changed_since_review(self):
        self.write("new content\n")
        with self.assertRaises(RuntimeError):
            apply_to_file(self.path, "old content\n", "patched\n")
        self.assertEqual(self.read(), "new content\n")
        self.assertFalse(os.path.exists(self.path + ".bak"))

    def test_windows_line_endings_are_kept(self):
        self.write("x = 1\ny = 2\n", newline="\r\n")
        apply_to_file(self.path, "x = 1\ny = 2\n", "x = 1\ny = 3\n")
        self.assertEqual(self.read(), "x = 1\r\ny = 3\r\n")


class CliTests(unittest.TestCase):
    CODE = "def f(x, acc=[]):\n    acc.append(x)\n    return x == None\n"

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.dir.name, "m.py")
        with open(self.path, "w", encoding="utf-8", newline="") as fh:
            fh.write(self.CODE)

    def tearDown(self):
        self.dir.cleanup()

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli_main([self.path, *args])
        return code, out.getvalue(), err.getvalue()

    def test_fix_shows_diff_and_writes_nothing(self):
        _, out, _ = self.run_cli("--fix")
        self.assertIn("+def f(x, acc=None):", out)
        self.assertIn("nothing written", out)
        with open(self.path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.CODE)
        self.assertFalse(os.path.exists(self.path + ".bak"))

    def test_apply_writes_with_backup(self):
        code, out, _ = self.run_cli("--apply")
        self.assertIn("Backup saved as", out)
        with open(self.path, encoding="utf-8") as fh:
            self.assertIn("acc=None", fh.read())
        with open(self.path + ".bak", encoding="utf-8") as fh:
            self.assertEqual(fh.read(), self.CODE)
        self.assertEqual(code, 0)

    def test_non_python_and_broken_files_are_explained(self):
        js = os.path.join(self.dir.name, "a.js")
        with open(js, "w") as fh:
            fh.write("el.innerHTML = s;\n")
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            cli_main([js, "--fix"])
        self.assertIn("only available for Python", err.getvalue())
        with open(self.path, "w") as fh:
            fh.write("def f(:\n")
        _, _, err = self.run_cli("--fix")
        self.assertIn("does not parse", err)


class FixApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = create_server(Orchestrator(semgrep=False), port=0)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def post(self, body):
        req = urllib.request.Request(self.base + "/api/fix", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as res:
                return res.status, json.load(res)
        except urllib.error.HTTPError as err:
            return err.code, json.load(err)

    def test_fix_endpoint(self):
        code, body = self.post({"code": "def f(x):\n    return x == None\n", "filename": "a.py"})
        self.assertEqual(code, 200)
        self.assertTrue(body["changed"])
        self.assertIn("is None", body["patched"])
        self.assertIn("+    return x is None", body["diff"])

    def test_unsafe_flag(self):
        src = "import hashlib\nh = hashlib.md5(b'x')\n"
        self.assertFalse(self.post({"code": src})[1]["changed"])
        self.assertTrue(self.post({"code": src, "include_unsafe": True})[1]["changed"])

    def test_bad_input(self):
        self.assertEqual(self.post({"code": ""})[0], 422)
        self.assertEqual(self.post({})[0], 422)
        self.assertEqual(self.post({"code": "x" * 200_001})[0], 422)


if __name__ == "__main__":
    unittest.main()

"""Quality agent tests.

The key idea: a suggested rewrite is only worth showing if it BEHAVES THE SAME. For the rules whose
rewrite is a drop-in replacement we run the original and the rewritten code on the same input and
require identical output. The remaining rules suggest library usage, so there we check the
suggestion is valid Python and carries the right library information.
"""
import ast
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["QUIET"] = "1"

from agentreview import Orchestrator  # noqa: E402
from agentreview.models import Context  # noqa: E402
from agentreview.orchestrator import parse_python  # noqa: E402
from agentreview.quality import QualityAgent  # noqa: E402


def findings_for(code, rule=None):
    code = textwrap.dedent(code).lstrip("\n")
    tree, err = parse_python(code)
    assert err is None, err
    ctx = Context(code=code, filename="t.py", language="python", tree=tree)
    out = QualityAgent().analyze(ctx)
    return code, [f for f in out if rule is None or f.rule == rule]


def apply_rewrite(code, finding):
    """Replace the finding's lines with its suggestion, keeping the original indentation."""
    lines = code.splitlines()
    first = lines[finding.line - 1]
    indent = first[:len(first) - len(first.lstrip())]
    new = [indent + ln if ln.strip() else ln for ln in finding.suggestion.splitlines()]
    return "\n".join(lines[:finding.line - 1] + new + lines[finding.end_line:]) + "\n"


def run(code, arg):
    ns = {}
    exec(compile(code, "<snippet>", "exec"), ns)
    return ns["f"](arg)


class Equivalence(unittest.TestCase):
    """Original and rewritten code must return the same thing."""

    def check(self, code, rule, *inputs):
        code, found = findings_for(code, rule)
        self.assertEqual(len(found), 1, f"expected exactly one {rule}, got {len(found)}")
        rewritten = apply_rewrite(code, found[0])
        ast.parse(rewritten)                                  # still valid Python
        for arg in inputs:
            self.assertEqual(run(code, arg), run(rewritten, arg),
                             f"behaviour changed for {arg!r}\n--- rewrite ---\n{rewritten}")
        return found[0]

    def test_list_comprehension_with_filter(self):
        self.check("""
            def f(xs):
                out = []
                for x in xs:
                    if x > 2:
                        out.append(x * 2)
                return out
        """, "QUAL001", [], [1, 2, 3, 4], [5])

    def test_list_comprehension_without_filter_and_tuple_target(self):
        self.check("""
            def f(d):
                out = []
                for k, v in d.items():
                    out.append(f"{k}={v}")
                return out
        """, "QUAL001", {}, {"a": 1, "b": 2})

    def test_long_comprehension_is_wrapped_but_equivalent(self):
        found = self.check("""
            def f(rows):
                cleaned = []
                for row in rows:
                    if row is not None and len(row) > 3 and row.startswith("ab") and row != "abcdefghijklm":
                        cleaned.append(row.strip().lower().replace("a", "b").replace("c", "d") + "-suffix")
                return cleaned
        """, "QUAL001", [], ["abxyz ", None, "abcdefghijklm", "ab"])
        self.assertTrue(all(len(ln) <= 100 for ln in found.suggestion.splitlines()))

    def test_sum_accumulator(self):
        self.check("""
            def f(xs):
                total = 0
                for x in xs:
                    total += x * 2
                return total
        """, "QUAL004", [], [1, 2, 3])

    def test_sum_accumulator_with_condition(self):
        self.check("""
            def f(xs):
                total = 0
                for x in xs:
                    if x % 2 == 0:
                        total += x
                return total
        """, "QUAL004", [], [1, 2, 3, 4])

    def test_string_join_accumulator(self):
        self.check("""
            def f(words):
                s = ""
                for w in words:
                    s += w.upper()
                return s
        """, "QUAL004", [], ["a", "bc"])

    def test_any_flag_loop(self):
        self.check("""
            def f(xs):
                found = False
                for x in xs:
                    if x < 0:
                        found = True
                        break
                return found
        """, "QUAL005", [], [1, 2], [1, -1, 3])

    def test_range_len_pure_reads_become_direct_iteration(self):
        found = self.check("""
            def f(items):
                seen = []
                for i in range(len(items)):
                    seen.append(items[i] + 1)
                return seen
        """, "QUAL003", [], [1, 2, 3])
        self.assertIn("for item in items", found.suggestion)

    def test_range_len_with_index_use_becomes_enumerate(self):
        found = self.check("""
            def f(items):
                seen = []
                for i in range(len(items)):
                    seen.append((i, items[i]))
                return seen
        """, "QUAL003", [], ["a", "b"])
        self.assertIn("enumerate(items)", found.suggestion)

    def test_range_len_with_write_keeps_the_index(self):
        found = self.check("""
            def f(items):
                items = list(items)
                for i in range(len(items)):
                    items[i] = items[i] * 2
                return items
        """, "QUAL003", [1, 2, 3])
        # `items` is re-assigned before the loop, which is fine; the write needs the index
        self.assertIn("enumerate", found.suggestion)


class NoFalsePositives(unittest.TestCase):
    """Cases that LOOK similar but would change behaviour if rewritten."""

    def none(self, code, rule):
        _, found = findings_for(code, rule)
        self.assertEqual(found, [], f"{rule} should not fire:\n{textwrap.dedent(code)}")

    def test_list_read_inside_loop(self):
        self.none("""
            def f(xs):
                out = []
                for x in xs:
                    if x not in out:
                        out.append(x)
                return out
        """, "QUAL001")

    def test_two_statements_in_loop(self):
        self.none("""
            def f(xs):
                out = []
                for x in xs:
                    print(x)
                    out.append(x)
                return out
        """, "QUAL001")

    def test_loop_with_else(self):
        self.none("""
            def f(xs):
                out = []
                for x in xs:
                    out.append(x)
                else:
                    out.append(0)
                return out
        """, "QUAL001")

    def test_init_not_directly_before_loop(self):
        self.none("""
            def f(xs):
                out = []
                print("start")
                for x in xs:
                    out.append(x)
                return out
        """, "QUAL001")

    def test_accumulator_used_in_its_own_expression(self):
        self.none("""
            def f(xs):
                total = 0
                for x in xs:
                    total += total + x
                return total
        """, "QUAL004")

    def test_accumulator_with_nonzero_start(self):
        self.none("""
            def f(xs):
                total = 10
                for x in xs:
                    total += x
                return total
        """, "QUAL004")

    def test_flag_loop_without_break_has_side_effects_so_any_would_change_behaviour(self):
        # real shape found in the standard library (asyncio/tasks.py): cancel() must run on EVERY child
        self.none("""
            def f(children):
                ret = False
                for child in children:
                    if child.cancel():
                        ret = True
                return ret
        """, "QUAL005")

    def test_loop_variable_read_after_the_loop_blocks_every_loop_rewrite(self):
        # a for-loop variable survives the loop; a comprehension's does not
        self.none("""
            def f(xs):
                out = []
                for x in xs:
                    out.append(x + 1)
                return out, x
        """, "QUAL001")
        self.none("""
            def f(xs):
                total = 0
                for x in xs:
                    total += x
                print(x)
                return total
        """, "QUAL004")
        self.none("""
            def f(xs):
                found = False
                for x in xs:
                    if x < 0:
                        found = True
                        break
                return found, x
        """, "QUAL005")
        self.none("""
            def f(items):
                for i in range(len(items)):
                    print(items[i])
                return i
        """, "QUAL003")

    def test_same_name_used_only_in_another_function_does_not_block(self):
        _, found = findings_for("""
            def g(x):
                return x

            def f(xs):
                out = []
                for x in xs:
                    out.append(x + 1)
                return out
        """, "QUAL001")
        self.assertEqual(len(found), 1)

    def test_flag_loop_without_matching_shape(self):
        self.none("""
            def f(xs):
                found = False
                for x in xs:
                    if x < 0:
                        found = True
                        print(x)
                return found
        """, "QUAL005")

    def test_range_len_where_index_is_not_a_read(self):
        self.none("""
            def f(items):
                for i in range(len(items)):
                    print(i)
        """, "QUAL003")

    def test_range_len_when_sequence_is_reassigned(self):
        self.none("""
            def f(items):
                for i in range(len(items)):
                    items = items[1:]
                    print(items[i])
        """, "QUAL003")

    def test_dataclass_not_suggested_for_decorated_or_logic_heavy_or_mutable(self):
        for code in ("""
            from dataclasses import dataclass
            @dataclass
            class A:
                def __init__(self, a, b):
                    self.a = a
                    self.b = b
        """, """
            class B:
                def __init__(self, a, b):
                    self.a = a
                    self.b = b * 2
        """, """
            class C:
                def __init__(self, a, b=[]):
                    self.a = a
                    self.b = b
        """, """
            class D(Base):
                def __init__(self, a, b):
                    self.a = a
                    self.b = b
        """, """
            class E:
                def __init__(self, a):
                    self.a = a
        """):
            self.none(code, "QUAL007")

    def test_single_argv_use_is_fine(self):
        self.none("import sys\nname = sys.argv[1]\n", "QUAL009")

    def test_clean_idiomatic_code_gets_no_suggestions(self):
        _, found = findings_for("""
            from dataclasses import dataclass

            @dataclass
            class P:
                x: int
                y: int

            def f(xs):
                return [x * 2 for x in xs if x > 1]

            def g(xs):
                return sum(x for x in xs)
        """)
        self.assertEqual(found, [])


class LibrarySuggestions(unittest.TestCase):
    def test_dataclass_suggestion_is_valid_and_keeps_annotations_and_defaults(self):
        code, found = findings_for("""
            class User:
                def __init__(self, name: str, age: int, active=True):
                    self.name = name
                    self.age = age
                    self.active = active
        """, "QUAL007")
        self.assertEqual(len(found), 1)
        f = found[0]
        ast.parse(f.suggestion)
        self.assertIn("name: str", f.suggestion)
        self.assertIn("age: int", f.suggestion)
        self.assertIn("active: Any = True", f.suggestion)
        self.assertEqual(f.library, {"name": "dataclasses", "kind": "stdlib", "install": ""})

    def test_counter_suggestion(self):
        code, found = findings_for("""
            def f(words):
                counts = {}
                for w in words:
                    if w in counts:
                        counts[w] += 1
                    else:
                        counts[w] = 1
        """, "QUAL002")
        self.assertEqual(len(found), 1)
        ast.parse(found[0].suggestion)
        self.assertIn("defaultdict(int)", found[0].suggestion)
        self.assertEqual(found[0].library["kind"], "stdlib")

    def test_retry_loop_suggests_tenacity_with_the_real_numbers(self):
        code, found = findings_for("""
            import time

            def f(call):
                for attempt in range(4):
                    try:
                        return call()
                    except Exception:
                        time.sleep(3)
        """, "QUAL006")
        self.assertEqual(len(found), 1)
        f = found[0]
        ast.parse(f.suggestion)
        self.assertIn("stop_after_attempt(4)", f.suggestion)
        self.assertIn("wait_fixed(3)", f.suggestion)
        self.assertEqual(f.library["kind"], "third-party")
        self.assertEqual(f.library["install"], "pip install tenacity")

    def test_already_imported_library_is_not_told_to_install(self):
        code, found = findings_for("""
            import time
            import tenacity

            def f(call):
                while True:
                    try:
                        return call()
                    except Exception:
                        time.sleep(1)
        """, "QUAL006")
        self.assertEqual(found[0].library["install"], "already imported in this file")

    def test_sleep_outside_an_except_block_is_not_a_retry_loop(self):
        _, found = findings_for("""
            import time

            def f(items):
                for item in items:
                    try:
                        print(item)
                    except Exception:
                        pass
                    time.sleep(1)
        """, "QUAL006")
        self.assertEqual(found, [])

    def test_nested_retry_loops_report_once(self):
        _, found = findings_for("""
            import time

            def f(call):
                for a in range(3):
                    for b in range(2):
                        try:
                            return call()
                        except Exception:
                            time.sleep(1)
        """, "QUAL006")
        self.assertEqual(len(found), 1)

    def test_urllib_suggests_requests(self):
        for code in ("import urllib.request\nr = urllib.request.urlopen('http://x.test/a')\n",
                     "from urllib.request import urlopen\nr = urlopen('http://x.test/a')\n"):
            _, found = findings_for(code, "QUAL008")
            self.assertEqual(len(found), 1)
            ast.parse(found[0].suggestion)
            self.assertIn("timeout=10", found[0].suggestion)
            self.assertIn("http://x.test/a", found[0].suggestion)
            self.assertEqual(found[0].library["name"], "requests")

    def test_a_locally_defined_urlopen_is_not_flagged(self):
        _, found = findings_for("def urlopen(x):\n    return x\n\nurlopen('a')\n", "QUAL008")
        self.assertEqual(found, [])

    def test_argv_suggests_argparse_with_one_argument_per_index(self):
        _, found = findings_for("import sys\na = sys.argv[1]\nb = sys.argv[2]\nc = sys.argv[3]\n", "QUAL009")
        self.assertEqual(len(found), 1)
        ast.parse(found[0].suggestion)
        self.assertEqual(found[0].suggestion.count("add_argument"), 3)
        self.assertEqual(found[0].library["name"], "argparse")


class PipelineBehaviour(unittest.TestCase):
    CODE = textwrap.dedent("""
        def f(xs):
            out = []
            for x in xs:
                out.append(x + 1)
            return out
    """).lstrip("\n")

    def test_quality_findings_never_change_risk_score_or_verdict(self):
        risky = "import os\ndef run(c):\n    os.system(c)\n" + self.CODE
        with_q = Orchestrator(quality=True).review(risky, "t.py")
        without_q = Orchestrator(quality=False).review(risky, "t.py")
        self.assertIn("QUAL001", {f["rule"] for f in with_q["findings"]})
        self.assertNotIn("QUAL001", {f["rule"] for f in without_q["findings"]})
        self.assertEqual((with_q["risk_score"], with_q["verdict"]),
                         (without_q["risk_score"], without_q["verdict"]))

    def test_quality_only_code_is_approve_with_notes_and_zero_risk(self):
        r = Orchestrator().review(self.CODE, "t.py")
        self.assertEqual((r["verdict"], r["risk_score"]), ("approve_with_notes", 0))
        f = next(x for x in r["findings"] if x["rule"] == "QUAL001")
        self.assertEqual((f["agent"], f["severity"], f["line"], f["end_line"]), ("quality", "info", 2, 4))
        self.assertIn("for x in xs", f["snippet"])

    def test_quality_does_not_corroborate_a_security_finding_on_the_same_line(self):
        code = "import os\ndef f(cmds):\n    out = []\n    for c in cmds:\n        out.append(os.system(c))\n    return out\n"
        r = Orchestrator().review(code, "t.py")
        sec = [f for f in r["findings"] if f["agent"] == "security"]
        self.assertTrue(sec)
        for f in sec:
            self.assertNotIn("quality", f["corroborated_by"])

    def test_off_switch(self):
        self.assertNotIn("quality", Orchestrator(quality=False).agents)
        self.assertIn("quality", Orchestrator().agents)

    def test_javascript_and_broken_python_are_skipped_not_crashed(self):
        js = Orchestrator().review("const a = [];\nfor (const x of xs) { a.push(x); }\n", "a.js")
        self.assertNotIn("quality", {a["name"] for a in js["agents"]})
        bad = Orchestrator().review("def f(:\n  pass\n", "a.py")
        self.assertNotIn("quality", {a["name"] for a in bad["agents"]})

    def test_cli_prints_multiline_fix_and_library(self):
        code = ("import sys\na = sys.argv[1]\nb = sys.argv[2]\n")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "s.py")
            with open(path, "w") as fh:
                fh.write(code)
            root = os.path.join(os.path.dirname(__file__), "..")
            out = subprocess.run([sys.executable, "-m", "agentreview", path], cwd=root,
                                 capture_output=True, text=True, env={**os.environ, "QUIET": "1"}).stdout
        self.assertIn("QUAL009", out)
        self.assertIn("library: argparse (standard library, nothing to install)", out)
        self.assertIn("                parser = argparse.ArgumentParser()", out)   # continuation lines indented


if __name__ == "__main__":
    unittest.main()

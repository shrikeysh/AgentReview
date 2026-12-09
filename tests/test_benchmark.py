import unittest
from eval.benchmark import score

LABELS = {"project": "t", "vulnerabilities": [
    {"file": "a.py", "line": 10, "cwe": ["CWE-89"], "scope": "pattern", "what": "sqli"},
    {"file": "a.py", "line": 20, "cwe": ["CWE-798"], "scope": "pattern", "what": "secret"},
    {"file": "b.py", "line": 5, "cwe": ["CWE-352"], "scope": "logic", "what": "csrf"},
    {"file": "b.py", "line": 9, "cwe": ["CWE-307"], "scope": "logic", "what": "brute"}],
    "acceptable": [{"file": "b.py", "line": 30, "note": "fine"}]}


def f(line, cwe, rule="R"):
    return {"agent": "security", "rule": rule, "line": line, "cwe": cwe, "title": "t"}


class ScoreTests(unittest.TestCase):
    def test_precision_recall_math(self):
        # 10 flagged, 8 real, 16 real in total would be P=0.8 R=0.5; here a small version:
        found = {"a.py": [f(10, "CWE-89"), f(20, "CWE-798"), f(40, "CWE-1")], "b.py": [f(5, "CWE-352")]}
        r = score(LABELS, found)
        self.assertEqual((r["tp"], r["fp"], r["fn"]), (3, 1, 1))
        self.assertEqual(r["precision"], 0.75)
        self.assertEqual(r["recall"], 0.75)

    def test_wrong_cwe_is_near_miss_not_tp(self):
        r = score(LABELS, {"a.py": [f(10, "CWE-78")]})
        self.assertEqual(r["tp"], 0)
        self.assertEqual(len(r["near_misses"]), 1)

    def test_one_finding_cannot_match_two_labels(self):
        labels = {"project": "t", "vulnerabilities": [
            {"file": "a.py", "line": 10, "cwe": ["CWE-89"], "scope": "pattern", "what": "x"},
            {"file": "a.py", "line": 11, "cwe": ["CWE-89"], "scope": "pattern", "what": "y"}]}
        r = score(labels, {"a.py": [f(10, "CWE-89")]})
        self.assertEqual((r["tp"], r["fn"]), (1, 1))

    def test_acceptable_lines_are_not_false_positives(self):
        r = score(LABELS, {"b.py": [f(30, "CWE-1")]})
        self.assertEqual((r["fp"], r["ignored_acceptable"]), (0, 1))

    def test_cwe_with_title_text_still_matches(self):
        r = score(LABELS, {"a.py": [f(10, "CWE-89: SQL Injection")]})
        self.assertEqual(r["tp"], 1)

    def test_scope_split(self):
        r = score(LABELS, {"a.py": [f(10, "CWE-89")]})
        self.assertEqual(r["by_scope"]["pattern"]["recall"], 0.5)
        self.assertEqual(r["by_scope"]["logic"]["recall"], 0.0)

    def test_empty_findings_gives_zero_recall_and_no_precision(self):
        r = score(LABELS, {})
        self.assertEqual(r["recall"], 0.0)
        self.assertIsNone(r["precision"])


if __name__ == "__main__":
    unittest.main()

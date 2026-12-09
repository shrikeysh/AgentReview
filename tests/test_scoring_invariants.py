"""Invariants the Judge must satisfy for ANY input, not just hand-picked examples.

An example test says "this input gives this output". An invariant test says "this relationship
always holds", and checks it over a whole grid of inputs. That is how a 'block' verdict with a
risk score of 5/100 gets caught: no single example needs to anticipate it.
"""
import itertools
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ["QUIET"] = "1"

from agentreview.models import Finding, SEVERITY_ORDER  # noqa: E402
from agentreview.orchestrator import Judge  # noqa: E402

SEVERITIES = ["critical", "high", "medium", "low", "info"]
CONFIDENCES = [0.5, 0.6, 0.8, 0.99]
# the lowest score each verdict is allowed to carry. 'approve_with_notes' may be 0 on purpose:
# an info-only finding is worth mentioning but adds no risk (SEVERITY_WEIGHT['info'] == 0).
VERDICT_MIN_SCORE = {"block": 50, "changes_requested": 25, "approve_with_notes": 0, "approve": 0}


def _finding(i, severity, confidence):
    # a distinct (rule, line) per finding so the judge's de-duplication keeps them all
    return Finding(agent="a", rule=f"R{i}", severity=severity, line=i + 1, title="t",
                   confidence=confidence)


def _grid():
    """Every multiset of up to 3 findings drawn from severity x confidence."""
    options = list(itertools.product(SEVERITIES, CONFIDENCES))
    for n in range(0, 4):
        for combo in itertools.combinations_with_replacement(options, n):
            yield [_finding(i, s, c) for i, (s, c) in enumerate(combo)]


class ScoringInvariants(unittest.TestCase):
    def test_verdict_never_contradicts_score(self):
        checked = 0
        for findings in _grid():
            d = Judge().decide(findings)
            checked += 1
            self.assertGreaterEqual(
                d["risk_score"], VERDICT_MIN_SCORE[d["verdict"]],
                f"{d['verdict']} with score {d['risk_score']} for "
                f"{[(f.severity, f.confidence) for f in findings]}")
            self.assertLessEqual(d["risk_score"], 100)
        self.assertGreater(checked, 1000)  # make sure the grid really ran

    def test_worst_finding_sets_a_floor(self):
        floor = Judge.SCORE_FLOOR
        for findings in _grid():
            d = Judge().decide(findings)
            kept = d["findings"]
            if not kept:
                continue
            worst = max(kept, key=lambda f: SEVERITY_ORDER[f.severity]).severity
            self.assertGreaterEqual(d["risk_score"], floor.get(worst, 0))

    def test_adding_a_finding_never_lowers_the_score(self):
        extra = _finding(99, "low", 0.8)
        for findings in _grid():
            before = Judge().decide(findings)["risk_score"]
            after = Judge().decide(findings + [extra])["risk_score"]
            self.assertGreaterEqual(after, before)


if __name__ == "__main__":
    unittest.main()

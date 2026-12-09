"""Score AgentReview against the labelled cases.

Run from the project root:   python3 -m eval.run_eval
Counts a rule id per case: found+expected = TP, found+unexpected = FP, expected+missed = FN.
Info-level style notes are ignored because the cases don't label them.
"""
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentreview import Orchestrator  # noqa: E402
from eval.dataset import CASES  # noqa: E402


def evaluate():
    orch = Orchestrator()
    tp, fp, fn = Counter(), Counter(), Counter()
    misses = []
    for name, filename, code, expected in CASES:
        report = orch.review(code, filename)
        found = {f["rule"] for f in report["findings"] if f["severity"] != "info"}
        for rule in found & expected:
            tp[rule] += 1
        for rule in found - expected:
            fp[rule] += 1
            misses.append(f"false positive  {name}: {rule}")
        for rule in expected - found:
            fn[rule] += 1
            misses.append(f"false negative  {name}: {rule}")
    return tp, fp, fn, misses


def ratio(a, b):
    return a / b if b else 1.0


def main():
    tp, fp, fn, misses = evaluate()
    rules = sorted(set(tp) | set(fp) | set(fn))
    print(f"{'rule':8} {'TP':>3} {'FP':>3} {'FN':>3} {'precision':>10} {'recall':>8}")
    for r in rules:
        print(f"{r:8} {tp[r]:>3} {fp[r]:>3} {fn[r]:>3} {ratio(tp[r], tp[r] + fp[r]):>10.2f} {ratio(tp[r], tp[r] + fn[r]):>8.2f}")
    T, P, N = sum(tp.values()), sum(fp.values()), sum(fn.values())
    prec, rec = ratio(T, T + P), ratio(T, T + N)
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
    print(f"\n{len(CASES)} cases | precision {prec:.2f} | recall {rec:.2f} | F1 {f1:.2f}")
    for line in misses:
        print(" ", line)
    return 0 if not misses else 1


if __name__ == "__main__":
    sys.exit(main())

"""Honest benchmark: run the reviewer on a labelled project and report precision / recall.

Rules that keep the numbers honest:
  * Labels are written by reading the source, never from the tool's output.
  * Only SECURITY agents are scored (style/quality findings are suggestions, not vulnerabilities).
  * A finding is a true positive only if it is in the same file, within LINE_TOLERANCE lines of a
    label, AND its CWE is one the label accepts. Right line but wrong CWE is listed as a "near miss"
    for you to read, not silently counted.
  * A finding that matches nothing and is not on the 'acceptable' list is a false positive.
  * Recall is reported overall AND split by scope, because a pattern scanner is not expected to find
    design flaws ('logic'); quoting only the flattering number would be misleading.

Run:  python -m eval.benchmark --labels eval/labels/vulpy_bad.json --root C:\\path\\to\\vulpy\\bad
"""
import argparse
import json
import os

SECURITY_AGENTS = {"security", "semgrep"}
LINE_TOLERANCE = 1


def _cwes(text):
    """'CWE-89' or 'CWE-89: SQL injection' -> {'CWE-89'}"""
    import re
    return set(re.findall(r"CWE-\d+", text or ""))


def score(labels, findings_by_file):
    """labels: parsed JSON. findings_by_file: {file: [finding dict]}. Returns a result dict."""
    vulns, acceptable = labels["vulnerabilities"], labels.get("acceptable", [])
    used = set()                      # (file, index) of findings already matched
    tp, fn, near = [], [], []
    for v in vulns:
        found = None
        for i, f in enumerate(findings_by_file.get(v["file"], [])):
            if (v["file"], i) in used:
                continue
            if abs(f["line"] - v["line"]) > LINE_TOLERANCE and not (f.get("end_line") and f["line"] <= v["line"] <= f["end_line"]):
                continue
            if _cwes(f.get("cwe")) & set(v["cwe"]):
                found = i
                break
        if found is not None:
            used.add((v["file"], found))
            tp.append(v)
        else:
            fn.append(v)
            for f in findings_by_file.get(v["file"], []):
                if abs(f["line"] - v["line"]) <= LINE_TOLERANCE:
                    near.append({"label": v, "finding": f})
    fp, ignored = [], []
    for file, findings in findings_by_file.items():
        for i, f in enumerate(findings):
            if (file, i) in used:
                continue
            if any(a["file"] == file and abs(a["line"] - f["line"]) <= LINE_TOLERANCE for a in acceptable):
                ignored.append((file, f))
            else:
                fp.append((file, f))

    def ratio(a, b):
        return round(a / b, 3) if b else None

    precision, recall = ratio(len(tp), len(tp) + len(fp)), ratio(len(tp), len(tp) + len(fn))
    f1 = round(2 * precision * recall / (precision + recall), 3) if precision and recall else None
    by_scope = {}
    for scope in sorted({v["scope"] for v in vulns}):
        total = sum(1 for v in vulns if v["scope"] == scope)
        hit = sum(1 for v in tp if v["scope"] == scope)
        by_scope[scope] = {"found": hit, "total": total, "recall": ratio(hit, total)}
    return {"tp": len(tp), "fp": len(fp), "fn": len(fn), "ignored_acceptable": len(ignored),
            "precision": precision, "recall": recall, "f1": f1, "by_scope": by_scope,
            "missed": fn, "false_positives": [{"file": a, **{k: b[k] for k in ("rule", "line", "title", "cwe")}} for a, b in fp],
            "near_misses": near}


def collect(orchestrator, root, files):
    out = {}
    for name in files:
        path = os.path.join(root, name)
        with open(path, encoding="utf-8", errors="replace") as fh:
            code = fh.read()
        report = orchestrator.review(code, name)
        out[name] = [f for f in report["findings"] if f["agent"] in SECURITY_AGENTS]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--labels", required=True)
    ap.add_argument("--root", required=True, help="folder containing the labelled files")
    ap.add_argument("--json", help="also write the full result here")
    ap.add_argument("--semgrep", action="store_true")
    args = ap.parse_args()
    from agentreview.orchestrator import Orchestrator
    with open(args.labels, encoding="utf-8") as fh:
        labels = json.load(fh)
    files = sorted({v["file"] for v in labels["vulnerabilities"]} | {a["file"] for a in labels.get("acceptable", [])})
    files = [f for f in files if os.path.exists(os.path.join(args.root, f))]
    result = score(labels, collect(Orchestrator(semgrep=args.semgrep), args.root, files))
    print(f"{labels['project']}: {len(labels['vulnerabilities'])} labelled vulnerabilities in {len(files)} files")
    print(f"  TP {result['tp']}  FP {result['fp']}  FN {result['fn']}  (acceptable, ignored: {result['ignored_acceptable']})")
    print(f"  precision {result['precision']}  recall {result['recall']}  F1 {result['f1']}")
    for scope, s in result["by_scope"].items():
        print(f"  recall on {scope}: {s['found']}/{s['total']} = {s['recall']}")
    print("\nFalse positives (read each one: is it really wrong, or is the label list incomplete?):")
    for f in result["false_positives"]:
        print(f"  {f['file']}:{f['line']}  {f['rule']}  {f['cwe']}  {f['title']}")
    print("\nNear misses (right place, different CWE):")
    for n in result["near_misses"]:
        print(f"  {n['label']['file']}:{n['label']['line']} wants {n['label']['cwe']}, tool said {n['finding']['rule']} {n['finding']['cwe']}")
    print("\nMissed:")
    for m in result["missed"]:
        print(f"  {m['file']}:{m['line']}  [{m['scope']}] {m['what']}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, default=str)


if __name__ == "__main__":
    main()

"""Command line: python -m agentreview path/to/file.py [--json]"""
import argparse
import json
import sys

from . import FixEngine, Orchestrator, apply_to_file, llm_from_env

ICON = {"critical": "[CRIT]", "high": "[HIGH]", "medium": "[MED ]", "low": "[LOW ]", "info": "[INFO]"}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentreview", description="Multi-agent code review")
    parser.add_argument("path", help="file to review")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    parser.add_argument("--semgrep", action="store_true",
                        help="also run Semgrep (must be installed; same as SEMGREP_ENABLED=1)")
    parser.add_argument("--fix", action="store_true",
                        help="show a diff of validated automatic fixes (writes nothing)")
    parser.add_argument("--include-unsafe", action="store_true",
                        help="with --fix/--apply: also include fixes that change behaviour (hashes, TLS, secrets...)")
    parser.add_argument("--apply", action="store_true",
                        help="write the fixes to the file after saving a .bak backup (implies --fix)")
    args = parser.parse_args(argv)

    try:
        with open(args.path, encoding="utf-8") as fh:
            code = fh.read()
        report = Orchestrator(llm_from_env(), semgrep=True if args.semgrep else None).review(code, args.path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"{report['filename']}: {report['verdict'].upper()} (risk {report['risk_score']}/100) - {report['summary']}")
        for f in report["findings"]:
            cwe = f" {f['cwe']}" if f["cwe"] else ""
            where = f"{f['line']}-{f['end_line']}" if f.get("end_line", 0) > f["line"] else str(f["line"])
            print(f"  {ICON[f['severity']]} line {where:<4} {f['rule']}{cwe}  {f['title']}  ({f['agent']})")
            if f["suggestion"]:
                first, *rest = f["suggestion"].splitlines() or [""]
                print(f"           fix: {first}")
                for extra in rest:
                    print(f"                {extra}".rstrip())
            lib = f.get("library")
            if lib:
                how = "standard library, nothing to install" if lib["kind"] == "stdlib" else lib["install"]
                print(f"           library: {lib['name']} ({how})")
        # never let a failed or skipped tool look like "no findings"
        errors = {m["sender"]: m["content"] for m in report["trace"] if m["kind"] == "error"}
        for name, reason in errors.items():
            print(f"  warning: agent '{name}' failed, its findings are missing: {reason}", file=sys.stderr)
        for item in report["plan"]["skipped"]:
            if item["agent"] == "semgrep":
                print(f"  warning: semgrep skipped: {item['reason']}", file=sys.stderr)
    verdict = report["verdict"]
    if args.fix or args.apply:
        verdict = _run_fixes(args, code, report) or verdict
    return 1 if verdict == "block" else 0


def _run_fixes(args, code, report):
    """Print the fix diff (and optionally apply it). Returns the verdict of the resulting file."""
    if report["language"] != "python":
        print("  fix: automatic fixes are only available for Python files", file=sys.stderr)
        return None
    if report["verdict"] == "block" and any(f["rule"] == "BUG009" for f in report["findings"]):
        print("  fix: the file does not parse; fix the syntax error first", file=sys.stderr)
        return None
    result = FixEngine(Orchestrator(semgrep=False)).fix(code, args.path, include_unsafe=args.include_unsafe)
    print()
    if not result["changed"]:
        print("fix: no automatic fix passed the safety gate")
    else:
        print(result["diff"])
        print()
        for a in result["applied"]:
            tag = "" if a["safe"] else "  [changes behaviour]"
            print(f"  fixed line {a['line']:<4} {a['rule']}  {a['description']}{tag}")
            if a["note"]:
                print(f"             note: {a['note']}")
        b, a_ = result["before"], result["after"]
        print(f"  result: {b['verdict']} (risk {b['risk_score']}) -> {a_['verdict']} (risk {a_['risk_score']})")
    for h in result["held_back"]:
        print(f"  held back  {h['rule']} (line {h['line']} of the patched file): {h['description']} - "
              f"{h['note'] or 'changes behaviour'} (use --include-unsafe)")
    if args.apply and result["changed"]:
        try:
            backup = apply_to_file(args.path, code, result["patched"])
        except (OSError, RuntimeError) as exc:
            print(f"error: could not apply: {exc}", file=sys.stderr)
            return None
        print(f"  applied. Backup saved as {backup}")
        return result["after"]["verdict"]
    if result["changed"] and not args.apply:
        print("  nothing written. Re-run with --apply to write these changes (a backup is made first).")
    return None


if __name__ == "__main__":
    sys.exit(main())

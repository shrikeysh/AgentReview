"""Adds four general security rules to agentreview/agents.py (and makes the Explainer tolerate rules
that have no knowledge-base entry yet).

  SEC001 (extended)  hard-coded secret whose name ENDS in password/secret/token/api_key/..., including
                     config['SECRET_KEY'] = '...' and a bare  password = '...'   (min 6 characters)
  SEC011  CWE-338    random.* used to build a key / token / password / salt / nonce / OTP / session value
  SEC012  CWE-319    http:// URL (not localhost/loopback) passed to requests/httpx/urlopen
  SEC013  CWE-614 / CWE-1004   set_cookie() without Secure and/or HttpOnly (skips cookie deletion)

Safe by design: every anchor text must be found EXACTLY ONCE or nothing is written. A backup
(agents.py.bak_rules) is made first. Run from the project root:   python apply_security_rules.py
"""
import ast
import os
import shutil
import sys

AGENTS = os.path.join("agentreview", "agents.py")
ORCH = os.path.join("agentreview", "orchestrator.py")


def read(path):
    with open(path, "rb") as fh:
        raw = fh.read().decode("utf-8")
    return raw.replace("\r\n", "\n"), ("\r\n" if "\r\n" in raw else "\n")


def write(path, text, nl):
    with open(path, "wb") as fh:
        fh.write(text.replace("\n", nl).encode("utf-8"))


def replace_once(text, old, new, label):
    n = text.count(old)
    if n != 1:
        sys.exit(f"STOPPED, nothing written: anchor for '{label}' found {n} times (expected 1). "
                 f"Your agents.py differs from the version this patch was written for.")
    return text.replace(old, new)


HELPERS = '''
# --- added by apply_security_rules.py -------------------------------------------------------------
# A credential-like name that ENDS the name (password, SECRET_KEY, api_key ...), optionally inside a
# subscript such as config['SECRET_KEY'], assigned a string literal of 6+ characters.
SECRET_END_RE = re.compile(
    r"""(?i)\\b([A-Za-z0-9_]*(?:password|passwd|secret_?key|secret|api_?key|token|auth_?key|private_?key))["']?\\]?\\s*[:=]\\s*(['"])([^'"\\n]{6,})\\2"""
)
INSECURE_RANDOM = {"random.random", "random.randint", "random.randrange", "random.getrandbits",
                   "random.choice", "random.choices", "random.sample", "random.randbytes"}
SECURITY_WORDS = {"key", "token", "secret", "password", "passwd", "pwd", "salt", "nonce", "otp", "session",
                  "sessionid", "csrf", "apikey", "auth"}
HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen"}
LOOPBACK_RE = re.compile(r"^http://(localhost|127\\.\\d+\\.\\d+\\.\\d+|0\\.0\\.0\\.0|\\[::1\\])([:/]|$)", re.I)


def _is_security_name(name):
    low = name.lower()
    return any(w in low for w in ("password", "secret", "token")) or bool(set(low.split("_")) & SECURITY_WORDS)


def _leading_literal(node):
    """The text a string expression starts with ('http://x/{}'.format(a), f'http://x/{a}', 'http://x' + a)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr) and node.values and isinstance(node.values[0], ast.Constant):
        return str(node.values[0].value)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _leading_literal(node.left)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _leading_literal(node.func.value)
    return ""
# --------------------------------------------------------------------------------------------------
'''

LINE_RULE = '''            if not token and not any(f.rule == "SEC001" and f.line == no for f in out):
                m2 = SECRET_END_RE.search(raw)
                if m2 and not PLACEHOLDER_RE.search(m2.group(3)):
                    out.append(self._finding(ctx, "SEC001", "high", no,
                                             f"Hardcoded secret in '{m2.group(1)}'",
                                             "A credential-like name is assigned a string literal.", 0.8))
            if ctx.language == "javascript":
                for pattern, rule, sev, title, conf in JS_RULES:'''

CALL_RULES = '''                out.append(self._finding(ctx, "SEC008", "medium", line,
                                         "Application started with debug=True", "", 0.8))

            # SEC012: plain http:// to a non-loopback host
            if first is not None and (dotted.startswith(("requests.", "httpx.")) or dotted == "urllib.request.urlopen"
                                      or func_name == "urlopen") \\
                    and (dotted.split(".")[-1] if dotted else func_name) in HTTP_CALLS:
                url = _leading_literal(first)
                if url.lower().startswith("http://") and not LOOPBACK_RE.match(url):
                    f = self._finding(ctx, "SEC012", "medium", line, "Request sent over plain http://",
                                      "Credentials and data travel unencrypted; use https://.", 0.7)
                    f.cwe = "CWE-319"
                    out.append(f)

            # SEC013: cookie without Secure / HttpOnly (a cookie being cleared is ignored)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "set_cookie" \\
                    and not any(k.arg is None for k in node.keywords):
                value = node.args[1] if len(node.args) > 1 else kwargs.get("value")
                clearing = (isinstance(value, ast.Constant) and value.value == "") or any(
                    isinstance(kwargs.get(k), ast.Constant) and kwargs[k].value == 0 for k in ("expires", "max_age"))
                secure = isinstance(kwargs.get("secure"), ast.Constant) and kwargs["secure"].value is True
                httponly = isinstance(kwargs.get("httponly"), ast.Constant) and kwargs["httponly"].value is True
                if not clearing and not (secure and httponly):
                    missing = " and ".join(n for n, ok in (("Secure", secure), ("HttpOnly", httponly)) if not ok)
                    f = self._finding(ctx, "SEC013", "low", line, f"Cookie set without {missing} flag",
                                      "Session cookies should be Secure and HttpOnly.", 0.7)
                    f.cwe = "CWE-614" if not secure else "CWE-1004"
                    out.append(f)

        # SEC011: predictable randomness used for a security-sensitive value
        for node in ast.walk(ctx.tree):
            if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names = [t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
                     for t in targets]
            bad = next((n for n in names if n and _is_security_name(n)), None)
            if not bad:
                continue
            for sub in ast.walk(node.value):
                if isinstance(sub, ast.Call) and _dotted(sub.func) in INSECURE_RANDOM:
                    f = self._finding(ctx, "SEC011", "medium", node.lineno,
                                      "Predictable random number used for a security value",
                                      f"'{bad}' is built with {_dotted(sub.func)}; use the secrets module.", 0.7)
                    f.cwe = "CWE-338"
                    out.append(f)
                    break
        return out'''

OLD_CALL_TAIL = '''                out.append(self._finding(ctx, "SEC008", "medium", line,
                                         "Application started with debug=True", "", 0.8))
        return out'''

OLD_JS = '''            if ctx.language == "javascript":
                for pattern, rule, sev, title, conf in JS_RULES:'''

OLD_PLACEHOLDER = '''PLACEHOLDER_RE = re.compile(r"(?i)(your|example|placeholder|changeme|xxxx|<.+>|\\*{4,}|\\$\\{|%\\()")
'''

OLD_KB = "            kb = lookup(f.rule)\n"
NEW_KB = ("            try:\n                kb = lookup(f.rule) or {}\n"
          "            except KeyError:\n                kb = {}\n")


def main():
    for p in (AGENTS, ORCH):
        if not os.path.exists(p):
            sys.exit(f"STOPPED: {p} not found. Run this from the project root (the folder that holds the agentreview folder).")
    text, nl = read(AGENTS)
    if "SECRET_END_RE" in text:
        sys.exit("Already applied: agents.py already contains SECRET_END_RE. Nothing to do.")
    text = replace_once(text, OLD_PLACEHOLDER, OLD_PLACEHOLDER + HELPERS, "helpers after PLACEHOLDER_RE")
    text = replace_once(text, OLD_JS, LINE_RULE, "secret rule in _scan_lines")
    text = replace_once(text, OLD_CALL_TAIL, CALL_RULES, "call rules at end of _scan_python")
    ast.parse(text)                                   # must still be valid Python
    otext, onl = read(ORCH)
    if "except KeyError" not in otext:
        otext = replace_once(otext, OLD_KB, NEW_KB, "Explainer knowledge lookup")
        ast.parse(otext)
    shutil.copy(AGENTS, AGENTS + ".bak_rules")
    shutil.copy(ORCH, ORCH + ".bak_rules")
    write(AGENTS, text, nl)
    write(ORCH, otext, onl)
    print("OK: rules SEC011, SEC012, SEC013 added and SEC001 extended.")
    print("Backups: agents.py.bak_rules and orchestrator.py.bak_rules (copy them back to undo).")


if __name__ == "__main__":
    main()

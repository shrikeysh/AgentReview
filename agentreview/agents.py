"""Specialist analysis agents. Each inspects the same Context independently and returns Findings."""
import ast
import re

from .models import Context, Finding

# ---------------------------------------------------------------- helpers


def _dotted(node):
    """'subprocess.run' for an ast.Attribute chain, or '' if it isn't a plain dotted name."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _is_constant_expr(node):
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, ast.BinOp):
        return _is_constant_expr(node.left) and _is_constant_expr(node.right)
    return False


def _has_str_part(node):
    if isinstance(node, ast.Constant):
        return isinstance(node.value, str)
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp):
        return _has_str_part(node.left) or _has_str_part(node.right)
    return False


def _is_dynamic_string(node):
    """True for strings assembled from variables: f-strings, 'a' + x, 'a %s' % x, 'a{}'.format(x)."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return _has_str_part(node) and not _is_constant_expr(node)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and isinstance(node.func.value, ast.Constant)):
        return True
    return False


class Agent:
    name = "agent"
    description = ""

    def analyze(self, ctx: Context):
        raise NotImplementedError

    def _finding(self, ctx, rule, severity, line, title, detail="", confidence=0.8, col=0, end_col=0):
        return Finding(agent=self.name, rule=rule, severity=severity, line=line,
                       title=title, detail=detail, snippet=ctx.line_text(line),
                       confidence=confidence, col=col, end_col=end_col)


# ---------------------------------------------------------------- security

SECRET_NAME_RE = re.compile(
    r"""(?i)\b([A-Za-z_]\w*(?:password|passwd|secret|api_?key|token|auth_?key|private_?key)\w*)"?'?\s*[:=]\s*(['"])([^'"\n]{8,})\2"""
)
TOKEN_RE = re.compile(r"\b(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9-]{10,})\b")
PLACEHOLDER_RE = re.compile(r"(?i)(your|example|placeholder|changeme|xxxx|<.+>|\*{4,}|\$\{|%\()")

# --- added by apply_security_rules.py -------------------------------------------------------------
# A credential-like name that ENDS the name (password, SECRET_KEY, api_key ...), optionally inside a
# subscript such as config['SECRET_KEY'], assigned a string literal of 6+ characters.
SECRET_END_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_]*(?:password|passwd|secret_?key|secret|api_?key|token|auth_?key|private_?key))["']?\]?\s*[:=]\s*(['"])([^'"\n]{6,})\2"""
)
INSECURE_RANDOM = {"random.random", "random.randint", "random.randrange", "random.getrandbits",
                   "random.choice", "random.choices", "random.sample", "random.randbytes"}
SECURITY_WORDS = {"key", "token", "secret", "password", "passwd", "pwd", "salt", "nonce", "otp", "session",
                  "sessionid", "csrf", "apikey", "auth"}
HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen"}
LOOPBACK_RE = re.compile(r"^http://(localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\])([:/]|$)", re.I)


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

JS_RULES = [
    (re.compile(r"\beval\s*\("), "SEC002", "high", "Use of eval()", 0.85),
    (re.compile(r"\.innerHTML\s*="), "SEC010", "medium", "Assignment to innerHTML (XSS risk)", 0.7),
    (re.compile(r"\bdocument\.write\s*\("), "SEC010", "medium", "document.write (XSS risk)", 0.7),
]

SUBPROCESS_FUNCS = {"subprocess.run", "subprocess.call", "subprocess.Popen",
                    "subprocess.check_output", "subprocess.check_call"}


class SecurityAgent(Agent):
    name = "security"
    description = "Finds injection flaws, unsafe deserialisation, weak crypto and hardcoded secrets"

    def analyze(self, ctx):
        findings = self._scan_lines(ctx)
        if ctx.tree is not None:
            findings += self._scan_python(ctx)
        return findings

    def _scan_lines(self, ctx):
        out = []
        for no, raw in enumerate(ctx.lines, 1):
            text = raw.strip()
            if text.startswith(("#", "//", "*", "/*")):
                continue
            token = TOKEN_RE.search(raw)
            if token:
                out.append(self._finding(ctx, "SEC001", "critical", no,
                                         "Hardcoded API token or cloud key",
                                         "Value matches a known credential format.", 0.95))
            else:
                m = SECRET_NAME_RE.search(raw)
                if m and not PLACEHOLDER_RE.search(m.group(3)):
                    out.append(self._finding(ctx, "SEC001", "high", no,
                                             f"Hardcoded secret in '{m.group(1)}'",
                                             "A credential-like name is assigned a string literal.", 0.8))
            if not token and not any(f.rule == "SEC001" and f.line == no for f in out):
                m2 = SECRET_END_RE.search(raw)
                if m2 and not PLACEHOLDER_RE.search(m2.group(3)):
                    out.append(self._finding(ctx, "SEC001", "high", no,
                                             f"Hardcoded secret in '{m2.group(1)}'",
                                             "A credential-like name is assigned a string literal.", 0.8))
            if ctx.language == "javascript":
                for pattern, rule, sev, title, conf in JS_RULES:
                    if pattern.search(raw):
                        out.append(self._finding(ctx, rule, sev, no, title, "", conf))
        return out

    def _scan_python(self, ctx):
        out = []
        for node in ast.walk(ctx.tree):
            if not isinstance(node, ast.Call):
                continue
            dotted = _dotted(node.func)
            func_name = node.func.id if isinstance(node.func, ast.Name) else ""
            kwargs = {k.arg: k.value for k in node.keywords if k.arg}
            first = node.args[0] if node.args else None
            line = node.lineno
            col = getattr(node, "col_offset", 0) + 1
            end_col = getattr(node, "end_col_offset", 0) + 1

            if func_name in ("eval", "exec"):
                dynamic = first is not None and not isinstance(first, ast.Constant)
                out.append(self._finding(ctx, "SEC002", "high" if dynamic else "medium", line,
                                         f"Use of {func_name}()",
                                         "Argument is not a literal." if dynamic else "", 0.9 if dynamic else 0.6,
                                         col, end_col))

            if dotted in SUBPROCESS_FUNCS and isinstance(kwargs.get("shell"), ast.Constant) \
                    and kwargs["shell"].value is True:
                dynamic = first is not None and not _is_constant_expr(first)
                out.append(self._finding(ctx, "SEC003", "high" if dynamic else "low", line,
                                         "subprocess call with shell=True",
                                         "Command is built from variables." if dynamic else "Command is a constant.",
                                         0.9 if dynamic else 0.4, col, end_col))
            if dotted in ("os.system", "os.popen") and first is not None:
                dynamic = not _is_constant_expr(first)
                out.append(self._finding(ctx, "SEC003", "high" if dynamic else "low", line,
                                         f"{dotted}() runs a shell command",
                                         "Command is built from variables." if dynamic else "", 0.9 if dynamic else 0.4, col, end_col))

            if (isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("execute", "executemany", "executescript")
                    and first is not None and _is_dynamic_string(first)):
                out.append(self._finding(ctx, "SEC004", "high", line,
                                         "SQL query built with string formatting",
                                         "Query text is assembled from variables.", 0.9, col, end_col))

            if dotted in ("pickle.load", "pickle.loads", "cPickle.loads", "marshal.loads", "shelve.open"):
                out.append(self._finding(ctx, "SEC005", "high", line,
                                         f"Unsafe deserialisation with {dotted}", "", 0.85, col, end_col))
            if dotted == "yaml.load":
                loader = kwargs.get("Loader")
                if not (loader is not None and "Safe" in ast.unparse(loader)):
                    out.append(self._finding(ctx, "SEC005", "high", line,
                                             "yaml.load without a safe loader", "", 0.9, col, end_col))

            non_security = isinstance(kwargs.get("usedforsecurity"), ast.Constant) \
                and kwargs["usedforsecurity"].value is False
            if dotted in ("hashlib.md5", "hashlib.sha1") and not non_security:
                out.append(self._finding(ctx, "SEC006", "medium", line,
                                         f"Weak hash algorithm ({dotted.split('.')[1]})", "", 0.65, col, end_col))

            if dotted.startswith("requests.") and isinstance(kwargs.get("verify"), ast.Constant) \
                    and kwargs["verify"].value is False:
                out.append(self._finding(ctx, "SEC007", "medium", line,
                                         "TLS certificate verification disabled", "", 0.9, col, end_col))

            if isinstance(node.func, ast.Attribute) and node.func.attr == "run" \
                    and isinstance(kwargs.get("debug"), ast.Constant) and kwargs["debug"].value is True:
                out.append(self._finding(ctx, "SEC008", "medium", line,
                                         "Application started with debug=True", "", 0.8, col, end_col))

            # SEC012: plain http:// to a non-loopback host
            if first is not None and (dotted.startswith(("requests.", "httpx.")) or dotted == "urllib.request.urlopen"
                                      or func_name == "urlopen") \
                    and (dotted.split(".")[-1] if dotted else func_name) in HTTP_CALLS:
                url = _leading_literal(first)
                if url.lower().startswith("http://") and not LOOPBACK_RE.match(url):
                    f = self._finding(ctx, "SEC012", "medium", line, "Request sent over plain http://",
                                      "Credentials and data travel unencrypted; use https://.", 0.7, col, end_col)
                    f.cwe = "CWE-319"
                    out.append(f)

            # SEC013: cookie without Secure / HttpOnly (a cookie being cleared is ignored)
            if isinstance(node.func, ast.Attribute) and node.func.attr == "set_cookie" \
                    and not any(k.arg is None for k in node.keywords):
                value = node.args[1] if len(node.args) > 1 else kwargs.get("value")
                clearing = (isinstance(value, ast.Constant) and value.value == "") or any(
                    isinstance(kwargs.get(k), ast.Constant) and kwargs[k].value == 0 for k in ("expires", "max_age"))
                secure = isinstance(kwargs.get("secure"), ast.Constant) and kwargs["secure"].value is True
                httponly = isinstance(kwargs.get("httponly"), ast.Constant) and kwargs["httponly"].value is True
                if not clearing and not (secure and httponly):
                    missing = " and ".join(n for n, ok in (("Secure", secure), ("HttpOnly", httponly)) if not ok)
                    f = self._finding(ctx, "SEC013", "low", line, f"Cookie set without {missing} flag",
                                      "Session cookies should be Secure and HttpOnly.", 0.7, col, end_col)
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
                    sub_line = node.lineno
                    sub_col = getattr(sub, "col_offset", 0) + 1
                    sub_end_col = getattr(sub, "end_col_offset", 0) + 1
                    f = self._finding(ctx, "SEC011", "medium", sub_line,
                                      "Predictable random number used for a security value",
                                      f"'{bad}' is built with {_dotted(sub.func)}; use the secrets module.", 0.7, sub_col, sub_end_col)
                    f.cwe = "CWE-338"
                    out.append(f)
                    break
        return out


# ---------------------------------------------------------------- bugs

class BugAgent(Agent):
    name = "bug"
    description = "Finds likely logic errors: mutable defaults, swallowed exceptions, dead code"

    def analyze(self, ctx):
        if ctx.syntax_error:
            line, msg = ctx.syntax_error
            return [self._finding(ctx, "BUG009", "high", line, f"Syntax error: {msg}", "", 1.0)]
        tree = ctx.tree
        out = []

        with_calls = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    with_calls.add(id(item.context_expr))

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
                for d in defaults:
                    mutable = isinstance(d, (ast.List, ast.Dict, ast.Set)) or (
                        isinstance(d, ast.Call) and isinstance(d.func, ast.Name)
                        and d.func.id in ("list", "dict", "set"))
                    if mutable:
                        d_col = getattr(d, "col_offset", 0) + 1
                        d_end_col = getattr(d, "end_col_offset", 0) + 1
                        out.append(self._finding(ctx, "BUG001", "medium", d.lineno,
                                                 "Mutable default argument", "", 0.9, d_col, d_end_col))
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    except_col = getattr(node, "col_offset", 0) + 1
                    except_end_col = getattr(node, "end_col_offset", 0) + 1
                    out.append(self._finding(ctx, "BUG002", "low", node.lineno, "Bare 'except:'", "", 0.85, except_col, except_end_col))
                if all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
                       for s in node.body):
                    except_col = getattr(node, "col_offset", 0) + 1
                    except_end_col = getattr(node, "end_col_offset", 0) + 1
                    out.append(self._finding(ctx, "BUG003", "medium", node.lineno,
                                             "Exception silently swallowed", "", 0.8, except_col, except_end_col))
            elif isinstance(node, ast.Compare):
                for op, right in zip(node.ops, node.comparators):
                    if isinstance(op, (ast.Is, ast.IsNot)) and isinstance(right, ast.Constant) \
                            and isinstance(right.value, (str, bytes, int, float)) \
                            and not isinstance(right.value, bool):
                        compare_col = getattr(right, "col_offset", 0) + 1
                        compare_end_col = getattr(right, "end_col_offset", 0) + 1
                        out.append(self._finding(ctx, "BUG004", "medium", node.lineno,
                                                 "Identity comparison ('is') with a literal", "", 0.9, compare_col, compare_end_col))
                    if isinstance(op, (ast.Eq, ast.NotEq)) and isinstance(right, ast.Constant) \
                            and right.value is None:
                        compare_col = getattr(right, "col_offset", 0) + 1
                        compare_end_col = getattr(right, "end_col_offset", 0) + 1
                        out.append(self._finding(ctx, "BUG005", "low", node.lineno,
                                                 "Comparison to None with ==/!=", "", 0.85, compare_col, compare_end_col))
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "open" and id(node) not in with_calls:
                    open_col = getattr(node, "col_offset", 0) + 1
                    open_end_col = getattr(node, "end_col_offset", 0) + 1
                    out.append(self._finding(ctx, "BUG006", "low", node.lineno,
                                             "open() used without a context manager", "", 0.6, open_col, open_end_col))
            elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                if isinstance(node.right, ast.Constant) and isinstance(node.right.value, (int, float)) \
                        and not isinstance(node.right.value, bool) and node.right.value == 0:
                    div_col = getattr(node.right, "col_offset", 0) + 1
                    div_end_col = getattr(node.right, "end_col_offset", 0) + 1
                    out.append(self._finding(ctx, "BUG008", "medium", node.lineno,
                                             "Division by literal zero", "", 0.95, div_col, div_end_col))

            for fld in ("body", "orelse", "finalbody"):
                stmts = getattr(node, fld, None)
                if isinstance(stmts, list):
                    for prev, nxt in zip(stmts, stmts[1:]):
                        if isinstance(prev, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                            unreach_col = getattr(nxt, "col_offset", 0) + 1
                            unreach_end_col = getattr(nxt, "end_col_offset", 0) + 1
                            out.append(self._finding(ctx, "BUG007", "low", nxt.lineno,
                                                     "Unreachable code", "", 0.9, unreach_col, unreach_end_col))
                            break
        return out


# ---------------------------------------------------------------- style

NEST_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)


def _depth(node, d=0):
    best = d
    for child in ast.iter_child_nodes(node):
        is_elif = isinstance(node, ast.If) and isinstance(child, ast.If) and node.orelse == [child]
        nd = d + 1 if isinstance(child, NEST_NODES) and not is_elif else d
        best = max(best, _depth(child, nd))
    return best


def _complexity(func):
    score = 1
    for n in ast.walk(func):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp)):
            score += 1
        elif isinstance(n, ast.BoolOp):
            score += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            score += 1 + len(n.ifs)
    return score


class StyleAgent(Agent):
    name = "style"
    description = "Checks maintainability: function size, nesting, complexity, docstrings"

    MAX_LINES = 50
    MAX_PARAMS = 6
    MAX_DEPTH = 4
    MAX_COMPLEXITY = 10

    def analyze(self, ctx):
        out = []
        for node in ast.walk(ctx.tree):
            if isinstance(node, ast.ImportFrom) and any(a.name == "*" for a in node.names):
                out.append(self._finding(ctx, "STY006", "low", node.lineno, "Star import", "", 0.9))
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            length = (node.end_lineno or node.lineno) - node.lineno + 1
            args = node.args
            n_params = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs) \
                + (1 if args.vararg else 0) + (1 if args.kwarg else 0)
            if n_params and args.args and args.args[0].arg in ("self", "cls"):
                n_params -= 1
            if length > self.MAX_LINES:
                out.append(self._finding(ctx, "STY001", "low", node.lineno,
                                         f"Function '{node.name}' is {length} lines long", "", 0.8))
            if n_params > self.MAX_PARAMS:
                out.append(self._finding(ctx, "STY002", "low", node.lineno,
                                         f"Function '{node.name}' takes {n_params} parameters", "", 0.8))
            depth = _depth(node)
            if depth > self.MAX_DEPTH:
                out.append(self._finding(ctx, "STY003", "low", node.lineno,
                                         f"Function '{node.name}' nests blocks {depth} levels deep", "", 0.75))
            cx = _complexity(node)
            if cx > self.MAX_COMPLEXITY:
                out.append(self._finding(ctx, "STY004", "low", node.lineno,
                                         f"Function '{node.name}' has cyclomatic complexity {cx}", "", 0.7))
            if not node.name.startswith("_") and length > 5 and ast.get_docstring(node) is None:
                out.append(self._finding(ctx, "STY005", "info", node.lineno,
                                         f"Public function '{node.name}' has no docstring", "", 0.9))
        return out


AGENT_CLASSES = {"security": SecurityAgent, "bug": BugAgent, "style": StyleAgent}

"""Quality agent: finds verbose, hand-rolled code and proposes a concise, idiomatic rewrite.

Why it exists: AI assistants often produce code that works but is longer than it needs to be
(manual loops, boilerplate classes, hand-written retries). Each rule here recognises one such
multi-line SHAPE in the syntax tree, then shows a shorter replacement and, where it helps, the
library that already does the job (standard library, or a pip package with its install command).

Design choices worth knowing:
  * Findings are severity "info": they are suggestions, never risks, so they add 0 to the risk
    score and cannot change a block / approve verdict.
  * Rules are strict. A loop is only rewritten when the rewrite is provably the same behaviour
    (for example the list is initialised on the line directly before the loop and is not read
    inside it). A missed suggestion is cheap; a wrong one destroys trust.
  * Python only: this works on the AST, which exists only for Python.
"""
import ast
import copy
import textwrap

from .agents import Agent, _dotted
from .models import Finding

LINE_WIDTH = 88


def _stdlib(name):
    return {"name": name, "kind": "stdlib", "install": ""}


def _pip(name, package=None):
    return {"name": name, "kind": "third-party", "install": f"pip install {package or name}"}


# ---------------------------------------------------------------- small AST helpers

def _blocks(tree):
    """Every list of statements in the tree (function bodies, if/else branches, loops, ...)."""
    for node in ast.walk(tree):
        for fld in ("body", "orelse", "finalbody"):
            block = getattr(node, fld, None)
            if isinstance(block, list) and block and isinstance(block[0], ast.stmt):
                yield block


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _name_init(stmt):
    """('total', <value node>) for a plain `total = <value>` statement, else (None, None)."""
    if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
        return stmt.targets[0].id, stmt.value
    return None, None


def _is_zero(v):
    return isinstance(v, ast.Constant) and type(v.value) in (int, float) and v.value == 0


def _is_empty_str(v):
    return isinstance(v, ast.Constant) and type(v.value) is str and v.value == ""


def _is_bool(v, wanted):
    return isinstance(v, ast.Constant) and v.value is wanted


def _simple_loop(loop):
    """For `for t in it: [if cond:] <one statement>` return (target, iter, cond, statement)."""
    if not isinstance(loop, ast.For) or loop.orelse or len(loop.body) != 1:
        return None
    inner, cond = loop.body[0], None
    if isinstance(inner, ast.If) and not inner.orelse and len(inner.body) == 1:
        cond, inner = inner.test, inner.body[0]
    return loop.target, loop.iter, cond, inner


def _target_text(target):
    text = ast.unparse(target)
    if isinstance(target, ast.Tuple) and text.startswith("(") and text.endswith(")"):
        text = text[1:-1]
    return text


def _gen(lhs, head, body, target, iterable, cond, tail):
    """Build `lhs = head<body for t in it [if cond]>tail`, wrapped over lines if it is too long."""
    parts = [body, f"for {_target_text(target)} in {ast.unparse(iterable)}"]
    if cond is not None:
        parts.append(f"if {ast.unparse(cond)}")
    one = f"{lhs} = {head}{' '.join(parts)}{tail}"
    if len(one) <= LINE_WIDTH:
        return one
    inner = "\n".join("    " + p for p in parts)
    return f"{lhs} = {head}\n{inner}\n{tail}"


def _call_arg_of(stmt, owner, method):
    """The single argument of a bare `owner.method(arg)` statement, else None."""
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
        call = stmt.value
        fn = call.func
        if (isinstance(fn, ast.Attribute) and fn.attr == method and isinstance(fn.value, ast.Name)
                and fn.value.id == owner and len(call.args) == 1 and not call.keywords
                and not isinstance(call.args[0], ast.Starred)):
            return call.args[0]
    return None


def _used_after(ctx, names, start, end):
    """True if any of `names` is read after line `end` inside the scope that holds the loop.

    A `for` loop leaves its variable behind; a comprehension does not. So if the code reads the
    loop variable afterwards, rewriting the loop would change behaviour and we must stay silent.
    """
    scope = ctx.tree
    for node in ast.walk(ctx.tree):
        if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
                and node.lineno <= start and (node.end_lineno or node.lineno) >= end
                and (scope is ctx.tree or node.lineno >= scope.lineno)):
            scope = node
    return any(isinstance(n, ast.Name) and n.id in names and isinstance(n.ctx, ast.Load)
               and n.lineno > end for n in ast.walk(scope))


def _target_names(target):
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


class _LoadSubscript(ast.NodeTransformer):
    """Replace READ accesses of `seq[idx]` with a plain name; writes are left alone."""

    def __init__(self, seq_dump, idx, item):
        self.seq_dump, self.idx, self.item, self.count = seq_dump, idx, item, 0

    def visit_Subscript(self, node):
        self.generic_visit(node)
        if (isinstance(node.ctx, ast.Load) and isinstance(node.slice, ast.Name)
                and node.slice.id == self.idx and ast.dump(node.value) == self.seq_dump):
            self.count += 1
            return ast.copy_location(ast.Name(id=self.item, ctx=ast.Load()), node)
        return node


# ---------------------------------------------------------------- the agent

class QualityAgent(Agent):
    name = "quality"
    description = "Suggests concise, idiomatic rewrites and ready-made libraries for verbose hand-rolled code"

    def analyze(self, ctx):
        if ctx.tree is None:
            return []
        out = []
        for block in _blocks(ctx.tree):
            for i in range(len(block) - 1):
                for rule in (self._loop_append, self._accumulator, self._flag_any):
                    found = rule(ctx, block[i], block[i + 1])
                    if found:
                        out.append(found)
                        break
        flagged_loops = []
        for node in ast.walk(ctx.tree):
            for rule in (self._counter_if_else, self._range_len, self._init_only_class,
                         self._urllib_call):
                found = rule(ctx, node)
                if found:
                    out.append(found)
            if isinstance(node, (ast.For, ast.While)):
                found = self._retry_loop(ctx, node, flagged_loops)
                if found:
                    out.append(found)
        found = self._argv_parsing(ctx)
        if found:
            out.append(found)
        return out

    # -- construction -------------------------------------------------------

    def _make(self, ctx, rule, title, start, end, suggestion, why, library=None, confidence=0.85):
        snippet = textwrap.dedent("\n".join(ctx.lines[start - 1:end]))[:600]
        before = end - start + 1
        after = sum(1 for ln in suggestion.splitlines()
                    if ln.strip() and not ln.lstrip().startswith(("#", "import ", "from ")))
        library = dict(library or {})
        if library.get("kind") == "third-party" and library["name"] in self._imported(ctx):
            library["install"] = "already imported in this file"
        return Finding(agent=self.name, rule=rule, severity="info", line=start, end_line=end,
                       title=title, detail=(f"{before} lines now, about {after} after the rewrite" if after < before
                               else f"{before} lines of hand-written code"),
                       snippet=snippet, confidence=confidence, why=why, suggestion=suggestion,
                       library=library)

    @staticmethod
    def _imported(ctx):
        names = set()
        for node in ast.walk(ctx.tree):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        return names

    # -- QUAL001: build a list in a loop -> comprehension -----------------------

    def _loop_append(self, ctx, first, second):
        out, value = _name_init(first)
        if out is None or not (isinstance(value, ast.List) and not value.elts):
            return None
        loop = _simple_loop(second)
        if loop is None:
            return None
        target, iterable, cond, inner = loop
        expr = _call_arg_of(inner, out, "append")
        if expr is None:
            return None
        # if the loop READS the list while building it, a comprehension would change behaviour
        if out in _names(expr) or out in _names(iterable) or (cond is not None and out in _names(cond)):
            return None
        if _used_after(ctx, _target_names(target), first.lineno, second.end_lineno):
            return None
        return self._make(
            ctx, "QUAL001", "Loop builds a list: use a comprehension", first.lineno, second.end_lineno,
            _gen(out, "[", ast.unparse(expr), target, iterable, cond, "]"),
            "A comprehension states the intent in one expression and is usually faster than append().")

    # -- QUAL004: running total / string in a loop -> sum() / join() ---------------

    def _accumulator(self, ctx, first, second):
        acc, value = _name_init(first)
        if acc is None or not (_is_zero(value) or _is_empty_str(value)):
            return None
        loop = _simple_loop(second)
        if loop is None:
            return None
        target, iterable, cond, inner = loop
        if not (isinstance(inner, ast.AugAssign) and isinstance(inner.op, ast.Add)
                and isinstance(inner.target, ast.Name) and inner.target.id == acc):
            return None
        if acc in _names(inner.value) or acc in _names(iterable) or (cond is not None and acc in _names(cond)):
            return None
        if _used_after(ctx, _target_names(target), first.lineno, second.end_lineno):
            return None
        if _is_zero(value):
            head, title, why = "sum(", "Accumulator loop: use sum()", "sum() over a generator replaces the init + loop + += pattern."
        else:
            head, title = '"".join(', "String built in a loop: use ''.join()"
            why = "Repeated += on strings is quadratic in the worst case; join() builds the result once."
        return self._make(ctx, "QUAL004", title, first.lineno, second.end_lineno,
                          _gen(acc, head, ast.unparse(inner.value), target, iterable, cond, ")"), why)

    # -- QUAL005: "found" flag loop -> any() --------------------------------------

    def _flag_any(self, ctx, first, second):
        flag, value = _name_init(first)
        if flag is None or not _is_bool(value, False):
            return None
        if not isinstance(second, ast.For) or second.orelse or len(second.body) != 1:
            return None
        branch = second.body[0]
        if not isinstance(branch, ast.If) or branch.orelse:
            return None
        setter, rest = branch.body[0], branch.body[1:]
        if not (isinstance(setter, ast.Assign) and len(setter.targets) == 1
                and isinstance(setter.targets[0], ast.Name) and setter.targets[0].id == flag
                and _is_bool(setter.value, True)):
            return None
        # The break is REQUIRED: without it the loop evaluates the condition for every item (which
        # may have side effects), while any() stops at the first True. Different behaviour.
        if len(rest) != 1 or not isinstance(rest[0], ast.Break) or flag in _names(branch.test):
            return None
        if _used_after(ctx, _target_names(second.target), first.lineno, second.end_lineno):
            return None
        return self._make(
            ctx, "QUAL005", "Flag loop: use any()", first.lineno, second.end_lineno,
            _gen(flag, "any(", ast.unparse(branch.test), second.target, second.iter, None, ")"),
            "any() short-circuits like the break and says what the loop is for.")

    # -- QUAL002: if k in d: d[k] += 1 else: d[k] = 1 -----------------------------

    def _counter_if_else(self, ctx, node):
        if not (isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
                and len(node.test.ops) == 1 and isinstance(node.test.ops[0], ast.In)
                and isinstance(node.test.comparators[0], ast.Name)
                and len(node.body) == 1 and len(node.orelse) == 1):
            return None
        key, mapping = node.test.left, node.test.comparators[0].id
        inc, new = node.body[0], node.orelse[0]

        def is_slot(t):
            return (isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name)
                    and t.value.id == mapping and ast.dump(t.slice) == ast.dump(key))

        if not (isinstance(inc, ast.AugAssign) and isinstance(inc.op, ast.Add) and is_slot(inc.target)
                and isinstance(inc.value, ast.Constant) and inc.value.value == 1
                and type(inc.value.value) is int):
            return None
        if not (isinstance(new, ast.Assign) and len(new.targets) == 1 and is_slot(new.targets[0])
                and isinstance(new.value, ast.Constant) and new.value.value == 1
                and type(new.value.value) is int):
            return None
        k = ast.unparse(key)
        suggestion = (f"from collections import defaultdict   # or Counter(items) if you only count items\n\n"
                      f"{mapping} = defaultdict(int)   # where {mapping} is created\n"
                      f"{mapping}[{k}] += 1   # replaces the whole if/else")
        return self._make(ctx, "QUAL002", "Manual counter: use defaultdict(int) or Counter",
                          node.lineno, node.end_lineno, suggestion,
                          "defaultdict supplies the starting value, so the membership test disappears.",
                          _stdlib("collections"), 0.9)

    # -- QUAL003: for i in range(len(x)): x[i] ------------------------------------

    def _range_len(self, ctx, node):
        if not (isinstance(node, ast.For) and isinstance(node.target, ast.Name)
                and isinstance(node.iter, ast.Call) and isinstance(node.iter.func, ast.Name)
                and node.iter.func.id == "range" and len(node.iter.args) == 1
                and isinstance(node.iter.args[0], ast.Call)
                and isinstance(node.iter.args[0].func, ast.Name) and node.iter.args[0].func.id == "len"
                and len(node.iter.args[0].args) == 1):
            return None
        seq, idx = node.iter.args[0].args[0], node.target.id
        seq_name = (_dotted(seq) or "").split(".")[-1]
        if not seq_name:
            return None
        body_names = set()
        for stmt in node.body:
            for n in ast.walk(stmt):
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                    body_names.add(n.id)
        if idx in body_names or seq_name in body_names:
            return None            # the index or the sequence is reassigned: not safe to rewrite
        if _used_after(ctx, {idx}, node.lineno, node.end_lineno):
            return None
        taken = _names(ctx.tree)
        stem = seq_name.lstrip("_")
        base = stem[:-1] if stem.endswith("s") and len(stem) > 3 else "item"
        item = next((c for c in (base, "item", "elem", "value") if c not in taken), "item_")
        new_loop = copy.deepcopy(node)
        rewriter = _LoadSubscript(ast.dump(seq), idx, item)
        new_loop.body = [rewriter.visit(stmt) for stmt in new_loop.body]
        if rewriter.count == 0:
            return None            # the index is not used to read the sequence: nothing to simplify
        still_uses_index = any(idx in _names(stmt) for stmt in new_loop.body)
        new_loop.target = ast.parse(f"{idx}, {item}" if still_uses_index else item).body[0].value
        new_loop.iter = ast.parse(f"enumerate({ast.unparse(seq)})" if still_uses_index
                                  else ast.unparse(seq)).body[0].value
        ast.fix_missing_locations(new_loop)
        title = ("range(len(...)) loop: use enumerate()" if still_uses_index
                 else "range(len(...)) loop: iterate over the items directly")
        return self._make(ctx, "QUAL003", title, node.lineno, node.end_lineno, ast.unparse(new_loop),
                          "Iterating directly (or with enumerate) removes the indexing and off-by-one risk.")

    # -- QUAL006: hand-written retry loop -> tenacity -------------------------------

    def _retry_loop(self, ctx, loop, flagged):
        if any(a <= loop.lineno and loop.end_lineno <= b for a, b in flagged):
            return None            # nested inside a loop we already reported
        sleep_secs = None
        for node in ast.walk(loop):
            if not isinstance(node, ast.Try):
                continue
            for handler in node.handlers:
                for call in (n for n in ast.walk(handler) if isinstance(n, ast.Call)):
                    if _dotted(call.func) in ("time.sleep", "sleep"):
                        arg = call.args[0] if call.args else None
                        sleep_secs = (arg.value if isinstance(arg, ast.Constant)
                                      and isinstance(arg.value, (int, float)) else 1)
        if sleep_secs is None:
            return None
        attempts = 3
        if (isinstance(loop, ast.For) and isinstance(loop.iter, ast.Call)
                and _dotted(loop.iter.func) == "range" and len(loop.iter.args) == 1
                and isinstance(loop.iter.args[0], ast.Constant) and isinstance(loop.iter.args[0].value, int)):
            attempts = loop.iter.args[0].value
        flagged.append((loop.lineno, loop.end_lineno))
        suggestion = ("from tenacity import retry, stop_after_attempt, wait_fixed\n\n"
                      f"@retry(stop=stop_after_attempt({attempts}), wait=wait_fixed({sleep_secs}))\n"
                      "def attempt():\n"
                      "    ...   # only the body of your try-block, no loop and no sleep\n\n"
                      "# wait_exponential() instead of wait_fixed() adds backoff between tries")
        return self._make(ctx, "QUAL006", "Hand-written retry loop: use the tenacity library",
                          loop.lineno, loop.end_lineno, suggestion,
                          "tenacity handles attempts, waiting and backoff in a decorator, "
                          "and the retry policy is visible in one place.",
                          _pip("tenacity"), 0.75)

    # -- QUAL007: __init__ that only copies arguments -> dataclass --------------------

    def _init_only_class(self, ctx, node):
        if not isinstance(node, ast.ClassDef) or node.decorator_list or node.bases or node.keywords:
            return None
        init = next((n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == "__init__"), None)
        if init is None:
            return None
        a = init.args
        if a.vararg or a.kwarg or a.kwonlyargs or a.posonlyargs or not a.args or a.args[0].arg != "self":
            return None
        params = a.args[1:]
        body = list(init.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                and isinstance(body[0].value.value, str):
            body = body[1:]
        copied = []
        for stmt in body:
            if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Attribute)
                    and isinstance(stmt.targets[0].value, ast.Name) and stmt.targets[0].value.id == "self"
                    and isinstance(stmt.value, ast.Name) and stmt.value.id == stmt.targets[0].attr):
                copied.append(stmt.value.id)
            else:
                return None
        if len(params) < 2 or copied != [p.arg for p in params]:
            return None
        defaults = [None] * (len(params) - len(a.defaults)) + list(a.defaults)
        if any(isinstance(d, (ast.List, ast.Dict, ast.Set)) for d in defaults):
            return None            # dataclasses reject mutable defaults; do not suggest a broken rewrite
        needs_any = any(p.annotation is None for p in params)
        lines = ["from dataclasses import dataclass"]
        if needs_any:
            lines.append("from typing import Any")
        lines += ["", "@dataclass", f"class {node.name}:"]
        for p, d in zip(params, defaults):
            ann = ast.unparse(p.annotation) if p.annotation is not None else "Any"
            lines.append(f"    {p.arg}: {ann}" + (f" = {ast.unparse(d)}" if d is not None else ""))
        lines.append("    # keep your other methods here; __init__, __repr__ and __eq__ are generated")
        return self._make(ctx, "QUAL007", f"Class '{node.name}' only copies arguments: use @dataclass",
                          init.lineno, init.end_lineno, "\n".join(lines),
                          "@dataclass generates __init__, __repr__ and __eq__ from the field list.",
                          _stdlib("dataclasses"), 0.8)

    # -- QUAL008: urllib.request boilerplate -> requests --------------------------------

    def _urllib_call(self, ctx, node):
        if not isinstance(node, ast.Call):
            return None
        name = _dotted(node.func)
        bare = isinstance(node.func, ast.Name) and node.func.id == "urlopen" and any(
            isinstance(n, ast.ImportFrom) and n.module == "urllib.request"
            and any(al.name == "urlopen" for al in n.names) for n in ast.walk(ctx.tree))
        if name not in ("urllib.request.urlopen",) and not bare:
            return None
        arg = node.args[0] if node.args else None
        url = ast.unparse(arg) if isinstance(arg, ast.Constant) and isinstance(arg.value, str) else "url"
        suggestion = ("import requests\n\n"
                      f"response = requests.get({url}, timeout=10)\n"
                      "response.raise_for_status()\n"
                      "data = response.json()   # or response.text")
        return self._make(ctx, "QUAL008", "urllib.request boilerplate: use requests", node.lineno,
                          node.end_lineno or node.lineno, suggestion,
                          "requests handles redirects, encoding, JSON and timeouts in a line each. Worth it "
                          "only if adding a dependency is acceptable (httpx is a modern alternative).",
                          _pip("requests"), 0.65)

    # -- QUAL009: manual sys.argv parsing -> argparse ---------------------------------

    def _argv_parsing(self, ctx):
        uses = {}
        for node in ast.walk(ctx.tree):
            if (isinstance(node, ast.Subscript) and _dotted(node.value) == "sys.argv"
                    and isinstance(node.slice, ast.Constant) and type(node.slice.value) is int
                    and node.slice.value >= 1):
                uses.setdefault(node.slice.value, node.lineno)
        if len(uses) < 2:
            return None
        lines = ["import argparse", "", "parser = argparse.ArgumentParser()"]
        lines += [f'parser.add_argument("arg{i}")' for i in sorted(uses)]
        lines.append("args = parser.parse_args()   # then use args.arg1, args.arg2, ...")
        first = min(uses.values())
        return self._make(ctx, "QUAL009", "Manual sys.argv parsing: use argparse", first, first,
                          "\n".join(lines),
                          "argparse adds --help, type conversion and clear errors for free "
                          "(typer is a third-party option with less boilerplate).",
                          _stdlib("argparse"), 0.8)

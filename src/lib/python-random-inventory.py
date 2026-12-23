"""Opt-in source-only inventory of exact stdlib random-provider API calls.

Trusted worker; imports only standard-library parser/JSON modules. Supplied
source and virtual paths are data. No target imports, execution, environment
inspection, argument values, source text or arbitrary identifiers in output.
"""
import ast
import collections
import json
import re
import sys

MAX_INPUT = 2 * 1024 * 1024
MAX_SOURCE = 256 * 1024
MAX_TOTAL = 1024 * 1024
MAX_FILES = 64
MAX_NODES = 50000
MAX_FACTS = 4096
MAX_DEPTH = 100
PROVIDERS = {
    "secrets": {"token_bytes": "token-bytes", "token_hex": "token-hex", "token_urlsafe": "token-urlsafe"},
    "os": {"urandom": "random-bytes"},
}
METHODS = {name for methods in PROVIDERS.values() for name in methods}
DYNAMIC = {"exec", "eval", "globals", "locals", "__import__"}
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.py\Z")


def need(value):
    if not value:
        raise ValueError("invalid-envelope")


def strict_object(pairs):
    d = dict(pairs)
    need(len(d) == len(pairs))
    return d


def checked_payload():
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    need(0 < len(raw) <= MAX_INPUT)
    data = json.loads(raw, object_pairs_hook=strict_object, parse_constant=lambda _: need(False))
    need(type(data) is dict and set(data) == {"version", "files"} and type(data["version"]) is int and data["version"] == 1)
    files = data["files"]
    need(type(files) is list and 0 < len(files) <= MAX_FILES)
    ids, paths, total = set(), set(), 0
    collisions = set()
    for f in files:
        need(type(f) is dict and set(f) == {"input", "path", "source"})
        i, path, source = f["input"], f["path"], f["source"]
        need(type(i) is int and 1 <= i <= MAX_FILES and i not in ids)
        need(type(path) is str and 0 < len(path) <= 512 and PATH.fullmatch(path) is not None)
        parts = path.lower().split("/")
        need(all(x not in (".", "..") for x in parts) and path.lower() not in paths and len(parts) <= 48)
        need(type(source) is str and "\x00" not in source)
        size = len(source.encode("utf-8"))
        need(size <= MAX_SOURCE)
        total += size
        need(total <= MAX_TOTAL)
        ids.add(i)
        paths.add(path.lower())
        for provider in PROVIDERS:
            if parts[-1] == provider + ".py" or provider in parts[:-1]:
                collisions.add(provider)
    return sorted(files, key=lambda f: f["input"]), collisions


class Binding:
    def __init__(self, kind, node, provider=None, method=None):
        self.kind, self.node, self.provider, self.method = kind, node, provider, method
        self.escaped = False


class Scope:
    def __init__(self, parent, kind):
        self.parent, self.kind = parent, kind
        self.names = collections.defaultdict(list)
        self.opaque = False
        self.special = set()

    def add(self, name, kind, node, provider=None, method=None):
        self.names[name].append(Binding(kind, node, provider, method))


class Analyzer:
    def __init__(self, source, input_id, collisions):
        self.source = source
        self.lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        self.input = input_id
        self.collisions = collisions
        self.root = Scope(None, "module")
        self.parent = {}
        self.scope = {}
        self.context = {}
        self.calls = []
        self.loads = []
        self.nodes = 0
        self.global_unsafe = set()
        self.unsafe_providers = set()
        self.dynamic = False
        self.opaque_seen = False
        self.facts = []

    def add_params(self, scope, args):
        for arg in args.posonlyargs + args.args + args.kwonlyargs:
            scope.add(arg.arg, "other", arg)
        for arg in (args.vararg, args.kwarg):
            if arg is not None:
                scope.add(arg.arg, "other", arg)

    def visit(self, n, scope, direct=False, conditional=False, depth=0, parent=None):
        self.nodes += 1
        if self.nodes > MAX_NODES or depth > MAX_DEPTH:
            raise OverflowError("ast-budget")
        self.parent[n], self.scope[n], self.context[n] = parent, scope, conditional
        nxt = depth + 1
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            if hasattr(n, "name"):
                scope.add(n.name, "other", n)
            kind = "function" if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) else "unsupported"
            if scope.kind == "unsupported":
                kind = "unsupported"
            child = Scope(scope, kind)
            if hasattr(n, "args"):
                self.add_params(child, n.args)
                # Defaults/annotations/decorators run in a distinct context;
                # retain plausible calls but never authorize their execution.
                for item in ast.iter_child_nodes(n.args):
                    self.visit(item, Scope(scope, "unsupported"), depth=nxt, parent=n)
            for field, value in ast.iter_fields(n):
                if field in ("name", "args", "body"):
                    continue
                values = value if isinstance(value, list) else [value]
                for item in values:
                    if isinstance(item, ast.AST):
                        self.visit(item, Scope(scope, "unsupported"), depth=nxt, parent=n)
            body = n.body if isinstance(n.body, list) else [n.body]
            for stmt in body:
                self.visit(stmt, child, direct=True, conditional=conditional, depth=nxt, parent=n)
            return
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            child = Scope(scope, "unsupported")
            for item in ast.iter_child_nodes(n):
                self.visit(item, child, conditional=True, depth=nxt, parent=n)
            return
        if isinstance(n, ast.Import):
            for a in n.names:
                actual = a.name
                name = a.asname or actual.split(".")[0]
                if actual in PROVIDERS:
                    scope.add(name, "namespace" if direct else "conditional-import", n, actual)
                else:
                    scope.add(name, "other", n)
            return
        if isinstance(n, ast.ImportFrom):
            provider = n.module if n.level == 0 and n.module in PROVIDERS else None
            for a in n.names:
                if a.name == "*":
                    scope.opaque = True
                    self.opaque_seen = True
                else:
                    name = a.asname or a.name
                    if provider and a.name in PROVIDERS[provider]:
                        scope.add(name, "callable" if direct else "conditional-import", n, provider, a.name)
                    else:
                        # Preserve method-shaped aliases from an unrelated source
                        # as unresolved lookalikes; they never confer authority.
                        scope.add(name, "other", n, None, a.name if a.name in METHODS else None)
            return
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            scope.special.update(n.names)
            self.global_unsafe.update(n.names)
            return
        if isinstance(n, ast.NamedExpr) and isinstance(n.target, ast.Name):
            # Assignment expressions in comprehensions can bind an outer name.
            self.global_unsafe.add(n.target.id)
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, (ast.Store, ast.Del)):
                scope.add(n.id, "other", n)
            elif isinstance(n.ctx, ast.Load):
                self.loads.append(n)
        if isinstance(n, ast.ExceptHandler) and n.name:
            scope.add(n.name, "other", n)
        if isinstance(n, (ast.MatchAs, ast.MatchStar)) and n.name:
            scope.add(n.name, "other", n)
        if isinstance(n, ast.MatchMapping) and n.rest:
            scope.add(n.rest, "other", n)
        if isinstance(n, ast.Call):
            self.calls.append(n)
            if isinstance(n.func, ast.Name) and n.func.id in DYNAMIC:
                self.dynamic = True
            if isinstance(n.func, ast.Attribute) and n.func.attr in ("import_module", "reload"):
                self.dynamic = True
        # Unknown module-registry mutation is a conservative whole-file guard.
        if isinstance(n, ast.Attribute) and n.attr == "modules":
            self.dynamic = True
        branch = conditional or isinstance(n, (ast.If, ast.IfExp, ast.For, ast.AsyncFor, ast.While,
                                                ast.Try, ast.TryStar, ast.Match, ast.With, ast.AsyncWith, ast.BoolOp))
        for item in ast.iter_child_nodes(n):
            self.visit(item, scope, direct=isinstance(n, ast.Module), conditional=branch, depth=nxt, parent=n)

    def lookup(self, scope, name, node, allow_escape=False):
        if scope.kind == "unsupported":
            return None, "unsupported-scope"
        cur = scope
        origin = (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
        while cur is not None:
            if cur.kind == "unsupported":
                return None, "unsupported-scope"
            if cur.opaque:
                return None, "star-import"
            if name in cur.special or name in self.global_unsafe:
                return None, "global-or-nonlocal"
            options = cur.names.get(name, [])
            if options:
                if len(options) != 1:
                    return None, "rebound-or-shadowed"
                b = options[0]
                if b.kind == "conditional-import":
                    return None, "conditional-import"
                if b.kind not in ("namespace", "callable"):
                    return None, "foreign-or-shadowed"
                where = (b.node.lineno, b.node.col_offset)
                if where >= origin:
                    return None, "import-order-unknown"
                if b.provider in self.collisions:
                    return None, "local-module-collision"
                if self.dynamic:
                    return None, "dynamic-context"
                if (b.escaped or b.provider in self.unsafe_providers) and not allow_escape:
                    return None, "provider-escape-or-mutation"
                return b, "exact-import"
            cur = cur.parent
        return None, "unbound-provider"

    def plausible_name(self, scope, name):
        if name in METHODS:
            return True
        cur = scope
        while cur is not None:
            if any(b.method in METHODS for b in cur.names.get(name, [])):
                return True
            cur = cur.parent
        return False

    def escapes(self):
        for n in self.loads:
            b, reason = self.lookup(self.scope[n], n.id, n, allow_escape=True)
            candidates = [b] if b is not None else []
            if b is None and reason in ("unsupported-scope","global-or-nonlocal"):
                # An unsupported lexical scope (class, lambda, comprehension,
                # defaults/decorators) can still mutate or escape an outer
                # provider object. Abstain rather than giving later source calls
                # unwarranted certainty. Only possible imported bindings matter.
                cur = self.scope[n]
                while cur is not None:
                    candidates.extend(x for x in cur.names.get(n.id, []) if x.kind in ("namespace", "callable"))
                    cur = cur.parent
            p = self.parent.get(n)
            for b in candidates:
                if b.kind == "callable" and isinstance(p, ast.Call) and p.func is n:
                    continue
                if b.kind == "namespace" and isinstance(p, ast.Attribute) and p.value is n:
                    outer = self.parent.get(p)
                    if isinstance(p.ctx, ast.Load) and isinstance(outer, ast.Call) and outer.func is p:
                        continue
                b.escaped = True
                self.unsafe_providers.add(b.provider)

    def point(self, n):
        # CPython AST offsets are UTF-8 bytes. Receipt columns are UTF-16 units.
        raw = self.lines[n.lineno - 1].encode("utf-8")
        prefix = raw[:n.col_offset].decode("utf-8", errors="strict")
        return n.lineno, len(prefix.encode("utf-16-le")) // 2 + 1

    def emit(self, n, binding, method, reason):
        if len(self.facts) >= MAX_FACTS:
            raise OverflowError("fact-budget")
        line, col = self.point(n)
        role = PROVIDERS.get(binding.provider, {}).get(method) if binding is not None else None
        self.facts.append({
            "input": self.input, "line": line, "column": col, "family": "random-source",
            "provider": binding.provider if role else "unknown", "role": role or "unknown",
            "state": "resolved" if role else "unresolved",
            "reason": "exact-import" if role else reason,
            "conditional": bool(self.context.get(n, False)),
        })

    def analyze(self):
        tree = ast.parse(self.source, filename="<inert>", mode="exec")
        self.visit(tree, self.root)
        self.escapes()
        for call in self.calls:
            f, scope = call.func, self.scope[call]
            if isinstance(f, ast.Name) and self.plausible_name(scope, f.id):
                binding, reason = self.lookup(scope, f.id, call)
                if binding is not None and binding.kind == "callable":
                    self.emit(call, binding, binding.method, reason)
                else:
                    self.emit(call, None, None, reason if binding is None else "not-callable-provider")
            elif isinstance(f, ast.Attribute) and f.attr in METHODS:
                if isinstance(f.value, ast.Name):
                    binding, reason = self.lookup(scope, f.value.id, call)
                    if binding and binding.kind == "namespace" and f.attr in PROVIDERS[binding.provider]:
                        self.emit(call, binding, f.attr, reason)
                    else:
                        self.emit(call, None, None, reason if binding is None else "provider-method-mismatch")
                else:
                    self.emit(call, None, None, "dynamic-receiver")
            elif isinstance(f, ast.Call) and isinstance(f.func, ast.Name) and f.func.id == "getattr" and len(f.args) >= 2:
                # Dynamic access is never promoted, even for a literal method name.
                literal = isinstance(f.args[1], ast.Constant) and type(f.args[1].value) is str and f.args[1].value in METHODS
                possible = False
                if isinstance(f.args[0], ast.Name):
                    cur = scope
                    while cur is not None:
                        if any(b.provider in PROVIDERS and b.method is None for b in cur.names.get(f.args[0].id, [])):
                            possible = True
                            break
                        cur = cur.parent
                if literal or possible:
                    self.emit(call, None, None, "dynamic-member")
        self.facts.sort(key=lambda f: (f["line"], f["column"], f["provider"], f["role"], f["state"]))
        return self.facts


def main():
    try:
        files, collisions = checked_payload()
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError, OSError):
        print('{"version":1,"status":"rejected","files":[],"facts":[]}')
        return 1
    facts, results = [], []
    for f in files:
        try:
            analyzer = Analyzer(f["source"], f["input"], collisions)
            rows = analyzer.analyze()
            if len(facts) + len(rows) > MAX_FACTS:
                raise OverflowError("fact-budget")
            unresolved = any(x["state"] == "unresolved" for x in rows)
            unsupported = analyzer.dynamic or analyzer.opaque_seen or bool(analyzer.unsafe_providers)
            partial = unresolved or unsupported
            results.append({"input": f["input"], "status": "partial" if partial else "complete", "reason": "unresolved-operations" if unresolved else "unsupported-context" if unsupported else "parsed"})
            facts.extend(rows)
        except (SyntaxError, UnicodeError, ValueError):
            results.append({"input": f["input"], "status": "partial", "reason": "parse-error"})
        except (OverflowError, RecursionError, MemoryError):
            results.append({"input": f["input"], "status": "partial", "reason": "analysis-budget"})
    status = "partial" if any(x["status"] == "partial" for x in results) else "complete"
    print(json.dumps({"version": 1, "status": status, "files": results, "facts": facts}, sort_keys=True, separators=(",", ":")))
    return 2 if status == "partial" else 0


if __name__ == "__main__":
    sys.exit(main())

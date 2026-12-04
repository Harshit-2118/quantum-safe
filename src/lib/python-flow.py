# Copyright (c) 2026 QuantumSafe Scanner Contributors
# SPDX-License-Identifier: MIT
"""Bounded, intraprocedural evidence for hashlib and legacy HMAC digests."""
import ast

HASHES = {
    "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha3224": "SHA3-224",
    "ripemd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "whirlpool": "Whirlpool",
}


def analyze_flow(tree, text):
    lines = text.split("\n")
    calls = []
    unresolved = 0

    def evidence(node, kind):
        return {"line": node.lineno, "kind": kind}

    def value(kind, data, trace):
        bounded = trace if len(trace) <= 8 else trace[:1] + trace[-7:]
        return {"kind": kind, "value": data, "trace": bounded}

    def identity(binding):
        return None if binding is None else (binding["kind"], binding["value"])

    def resolve(node, env):
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            base = resolve(node.value, env)
            if base and base["kind"] == "symbol":
                return value("symbol", base["value"] + "." + node.attr, base["trace"])
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 128:
            return value("literal", node.value, [evidence(node, "literal")])
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = resolve(node.left, env), resolve(node.right, env)
            if left and right and left["kind"] == right["kind"] == "literal":
                combined = left["value"] + right["value"]
                if len(combined) <= 128:
                    return value("literal", combined, left["trace"] + right["trace"])
        return None

    def names_written(node):
        names = {child.id for child in ast.walk(node)
                 if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del))}
        for child in ast.walk(node):
            if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)):
                base = child.value
                while isinstance(base, (ast.Attribute, ast.Subscript)):
                    base = base.value
                if isinstance(base, ast.Name):
                    names.add(base.id)
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                names.update(alias.asname or alias.name.split(".")[0] for alias in child.names)
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.add(child.name)
            if isinstance(child, ast.ExceptHandler) and child.name:
                names.add(child.name)
            if isinstance(child, (ast.Global, ast.Nonlocal)):
                names.update(child.names)
            if isinstance(child, ast.MatchAs) and child.name:
                names.add(child.name)
            if isinstance(child, ast.MatchStar) and child.name:
                names.add(child.name)
            if isinstance(child, ast.MatchMapping) and child.rest:
                names.add(child.rest)
        return names

    def coordinate(node, end=False):
        line = node.end_lineno if end else node.lineno
        byte = node.end_col_offset if end else node.col_offset
        prefix = lines[line - 1].encode("utf-8")[:byte].decode("utf-8")
        return {"line": line, "column": len(prefix.encode("utf-16-le")) // 2 + 1}

    def inspect_call(node, env, conditional):
        nonlocal unresolved
        binding = resolve(node.func, env)
        if not binding or binding["kind"] != "symbol":
            return
        callee = binding["value"]
        if not (callee.startswith("hashlib.") or callee == "hmac.new"):
            return
        argument = None
        algorithm = None
        if callee == "hashlib.new":
            selected = next((kw.value for kw in node.keywords if kw.arg == "name"), node.args[0] if node.args else None)
            argument = resolve(selected, env) if selected is not None else None
        elif callee == "hmac.new":
            selected = next((kw.value for kw in node.keywords if kw.arg == "digestmod"), node.args[2] if len(node.args) > 2 else None)
            argument = resolve(selected, env) if selected is not None else None
        else:
            algorithm = {"hashlib.md5": "MD5", "hashlib.sha1": "SHA-1",
                         "hashlib.sha224": "SHA-224", "hashlib.sha256": "SHA-256",
                         "hashlib.sha3_224": "SHA3-224"}.get(callee)
        if argument:
            label = argument["value"].removeprefix("hashlib.") if argument["kind"] == "symbol" else argument["value"]
            algorithm = HASHES.get(label.replace("_", "").replace("-", "").lower())
        if callee == "hmac.new":
            algorithm = {"MD5": "HMAC-MD5", "SHA-1": "HMAC-SHA1"}.get(algorithm)
        if not algorithm:
            unresolved += 1
            return
        trace = binding["trace"] + (argument["trace"] if argument else []) + [evidence(node, "call")]
        calls.append({
            "algorithm": algorithm, "resolvedCallee": callee,
            "start": coordinate(node), "end": coordinate(node, True),
            "matchedText": ast.get_source_segment(text, node.func),
            "evidence": trace if len(trace) <= 8 else trace[:1] + trace[-7:], "conditional": conditional,
        })

    def invalidate_target(target, env):
        if isinstance(target, ast.Name):
            env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                invalidate_target(item, env)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            base = target.value
            while isinstance(base, (ast.Attribute, ast.Subscript)):
                base = base.value
            binding = resolve(base, env)
            if binding and binding["kind"] == "symbol":
                root = binding["value"].split(".")[0]
                for name in list(env):
                    if env[name]["kind"] == "symbol" and env[name]["value"].split(".")[0] == root:
                        env.pop(name, None)

    def expression(node, env, conditional):
        if node is None:
            return
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # These introduce scopes; do not guess their captured bindings.
            for name in names_written(node):
                env.pop(name, None)
            return
        if isinstance(node, ast.NamedExpr):
            expression(node.value, env, conditional)
            invalidate_target(node.target, env)
            return
        if isinstance(node, ast.Call):
            inspect_call(node, env, conditional)
        for child in ast.iter_child_nodes(node):
            expression(child, env, conditional)

    def assign(target, binding, env, node):
        invalidate_target(target, env)
        if isinstance(target, ast.Name) and binding:
            env[target.id] = value(binding["kind"], binding["value"],
                                   binding["trace"] + [evidence(node, "assignment")])

    def block(statements, env, conditional=False, functions=None, history=None):
        for node in statements:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
                    env.clear()
                else:
                    for alias in node.names:
                        local = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                        env.pop(local, None)
                        module = alias.name if isinstance(node, ast.Import) else node.module
                        if module in ("hashlib", "hmac") and not getattr(node, "level", 0):
                            symbol = module if isinstance(node, ast.Import) else module + "." + alias.name
                            env[local] = value("symbol", symbol, [evidence(node, "import")])
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                expression(node.value, env, conditional)
                binding = resolve(node.value, env) if node.value is not None else None
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    assign(target, binding, env, node)
            elif isinstance(node, ast.AugAssign):
                expression(node.value, env, conditional)
                invalidate_target(node.target, env)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    invalidate_target(target, env)
            elif isinstance(node, ast.If):
                expression(node.test, env, conditional)
                left, right = dict(env), dict(env)
                block(node.body, left, True, history=history)
                block(node.orelse, right, True, history=history)
                env.clear()
                for name in left.keys() & right.keys():
                    if identity(left[name]) == identity(right[name]):
                        env[name] = value(left[name]["kind"], left[name]["value"], left[name]["trace"] + right[name]["trace"])
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for default in node.args.defaults + node.args.kw_defaults:
                    expression(default, env, conditional)
                for decorator in node.decorator_list:
                    expression(decorator, env, conditional)
                env.pop(node.name, None)
                if functions is not None:
                    functions.append(node)
            elif isinstance(node, ast.ClassDef):
                # Class namespaces and closures require a wider scope model.
                env.pop(node.name, None)
                for name in names_written(node):
                    env.pop(name, None)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try, getattr(ast, "TryStar", ast.Try), ast.Match)):
                written = names_written(node)
                inner = dict(env)
                for name in written:
                    inner.pop(name, None)
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        expression(child, inner, True)
                block(getattr(node, "body", []), dict(inner), True)
                block(getattr(node, "orelse", []), dict(inner), True)
                block(getattr(node, "finalbody", []), dict(inner), True)
                for handler in getattr(node, "handlers", []):
                    block(handler.body, dict(inner), True)
                for case in getattr(node, "cases", []):
                    block(case.body, dict(inner), True)
                for name in written:
                    env.pop(name, None)
            else:
                for name in names_written(node):
                    env.pop(name, None)
                expression(node, env, conditional)
            if history is not None:
                for name in names_written(node) | set(env):
                    history.setdefault(name, set()).add(identity(env.get(name)))

    module_env, functions, history = {}, [], {}
    block(tree.body, module_env, functions=functions, history=history)
    global_writes = {name for node in ast.walk(tree) if isinstance(node, ast.Global) for name in node.names}
    stable = {name: binding for name, binding in module_env.items()
              if len(history.get(name, set())) == 1 and name not in global_writes}
    for function in functions:
        env = dict(stable)
        local = set().union(*(names_written(node) for node in function.body)) if function.body else set()
        parameters = function.args.posonlyargs + function.args.args + function.args.kwonlyargs
        parameters += [arg for arg in (function.args.vararg, function.args.kwarg) if arg]
        local.update(arg.arg for arg in parameters)
        for name in local:
            env.pop(name, None)
        block(function.body, env, True)
    return {"calls": calls, "unresolvedCalls": unresolved}

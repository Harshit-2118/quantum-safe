# Copyright (c) 2026 QuantumSafe Scanner Contributors
# SPDX-License-Identifier: MIT
"""Bounded source-only import and value flow for supported digest calls."""
import ast

HASHES = {
    "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha3224": "SHA3-224",
    "ripemd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "whirlpool": "Whirlpool",
}
MODULE_ATTRIBUTES = {
    "hashlib": {"new", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s"},
    "hmac": {"new"},
    "importlib": {"import_module"},
    "builtins": {"__import__", "getattr", "setattr", "delattr", "staticmethod", "classmethod", "property", "object", "isinstance", "issubclass"},
}
IMPLICIT_BUILTINS = {"__import__", "getattr", "setattr", "delattr", "staticmethod", "classmethod", "property", "object", "isinstance", "issubclass"}


def analyze_flow(tree, text, filename="", project=None):
    lines = text.split("\n")
    runtime = project.runtime if project else dict(calls=[], unresolved=set(), stack=[], skipped={},
                                                  invocations=0, steps=0, limitReached=False)
    calls, unresolved = runtime["calls"], runtime["unresolved"]
    definitions, defaults, call_values = {}, {}, {}
    method_modes = {}
    method_classes = {}
    classes = runtime.setdefault("classes", {})
    stack = runtime["stack"]
    skipped = runtime["skipped"]
    global_scope = {}

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    def evidence(node, kind, origin=None):
        item = {"line": node.lineno, "kind": kind}
        if origin or filename:
            item["path"] = filename if origin is None else origin
        return item

    def value(kind, data, trace):
        unique = []
        for step in trace:
            if step not in unique:
                unique.append(step)
        bounded = unique if len(unique) <= 8 else unique[:1] + unique[-7:]
        return {"kind": kind, "value": data, "trace": bounded}

    def identity(binding):
        return None if binding is None else (binding["kind"], binding["value"])

    def invalidate_receivers(items):
        pending, seen = list(items), set()
        while pending:
            item = pending.pop()
            if not item:
                continue
            kind, key = item["kind"], item["value"]
            if kind == "bound-method":
                kind, key = key[2:]
            if kind not in ("class", "instance") or (kind, key) in seen:
                continue
            seen.add((kind, key))
            runtime.setdefault("invalidClasses" if kind == "class" else "invalidInstances", set()).add(key)
            if kind == "instance":
                pending.extend(runtime.get("instances", {}).get(key, {}).values())
            else:
                pending.extend(classes.get(key, {}).get("attrs", {}).values())

    def resolve(node, env):
        if isinstance(node, ast.Call):
            return call_values.get((id(env), id(node)))
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            base = resolve(node.value, env)
            if base and base["kind"] in ("class", "instance"):
                return member(base, node.attr, node)
            if base and base["kind"] == "module" and project:
                item = project.export(base["value"], node.attr)
                if item:
                    return value(item["kind"], item["value"], base["trace"] + item["trace"])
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

    def class_record(node, spec, attribute, receiver, status, reason="", origin=None, column=None):
        records = runtime.setdefault("methodResolution", {})
        origin = filename if origin is None else origin
        key = (origin, node.lineno, node.col_offset, spec["path"], spec["line"], attribute, receiver, status, reason)
        if key not in records:
            if len(records) >= 256:
                runtime["limitReached"] = True
                return False
            records[key] = dict(path=origin, line=node.lineno, column=coordinate(node)["column"] if column is None else column,
                                classPath=spec["path"], classLine=spec["line"], className=spec["name"],
                                attribute=attribute, receiverKind=receiver, status=status, reason=reason)
        return True

    def member(base, name, node):
        key = base["value"][:2]
        spec = classes.get(key)
        if not spec:
            return None
        reason = spec["reason"] if not spec["supported"] else ""
        if key in runtime.get("invalidClasses", set()) or (base["kind"] == "instance" and base["value"] in runtime.get("invalidInstances", set())):
            reason = "receiver-state-invalidated"
        if reason:
            class_record(node, spec, name, base["kind"], "unresolved", reason)
            return None
        if base["kind"] == "instance":
            fields = runtime["instances"].get(base["value"], {})
            if name in fields:
                item = fields[name]
                class_record(node, spec, name, "instance-field", "resolved" if item else "unresolved", "" if item else "unknown-field-value")
                return value(item["kind"], item["value"], base["trace"] + item["trace"] + [evidence(node, "instance-field")]) if item else None
        item = spec["attrs"].get(name)
        if not item:
            class_record(node, spec, name, base["kind"], "unresolved", "unsupported-or-missing-member")
            if name in spec["attrs"] and name not in spec["plainAttrs"]:
                invalidate_receivers([base])
            return None
        mode = spec["modes"].get(name, "instance" if item["kind"] == "function" else "value")
        result = item
        if mode == "class" or (mode == "instance" and base["kind"] == "instance"):
            receiver_kind = "class" if mode == "class" else "instance"
            receiver_value = key if mode == "class" else base["value"]
            result = value("bound-method", (*item["value"], receiver_kind, receiver_value), item["trace"])
        access = "unbound" if mode == "instance" and base["kind"] == "class" else mode
        if not class_record(node, spec, name, access, "resolved"):
            return None
        return value(result["kind"], result["value"], base["trace"] + result["trace"] + [evidence(node, "method-binding")])

    def define_class(node, env, functions):
        key = (filename, node.lineno)
        if len(classes) >= 256:
            runtime["limitReached"] = True
            return None
        spec = dict(path=filename, line=node.lineno, name=node.name, supported=True, reason="", attrs={}, modes={}, plainAttrs=set())
        classes[key] = spec
        def reject(reason):
            spec.update(supported=False, reason=reason)
        if node.decorator_list or node.keywords or any(identity(resolve(base, env)) != ("symbol", "builtins.object") for base in node.bases):
            reject("inheritance-metaclass-or-class-decorator")
        class_env = dict(env)
        for statement in node.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                spec["plainAttrs"].discard(statement.name)
                if statement.name in ("__getattr__", "__getattribute__", "__setattr__", "__delattr__", "__new__", "__init_subclass__",
                                      "__get__", "__set__", "__delete__", "__set_name__", "__class__", "__dict__"):
                    reject("custom-object-protocol")
                mode = "instance"
                if statement.decorator_list:
                    decorator = resolve(statement.decorator_list[0], class_env) if len(statement.decorator_list) == 1 else None
                    mode = {("symbol", "builtins.staticmethod"): "static", ("symbol", "builtins.classmethod"): "class",
                            ("symbol", "builtins.property"): "descriptor"}.get(identity(decorator), "unsupported")
                if mode == "unsupported":
                    reject("unsupported-method-decorator")
                if mode == "descriptor":
                    spec["attrs"][statement.name] = None
                    continue
                definitions[statement.lineno] = statement
                method_modes[statement.lineno] = "constructor" if statement.name == "__init__" and mode == "instance" else mode
                method_classes[statement.lineno] = key
                for default in statement.args.defaults + statement.args.kw_defaults:
                    expression(default, class_env, True)
                positional = statement.args.posonlyargs + statement.args.args
                captured = {arg.arg: resolve(default, class_env) for arg, default in
                            zip(positional[len(positional) - len(statement.args.defaults):], statement.args.defaults)}
                captured.update({arg.arg: resolve(default, class_env) for arg, default in
                                 zip(statement.args.kwonlyargs, statement.args.kw_defaults) if default is not None})
                defaults[statement.lineno] = captured
                item = value("function", (filename, statement.lineno), [evidence(statement, "method-definition")])
                spec["attrs"][statement.name], spec["modes"][statement.name] = item, mode
                # Defaults are evaluated in the class namespace; method bodies use module globals.
                class_env[statement.name] = item if mode == "instance" else None
            elif isinstance(statement, (ast.Assign, ast.AnnAssign)):
                if isinstance(statement, ast.AnnAssign) and statement.value is None:
                    if any(isinstance(child, ast.Call) for child in ast.walk(statement.annotation)):
                        reject("unsupported-class-body")
                    continue
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                if any(not isinstance(target, ast.Name) for target in targets) or any(isinstance(child, ast.Call) for child in ast.walk(statement)):
                    reject("unsupported-class-body")
                    continue
                item = resolve(statement.value, class_env)
                for target in targets:
                    if target.id in ("__slots__", "__getattribute__", "__getattr__", "__setattr__", "__new__", "__class__", "__dict__",
                                     "__get__", "__set__", "__delete__", "__set_name__", "__bases__", "__mro__"):
                        reject("custom-object-protocol")
                    spec["attrs"][target.id] = item
                    spec["plainAttrs"].discard(target.id)
                    if isinstance(statement.value, ast.Constant) and isinstance(statement.value.value, (type(None), bool, int, float, bytes)):
                        spec["plainAttrs"].add(target.id)
                    spec["modes"].pop(target.id, None)
                    if item:
                        class_env[target.id] = item
                    else:
                        class_env.pop(target.id, None)
            elif not isinstance(statement, ast.Pass) and not (isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)):
                reject("unsupported-class-body")
        if spec["supported"] and functions is not None:
            functions.extend(definitions[item["value"][1]] for item in spec["attrs"].values()
                             if item and item["kind"] == "function" and item["value"][0] == filename and item["value"][1] in method_modes)
        return value("class", key, [evidence(node, "class-definition")])

    def construct(node, binding, env, arguments, keywords, call_file, call_column):
        key = binding["value"]
        spec = classes[key]
        def unknown(reason):
            invalidate_receivers(arguments + keywords)
            class_record(node, spec, "__init__", "constructor", "unresolved", reason, call_file, call_column)
            return None
        if not spec["supported"] or key in runtime.get("invalidClasses", set()):
            return unknown(spec["reason"] or "receiver-state-invalidated")
        init = spec["attrs"].get("__init__")
        if "__init__" in spec["attrs"] and (not init or spec["modes"].get("__init__") != "instance"):
            return unknown("unsupported-constructor")
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords):
            return unknown("expanded-arguments")
        if not init and (node.args or node.keywords):
            return unknown("invalid-arguments")
        if len(runtime.setdefault("instances", {})) >= 256:
            runtime["limitReached"] = True
            return unknown("instance-budget")
        if init:
            function = definitions[init["value"][1]]
            positional = function.args.posonlyargs + function.args.args
            if not positional or function.args.vararg or function.args.kwarg:
                return unknown("unsupported-constructor")
            receiver = positional[0].arg
            for statement in function.body:
                if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Pass, ast.Expr)):
                    return unknown("complex-constructor")
                for child in ast.walk(statement):
                    if isinstance(child, ast.Call) and any(isinstance(part, ast.Name) and part.id == receiver for part in ast.walk(child)):
                        return unknown("receiver-escape-in-constructor")
                    if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        if (not isinstance(child, ast.Attribute) or not isinstance(child.value, ast.Name) or child.value.id != receiver or
                                child.attr.startswith("__") or (child.attr in spec["attrs"] and spec["attrs"][child.attr] is None and child.attr not in spec["plainAttrs"])):
                            return unknown("unsupported-constructor-write")
            args = [value("instance", (*key, len(runtime["instances"])), binding["trace"])] + arguments
            supplied = {arg.arg for arg in positional[:len(args)]}
            allowed = {arg.arg for arg in function.args.args + function.args.kwonlyargs}
            keyword_names = [kw.arg for kw in node.keywords]
            if len(args) > len(positional) or len(set(keyword_names)) != len(keyword_names) or any(kw.arg not in allowed or kw.arg in supplied for kw in node.keywords):
                return unknown("invalid-arguments")
            supplied.update(kw.arg for kw in node.keywords)
            if any(arg.arg not in supplied and arg.arg not in defaults.get(function.lineno, {}) for arg in positional + function.args.kwonlyargs):
                return unknown("invalid-arguments")
        instance = value("instance", (*key, len(runtime["instances"])), binding["trace"] + [evidence(node, "instance-construction", call_file)])
        runtime["instances"][instance["value"]] = {}
        if init:
            initializing = runtime.setdefault("initializing", set())
            initializing.add(instance["value"])
            before = runtime["invocations"]
            try:
                invoke(node, init, env, [instance] + arguments, keywords, call_file, call_column)
            finally:
                initializing.remove(instance["value"])
            if (runtime["invocations"] == before or instance["value"] in runtime.get("invalidInstances", set()) or
                    key in runtime.get("invalidClasses", set()) or runtime["limitReached"]):
                return unknown("constructor-analysis-incomplete")
        if not class_record(node, spec, "__init__", "constructor", "resolved", origin=call_file, column=call_column):
            return None
        return instance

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
        binding = resolve(node.func, env)
        if not binding or binding["kind"] != "symbol":
            return
        callee = binding["value"]
        if not (callee.startswith("hashlib.") or callee == "hmac.new"):
            return
        if callee.split(".")[0] in runtime.get("mutatedRoots", set()):
            unresolved.add((filename, node.lineno, node.col_offset))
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
        if argument and argument["kind"] in ("symbol", "literal"):
            label = argument["value"].removeprefix("hashlib.") if argument["kind"] == "symbol" else argument["value"]
            algorithm = HASHES.get(label.replace("_", "").replace("-", "").lower())
        if callee == "hmac.new":
            algorithm = {"MD5": "HMAC-MD5", "SHA-1": "HMAC-SHA1"}.get(algorithm)
        if not algorithm:
            unresolved.add((filename, node.lineno, node.col_offset))
            return
        context = [step for trace in runtime.get("contextTraces", []) for step in trace]
        trace = binding["trace"] + context + (argument["trace"] if argument else []) + [evidence(node, "call")]
        calls.append({
            "path": filename,
            "algorithm": algorithm, "resolvedCallee": callee,
            "start": coordinate(node), "end": coordinate(node, True),
            "matchedText": ast.get_source_segment(text, node.func),
            "evidence": trace if len(trace) <= 8 else trace[:1] + trace[-7:], "conditional": conditional,
            "callChains": [list(stack)] if stack else [],
        })

    def dynamic_import(node, binding, env):
        if not binding or binding["kind"] != "symbol" or binding["value"] not in (
                "importlib.import_module", "builtins.__import__"):
            return None
        importer = binding["value"]
        records = runtime.setdefault("dynamicImports", {})

        def record(status, reason="", module=""):
            key = (filename, node.lineno, node.col_offset, importer, module, status, reason)
            if key not in records:
                if len(records) >= 256:
                    runtime["limitReached"] = True
                    return False
                records[key] = dict(path=filename, line=node.lineno, column=coordinate(node)["column"],
                                    importer=importer, module=module, status=status, reason=reason)
            return True

        def unknown(reason):
            record("unresolved", reason)
            return None

        if (project and project.invalidated) or importer.split(".")[0] in runtime.get("mutatedRoots", set()):
            return unknown("import-state-mutated")
        parameters = ["name", "package"] if importer == "importlib.import_module" else ["name", "globals", "locals", "fromlist", "level"]
        if (len(node.args) > len(parameters) or any(isinstance(arg, ast.Starred) for arg in node.args)
                or any(kw.arg is None for kw in node.keywords)):
            return unknown("unsupported-arguments")
        selected = dict(zip(parameters, node.args))
        for kw in node.keywords:
            if kw.arg not in parameters or kw.arg in selected:
                return unknown("invalid-arguments")
            selected[kw.arg] = kw.value
        name = resolve(selected.get("name"), env)
        if not name or name["kind"] != "literal":
            return unknown("unknown-module-name")
        module = name["value"]
        trace = binding["trace"] + name["trace"]
        fromlist = False
        if importer == "importlib.import_module" and module.startswith("."):
            package = resolve(selected.get("package"), env)
            if not package or package["kind"] != "literal" or not package["value"]:
                return unknown("unknown-package")
            level = len(module) - len(module.lstrip("."))
            parts = package["value"].split(".")
            if level > len(parts) or not all(part.isidentifier() for part in parts):
                return unknown("invalid-relative-import")
            module = ".".join(parts[:len(parts) - level + 1] + ([module[level:]] if module[level:] else []))
            trace += package["trace"]
        elif importer == "builtins.__import__":
            for key in ("globals", "locals"):
                supplied = selected.get(key)
                if supplied is not None and not (isinstance(supplied, ast.Constant) and supplied.value is None):
                    return unknown("custom-import-context")
            level = selected.get("level")
            if level is not None and not (isinstance(level, ast.Constant) and type(level.value) is int and level.value == 0):
                return unknown("unsupported-import-level")
            supplied = selected.get("fromlist")
            if supplied is not None:
                if not isinstance(supplied, (ast.Tuple, ast.List)) or not all(
                        isinstance(item, ast.Constant) and isinstance(item.value, str) for item in supplied.elts):
                    return unknown("unknown-fromlist")
                if any(not item.value.isidentifier() for item in supplied.elts):
                    return unknown("unsupported-fromlist")
                fromlist = bool(supplied.elts)
        if not module or not all(part.isidentifier() for part in module.split(".")):
            return unknown("invalid-module-name")
        if module in ("hashlib", "hmac", "importlib", "builtins") and not (project and project.has_module(module)):
            imported = value("symbol", module, [])
        elif project:
            imported = project.module(module, filename)
            if imported:
                project.edges.add((filename, module))
                if importer == "builtins.__import__" and not fromlist and "." in module:
                    imported = project.module(module.split(".")[0], filename)
        else:
            imported = None
        if not imported:
            record("unresolved", "unavailable-module", module)
            return None
        if not record("resolved", module=module):
            return None
        return value(imported["kind"], imported["value"], trace + imported["trace"] + [evidence(node, "dynamic-import")])

    def getattr_dispatch(node, binding, env):
        if not binding or binding["kind"] != "symbol" or binding["value"] != "builtins.getattr":
            return None
        records = runtime.setdefault("dynamicDispatch", {})
        target_name, attribute = "", ""

        def record(status, reason="", kind=""):
            key = (filename, node.lineno, node.col_offset, target_name, attribute, status, reason, kind)
            if key not in records:
                if len(records) >= 256:
                    runtime["limitReached"] = True
                    return False
                records[key] = dict(path=filename, line=node.lineno, column=coordinate(node)["column"],
                                    dispatcher="builtins.getattr", target=target_name, attribute=attribute,
                                    status=status, reason=reason, resolvedKind=kind, hasDefault=len(node.args) == 3)
            return True

        def unknown(reason):
            target = resolve(node.args[0], env) if node.args else None
            if target and target["kind"] in ("class", "instance"):
                spec = classes[target["value"][:2]]
                if any(item is None and name not in spec["plainAttrs"] for name, item in spec["attrs"].items()):
                    invalidate_receivers([target])
            record("unresolved", reason)
            return None

        if (project and project.invalidated) or "builtins" in runtime.get("mutatedRoots", set()):
            return unknown("module-state-mutated")
        # getattr's arguments are positional-only. Never infer a missing attribute
        # from the export map, which contains only values supported by this analysis.
        if len(node.args) not in (2, 3) or node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
            return unknown("unsupported-arguments")
        name = resolve(node.args[1], env)
        if not name or name["kind"] != "literal":
            return unknown("unknown-attribute-name")
        if not name["value"].isidentifier():
            return unknown("unsupported-attribute-name")
        attribute = name["value"]
        target = resolve(node.args[0], env)
        if not target or target["kind"] not in ("module", "symbol", "class", "instance"):
            return unknown("unsupported-target")
        target_name = classes[target["value"][:2]]["name"] if target["kind"] in ("class", "instance") else target["value"]
        if target["kind"] == "symbol" and target_name.split(".")[0] in runtime.get("mutatedRoots", set()):
            return unknown("module-state-mutated")
        item = None
        if target["kind"] in ("class", "instance"):
            item = member(target, attribute, node)
        elif target["kind"] == "module" and project:
            candidates = project.index.get(target_name, [])
            state = project.load(candidates[0]) if len(candidates) == 1 else None
            item = state["exports"].get(attribute) if state else None
        elif target["kind"] == "symbol" and attribute in MODULE_ATTRIBUTES.get(target_name, set()):
            item = value("symbol", target_name + "." + attribute, [])
        else:
            return unknown("unsupported-target" if target_name not in MODULE_ATTRIBUTES else "unverified-attribute")
        if not item:
            return unknown("unverified-attribute")
        if not record("resolved", kind=item["kind"]):
            return None
        return value(item["kind"], item["value"], binding["trace"] + target["trace"] + name["trace"] +
                     item["trace"] + [evidence(node, "getattr-dispatch")])

    def invoke(node, binding, env, arguments=None, keywords=None, call_file=None, call_column=None):
        if not binding or binding["kind"] not in ("function", "class", "bound-method"):
            return None
        owner, line = binding["value"][:2]
        arguments = [resolve(arg, env) for arg in node.args] if arguments is None else arguments
        keywords = [resolve(kw.value, env) for kw in node.keywords] if keywords is None else keywords
        call_file = filename if call_file is None else call_file
        call_column = coordinate(node)["column"] if call_column is None else call_column
        if owner != filename:
            state = project.load(owner) if project else None
            if not state:
                skip("unavailable-module")
                return None
            return state["invoke"](node, binding, env,
                                   arguments, keywords, call_file, call_column)
        if binding["kind"] == "class":
            return construct(node, binding, env, arguments, keywords, call_file, call_column)
        if binding["kind"] == "bound-method":
            receiver_kind, receiver_value = binding["value"][2:]
            if receiver_value[:2] in runtime.get("invalidClasses", set()) or receiver_value in runtime.get("invalidInstances", set()):
                skip("receiver-state-invalidated")
                return None
            receiver = value(receiver_kind, receiver_value, binding["trace"])
            return invoke(node, value("function", (owner, line), binding["trace"]), env,
                          [receiver] + arguments, keywords, call_file, call_column)
        function = definitions[line]
        constructor = method_modes.get(line) == "constructor" and arguments and arguments[0] and arguments[0]["kind"] == "instance" and arguments[0]["value"] in runtime.get("initializing", set())
        if len(stack) >= 4 or runtime["invocations"] >= 128:
            runtime["limitReached"] = True
            skip("call-budget")
            invalidate_receivers(arguments + keywords)
            return None
        if any(item["functionLine"] == function.lineno and item.get("functionPath", "") == filename for item in stack):
            skip("recursive-call")
            invalidate_receivers(arguments + keywords)
            return None
        # Calls with mutation or dynamic signatures cannot supply trusted summaries.
        if ((function.decorator_list and method_modes.get(line) not in ("static", "class")) or isinstance(function, ast.AsyncFunctionDef) or
                function.args.vararg or function.args.kwarg or
                any(isinstance(child, (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom,
                                       ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) or
                    (not constructor and isinstance(child, (ast.Attribute, ast.Subscript)) and
                     isinstance(child.ctx, (ast.Store, ast.Del)))
                    for statement in function.body for child in ast.walk(statement))):
            skip("unsupported-function")
            writes = [child for statement in function.body for child in ast.walk(statement)
                      if isinstance(child, (ast.Attribute, ast.Subscript)) and
                      isinstance(child.ctx, (ast.Store, ast.Del))]
            roots = []
            for child in writes:
                base = child.value
                while isinstance(base, (ast.Attribute, ast.Subscript)):
                    base = base.value
                roots.append(resolve(base, global_scope))
            known = [item for item in arguments + keywords + roots if item]
            invalidate_receivers(known)
            global_write = any(isinstance(child, (ast.Global, ast.Nonlocal))
                               for statement in function.body for child in ast.walk(statement))
            affected_roots = {item["value"].split(".")[0] for item in known
                              if writes and item["kind"] == "symbol"}
            module_write = writes and any(item["kind"] == "module" for item in known)
            runtime.setdefault("mutatedRoots", set()).update(affected_roots)
            if project and (global_write or module_write or affected_roots.intersection(MODULE_ATTRIBUTES)):
                project.invalidate()

            def affected(item):
                return item and (global_write or module_write or
                                 (item["kind"] == "symbol" and item["value"].split(".")[0] in affected_roots))

            # Unsupported signatures alone do not imply provider mutation.
            for name in list(env):
                if affected(env[name]):
                    env.pop(name, None)
            for captured in defaults.values():
                for name, item in captured.items():
                    if affected(item):
                        captured[name] = None
            return None
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords):
            skip("expanded-arguments")
            invalidate_receivers(arguments + keywords)
            return None
        positional = function.args.posonlyargs + function.args.args
        if len(arguments) > len(positional):
            skip("invalid-arguments")
            return None
        supplied = {parameter.arg: item for parameter, item in zip(positional, arguments)}
        allowed = {arg.arg for arg in function.args.args + function.args.kwonlyargs}
        for kw, item in zip(node.keywords, keywords):
            if kw.arg not in allowed or kw.arg in supplied:
                skip("invalid-arguments")
                return None
            supplied[kw.arg] = item
        captured = defaults.get(function.lineno, {})
        parameters = positional + function.args.kwonlyargs
        if any(arg.arg not in supplied and arg.arg not in captured for arg in parameters):
            skip("invalid-arguments")
            return None
        local = set().union(*(names_written(statement) for statement in function.body)) if function.body else set()
        local.update(arg.arg for arg in parameters)
        inner = {name: item for name, item in global_scope.items() if name not in local}
        if line in method_classes and "__class__" not in local:
            inner["__class__"] = value("class", method_classes[line], binding["trace"])
        for parameter in parameters:
            item = supplied.get(parameter.arg) if parameter.arg in supplied else captured.get(parameter.arg)
            if item:
                inner[parameter.arg] = value(item["kind"], item["value"], binding["trace"] + item["trace"] + [evidence(node, "argument", call_file)])
        runtime["invocations"] += 1
        by_file = runtime.setdefault("invocationsByFile", {})
        by_file[filename] = by_file.get(filename, 0) + 1
        edge = {"line": node.lineno, "functionLine": function.lineno}
        if filename or call_file:
            edge.update(path=call_file, functionPath=filename)
        stack.append(edge)
        context_traces = runtime.setdefault("contextTraces", [])
        context_traces.append(binding["trace"])
        try:
            returned, result = block(function.body, inner, True)
        finally:
            stack.pop()
            context_traces.pop()
        if returned and result:
            return value(result["kind"], result["value"], binding["trace"] + result["trace"] + [evidence(node, "return-call", call_file)])
        return None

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
            if binding and binding["kind"] in ("class", "instance"):
                invalidate_receivers([binding])
                return
            if binding and binding["kind"] == "module" and project:
                project.invalidate()
                env.clear()
                return
            if binding and binding["kind"] == "symbol":
                root = binding["value"].split(".")[0]
                runtime.setdefault("mutatedRoots", set()).add(root)
                if project and root in MODULE_ATTRIBUTES:
                    project.invalidate()
                for name in list(env):
                    if env[name]["kind"] == "symbol" and env[name]["value"].split(".")[0] == root:
                        env.pop(name, None)
                for captured in defaults.values():
                    for name, item in captured.items():
                        if item and item["kind"] == "symbol" and item["value"].split(".")[0] == root:
                            captured[name] = None

    def expression(node, env, conditional):
        if node is None:
            return
        if isinstance(node, ast.Attribute):
            expression(node.value, env, conditional)
            resolve(node, env)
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
            # Evaluate child calls first so argument/return summaries are available.
            expression(node.func, env, conditional)
            for arg in node.args:
                expression(arg, env, conditional)
            for kw in node.keywords:
                expression(kw.value, env, conditional)
            inspect_call(node, env, conditional)
            binding = resolve(node.func, env)
            if binding and binding["kind"] == "symbol" and binding["value"] in ("builtins.setattr", "builtins.delattr"):
                required = 3 if binding["value"] == "builtins.setattr" else 2
                if len(node.args) == required and not node.keywords and not any(isinstance(arg, ast.Starred) for arg in node.args):
                    invalidate_target(ast.Attribute(value=node.args[0], attr="<dynamic>", ctx=ast.Store()), env)
            imported = dynamic_import(node, binding, env)
            dispatched = getattr_dispatch(node, binding, env)
            call_values[(id(env), id(node))] = imported if imported is not None else dispatched if dispatched is not None else invoke(node, binding, env)
            guard_type = resolve(node.args[1], env) if len(node.args) == 2 and not node.keywords else None
            pure_type_guard = (binding and binding["kind"] == "symbol" and
                               binding["value"] in ("builtins.isinstance", "builtins.issubclass") and guard_type and
                               guard_type["kind"] == "class" and classes[guard_type["value"]]["supported"])
            known_handler = binding and (binding["kind"] in ("function", "class", "bound-method") or
                                         (binding["kind"] == "symbol" and binding["value"] in
                                          ("builtins.getattr", "builtins.setattr", "builtins.delattr")))
            if not pure_type_guard and not known_handler:
                escaped = [resolve(arg, env) for arg in node.args] + [resolve(kw.value, env) for kw in node.keywords]
                if isinstance(node.func, ast.Attribute):
                    escaped.append(resolve(node.func.value, env))
                if binding and binding["kind"] in ("class", "instance"):
                    escaped.append(binding)
                invalidate_receivers(escaped)
            return
        for child in ast.iter_child_nodes(node):
            expression(child, env, conditional)

    def assign(target, binding, env, node):
        if isinstance(target, ast.Attribute):
            receiver = resolve(target.value, env)
            if receiver and receiver["kind"] == "instance" and receiver["value"] in runtime.get("initializing", set()):
                runtime["instances"][receiver["value"]][target.attr] = value(binding["kind"], binding["value"], binding["trace"] + [evidence(node, "field-initialization")]) if binding else None
                return
        invalidate_target(target, env)
        if isinstance(target, ast.Name) and binding:
            env[target.id] = value(binding["kind"], binding["value"],
                                   binding["trace"] + [evidence(node, "assignment")])

    def block(statements, env, conditional=False, functions=None, history=None):
        for node in statements:
            runtime["steps"] += 1
            if runtime["steps"] > 20000:
                runtime["limitReached"] = True
                return True, None
            if isinstance(node, ast.Return):
                expression(node.value, env, conditional)
                result = resolve(node.value, env)
                if result:
                    result = value(result["kind"], result["value"], result["trace"] + [evidence(node, "return")])
                return True, result
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
                    env.clear()
                    if project:
                        project.issue(filename, "wildcard-import", node.module or "")
                else:
                    for alias in node.names:
                        local = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                        env.pop(local, None)
                        module = alias.name if isinstance(node, ast.Import) else node.module
                        imported = project.import_binding(filename, node, alias) if project else None
                        if imported:
                            env[local] = value(imported["kind"], imported["value"], imported["trace"] + [evidence(node, "import")])
                        elif module in ("hashlib", "hmac", "importlib", "builtins") and not getattr(node, "level", 0) and not (project and project.has_module(module)):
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
                left_return, left_value = block(node.body, left, True, history=history)
                right_return, right_value = block(node.orelse, right, True, history=history)
                if left_return or right_return:
                    # A partial early return makes subsequent value summaries unknown.
                    result = left_value if left_return and right_return and identity(left_value) == identity(right_value) else None
                    return True, result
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
                    definitions[node.lineno] = node
                    positional = node.args.posonlyargs + node.args.args
                    captured = {arg.arg: resolve(default, env) for arg, default in
                                zip(positional[len(positional) - len(node.args.defaults):], node.args.defaults)}
                    captured.update({arg.arg: resolve(default, env) for arg, default in
                                     zip(node.args.kwonlyargs, node.args.kw_defaults) if default is not None})
                    defaults[node.lineno] = captured
                    env[node.name] = value("function", (filename, node.lineno), [evidence(node, "definition")])
            elif isinstance(node, ast.ClassDef):
                env.pop(node.name, None)
                if functions is not None:
                    defined = define_class(node, env, functions)
                    if defined:
                        env[node.name] = defined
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
                if any(isinstance(child, (ast.Return, ast.Break, ast.Continue)) for child in ast.walk(node)):
                    return True, None
            else:
                for name in names_written(node):
                    env.pop(name, None)
                expression(node, env, conditional)
            if history is not None:
                for name in names_written(node) | set(env):
                    history.setdefault(name, set()).add(identity(env.get(name)))
        return False, None

    def baseline(functions, stable):
        for function in functions:
            env = dict(stable)
            local = set().union(*(names_written(node) for node in function.body)) if function.body else set()
            parameters = function.args.posonlyargs + function.args.args + function.args.kwonlyargs
            parameters += [arg for arg in (function.args.vararg, function.args.kwarg) if arg]
            local.update(arg.arg for arg in parameters)
            for name in local:
                env.pop(name, None)
            if function.lineno in method_classes and "__class__" not in local:
                env["__class__"] = value("class", method_classes[function.lineno], [])
            block(function.body, env, True)

    module_env = {name: value("symbol", "builtins." + name, []) for name in IMPLICIT_BUILTINS}
    if filename:
        module_env["__package__"] = value("literal", ".".join(filename.split("/")[:-1]), [])
    functions, history = [], {}
    global_scope = module_env
    block(tree.body, module_env, functions=functions, history=history)
    global_writes = {name for node in ast.walk(tree) if isinstance(node, ast.Global) for name in node.names}
    stable = {name: binding for name, binding in module_env.items()
              if len(history.get(name, set())) == 1 and name not in global_writes}
    global_scope = stable
    if project:
        exports = dict(stable)
        # Built-ins are visible to module code without becoming module attributes.
        explicitly_bound = set()
        pending = list(tree.body)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                explicitly_bound.add(node.name)
                continue
            if isinstance(node, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                continue
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                explicitly_bound.add(node.id)
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                explicitly_bound.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
            pending.extend(ast.iter_child_nodes(node))
        for name in IMPLICIT_BUILTINS - explicitly_bound:
            exports.pop(name, None)
        return {"exports": exports, "invoke": invoke, "baseline": lambda: baseline(functions, stable)}

    baseline(functions, stable)
    return flow_result(runtime)


def flow_result(runtime):
    unique = {}
    for call in runtime["calls"]:
        key = (call["path"], call["start"]["line"], call["start"]["column"], call["algorithm"], call["resolvedCallee"])
        if key not in unique:
            unique[key] = call
        else:
            for chain in call["callChains"]:
                if chain not in unique[key]["callChains"]:
                    unique[key]["callChains"].append(chain)
    return {"calls": list(unique.values()), "unresolvedCalls": len(runtime["unresolved"]),
            "interproceduralCalls": runtime["invocations"], "skippedCalls": runtime["skipped"],
            "limitReached": runtime["limitReached"],
            "dynamicImports": [item for _, item in sorted(runtime.get("dynamicImports", {}).items())],
            "dynamicDispatch": [item for _, item in sorted(runtime.get("dynamicDispatch", {}).items())],
            "classDefinitions": [dict(path=spec["path"], line=spec["line"], name=spec["name"],
                                      supported=spec["supported"], reason=spec["reason"])
                                 for _, spec in sorted(runtime.get("classes", {}).items())],
            "methodResolution": [item for _, item in sorted(runtime.get("methodResolution", {}).items())]}


class ProjectFlow:
    """Resolve only supplied source strings. Never consult sys.path or import code."""

    def __init__(self, sources):
        self.sources = sources
        self.index, self.states, self.loading = {}, {}, set()
        self.issues, self.edges = set(), set()
        self.invalidated = False
        self.runtime = dict(calls=[], unresolved=set(), stack=[], skipped={},
                            invocations=0, steps=0, limitReached=False)
        # Budgets are shared across all modules, including recursive import loads.
        for filename in sorted(sources):
            parts = filename[:-3].split("/")
            if parts[-1] == "__init__":
                parts = parts[:-1]
            if not parts or not all(part.isidentifier() for part in parts):
                continue
            name = ".".join(parts)
            self.index.setdefault(name, []).append(filename)
            for index in range(1, len(parts)):
                self.index.setdefault(".".join(parts[:index]), [])

    def issue(self, path, reason, module=""):
        self.issues.add((path, reason, module))

    def has_module(self, name):
        return name in self.index

    def load(self, filename):
        if filename in self.states:
            return self.states[filename]
        if filename in self.loading:
            self.issue(filename, "import-cycle")
            return None
        if len(self.loading) >= 16:
            self.runtime["limitReached"] = True
            self.issue(filename, "import-depth-limit")
            return None
        self.loading.add(filename)
        try:
            try:
                tree = ast.parse(self.sources[filename])
            except (SyntaxError, ValueError, RecursionError):
                self.issue(filename, "parse-error")
                self.states[filename] = None
                return None
            state = analyze_flow(tree, self.sources[filename], filename, self)
            self.states[filename] = state
            return state
        finally:
            self.loading.remove(filename)

    def module(self, name, origin):
        candidates = self.index.get(name)
        if candidates is None:
            self.issue(origin, "external-or-missing-module", name)
            return None
        if len(candidates) > 1:
            self.issue(origin, "ambiguous-module", name)
            return None
        if "." in name:
            parent = name.rsplit(".", 1)[0]
            parent_files = self.index.get(parent, [])
            if not any(filename in self.loading for filename in parent_files) and not self.module(parent, origin):
                return None
        if candidates and not self.load(candidates[0]):
            return None
        return dict(kind="module", value=name, trace=[])

    def export(self, module, name):
        if self.invalidated:
            return None
        candidates = self.index.get(module, [])
        state = self.load(candidates[0]) if len(candidates) == 1 else None
        item = state["exports"].get(name) if state else None
        child = module + "." + name
        if item and child in self.index:
            self.issue(candidates[0], "ambiguous-export", child)
            return None
        if item:
            return item
        if child in self.index:
            return self.module(child, candidates[0] if candidates else module)
        return None

    def import_binding(self, filename, node, alias):
        if self.invalidated:
            return None
        if isinstance(node, ast.Import):
            name = alias.name
        else:
            name = node.module or ""
            if node.level:
                package = filename.split("/")[:-1]
                if node.level > len(package):
                    self.issue(filename, "relative-import-outside-root", name)
                    return None
                parts = package[:len(package) - node.level + 1]
                name = ".".join(parts + ([name] if name else []))
        if name in ("hashlib", "hmac", "importlib", "builtins") and not self.has_module(name):
            return None
        if isinstance(node, ast.ImportFrom) and not node.module and node.level:
            child = name + "." + alias.name
            if child in self.index and any(path in self.loading for path in self.index.get(name, [])):
                self.edges.add((filename, child))
                return self.module(child, filename)
        loaded = self.module(name, filename)
        if not loaded:
            return None
        self.edges.add((filename, name))
        if isinstance(node, ast.ImportFrom):
            item = self.export(name, alias.name)
            if not item:
                self.issue(filename, "unresolved-export", name + "." + alias.name)
            return item
        if not alias.asname and "." in name:
            return self.module(name.split(".")[0], filename)
        return loaded

    def invalidate(self):
        self.invalidated = True
        self.issue("", "module-mutation")

    def analyze(self):
        for filename in sorted(self.sources):
            self.load(filename)
        for filename in sorted(self.states):
            state = self.states[filename]
            if state:
                state["baseline"]()
        result = flow_result(self.runtime)
        result["modules"] = len(self.states)
        result["imports"] = [dict(path=path, module=module) for path, module in sorted(self.edges)]
        result["issues"] = [dict(path=path, reason=reason, module=module) for path, reason, module in sorted(self.issues)]
        result["files"] = {filename: dict(calls=[call for call in result["calls"] if call["path"] == filename],
                                         unresolvedCalls=sum(site[0] == filename for site in self.runtime["unresolved"]),
                                         interproceduralCalls=self.runtime.get("invocationsByFile", {}).get(filename, 0),
                                         skippedCalls={}, limitReached=result["limitReached"],
                                         dynamicImports=[item for item in result["dynamicImports"] if item["path"] == filename],
                                         dynamicDispatch=[item for item in result["dynamicDispatch"] if item["path"] == filename],
                                         classDefinitions=[item for item in result["classDefinitions"] if item["path"] == filename],
                                         methodResolution=[item for item in result["methodResolution"] if item["path"] == filename])
                           for filename in sorted(self.sources)}
        return result

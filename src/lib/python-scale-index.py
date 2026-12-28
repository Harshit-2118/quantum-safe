"""Scanner-owned bounded dependency *index*, never target code execution.
Appended to the existing python-flow worker program: it shares only the closed
external-provider vocabulary and AST parser. These are possible edges, not proof.
"""
import ast
import hashlib
import json
import sys
from collections import defaultdict

def scale_index(sources):
    max_files, max_bytes, max_nodes, max_edges = 1000, 16 * 1024**2, 300000, 50000
    if type(sources) is not dict or len(sources) > max_files:
        raise ValueError("index-budget")
    sizes = {p: len(s.encode("utf-8")) for p, s in sources.items()}
    if sum(sizes.values()) > max_bytes or any(n > 1024**2 for n in sizes.values()):
        raise ValueError("index-budget")
    local = defaultdict(list)
    names = {}
    unresolved = defaultdict(set)
    for file in sorted(sources):
        parts = file[:-3].split("/") if file.endswith(".py") else []
        if parts and parts[-1] == "__init__":
            parts = parts[:-1]
        if not parts or not all(p.isidentifier() for p in parts):
            unresolved[file].add("invalid-module-path")
            continue
        name = ".".join(parts)
        names[file] = name
        local[name].append(file)
        for count in range(1, len(parts)):
            local.setdefault(".".join(parts[:count]), [])
    # Sorted per-prefix list avoids filesystem/package resolver; each file is
    # inserted at most its admitted path depth. Stop at the edge budget.
    descendants = defaultdict(list)
    for file, name in names.items():
        parts = name.split(".")
        for i in range(1, len(parts)+1):
            descendants[".".join(parts[:i])].append(file)
    edges = defaultdict(set)
    edge_count = 0
    global_unsafe = set()
    def edge(file, dest):
        nonlocal edge_count
        if file == dest or dest in edges[file]:
            return
        edge_count += 1
        if edge_count > max_edges:
            raise ValueError("index-edge-budget")
        edges[file].add(dest)
    def ancestry(file, module):
        parts = module.split(".")
        for i in range(1, len(parts)+1):
            name = ".".join(parts[:i])
            paths = local.get(name, ())
            if len(paths)>1:
                unresolved[file].add("ambiguous-module")
            if i < len(parts) and len(paths)==1 and not paths[0].endswith("/__init__.py"):
                unresolved[file].add("non-package-parent")
            for path in paths:
                edge(file,path)
    def potential(file, module, include_children=True):
        # Every prefix is a possible package initializer or conflicting
        # ordinary module. A namespace object can access admitted children.
        ancestry(file, module)
        if include_children:
            for dest in descendants.get(module, ()):
                edge(file,dest)
    def resolve_import(file, name, alias=None, plain=False, requested_root=False):
        root = name.split(".")[0]
        # Existing analyzer checks the entire root namespace when deciding
        # whether an import is an external provider, even for deeper modules.
        provider = name in CRYPTOGRAPHY_MODULES or name in (
            "hashlib", "hmac", "importlib", "builtins", "functools", "dataclasses", "asyncio")
        if provider and root in local:
            potential(file, root)
        if name not in local:
            # Any local ancestor still participates in a non-package or
            # missing-submodule decision; a genuinely external missing
            # import is not proof of a local binding.
            ancestry(file,name)
            if not provider or root in local:
                unresolved[file].add("unresolved-import")
            return
        potential(file, root if requested_root else name, include_children=plain or alias is None)
        if alias is not None:
            child = name + "." + alias
            if alias == "*":
                unresolved[file].add("star-import")
                potential(file,name)
            elif child in local:
                potential(file,child)
    # Connect actual initializer/ordinary/ambiguous ancestors even when
    # a particular source has no explicit import. Keep namespace siblings
    # disconnected unless a syntactic dependency can join them.
    for file, module in names.items():
        ancestry(file,module)
    count = 0
    hazard_names = {"__import__", "import_module", "exec", "eval", "globals", "locals", "vars",
                    "setattr", "delattr", "__builtins__", "__dict__", "__globals__",
                    "__getattribute__", "__setattr__", "__delattr__", "__path__", "modules", "meta_path"}
    for file, source in sorted(sources.items()):
        try:
            tree = ast.parse(source.encode("utf-8") if source.startswith("\ufeff") else source)
        except (SyntaxError, ValueError, RecursionError, UnicodeError, MemoryError):
            unresolved[file].add("parse-error")
            # A parse error hides possible dependency/mutation evidence.
            global_unsafe.add("parse-error")
            continue
        for node in ast.walk(tree):
            count += 1
            if count > max_nodes:
                raise ValueError("index-node-budget")
            if isinstance(node,(ast.Global,ast.Nonlocal)) or isinstance(node,(ast.Attribute,ast.Subscript)) and isinstance(node.ctx,(ast.Store,ast.Del)):
                global_unsafe.add("opaque-mutation")
            if (isinstance(node, ast.Name) and node.id in hazard_names or
                isinstance(node, ast.Attribute) and node.attr in hazard_names or
                isinstance(node, ast.Constant) and type(node.value) is str and node.value in hazard_names):
                global_unsafe.add("dynamic-dependency")
            if isinstance(node,ast.Import):
                for alias in node.names:
                    # An import of importlib/builtins may alias introspection
                    # without exposing a literal dynamic import token.
                    if alias.name.split(".")[0] in ("importlib","builtins","sys"):
                        global_unsafe.add("dynamic-dependency")
                    resolve_import(file,alias.name,plain=True,requested_root=not alias.asname and "." in alias.name)
            elif isinstance(node,ast.ImportFrom):
                module = node.module or ""
                if node.level:
                    package=file.split("/")[:-1]
                    if node.level>len(package):
                        unresolved[file].add("relative-import-outside-root")
                        continue
                    module=".".join(package[:len(package)-node.level+1]+([module] if module else []))
                if module.split(".")[0] in ("importlib","builtins","sys"):
                    global_unsafe.add("dynamic-dependency")
                for alias in node.names:
                    resolve_import(file,module,alias=alias.name)
    provider_roots={m.split(".")[0] for m in CRYPTOGRAPHY_MODULES}|{"hashlib","hmac","importlib","builtins","functools","dataclasses","asyncio"}
    return {"version":1, "globalUnsafe":sorted(global_unsafe), "localProviderShadow":any(r in local for r in provider_roots),
        "rows":[{"path":p,"sha256":hashlib.sha256(s.encode("utf-8")).hexdigest(),"bytes":sizes[p],
                 "dependencies":sorted(edges[p]),"unresolved":sorted(unresolved[p])}
                for p,s in sorted(sources.items())]}
if __name__ == "__main__":
    print(json.dumps(scale_index(json.load(sys.stdin)), separators=(",", ":")))

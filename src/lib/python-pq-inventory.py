"""Bounded static PQ API inventory. Never import or run inspected code.

Documented Python API mapping: offline cryptography 50.0.0
hazmat/primitives/asymmetric/mlkem.py (SHA256 c2f5647854fee287fe55c500111dbecc8ff98574faaf04c93cc090f2017d1930)
hazmat/primitives/asymmetric/mldsa.py (SHA256 2c731a694d26eba12c4ab4a87567f87b691d99d0d14c41910b5cbe7c22b118ad).
Only public ABC declarations, no provider runtime or compatibility claims.
qs_pq_experimental is an inert scanner contract, NOT a real provider.
"""
import ast
import json
import sys
from pathlib import PurePosixPath
import unicodedata
import re

MAX_BYTES = 2 * 1024 * 1024
MAX_SOURCE = 512 * 1024
MAX_FILES = 128
MAX_NODES = 20000
MAX_FACTS = 4096
MAX_DEPTH = 6
MAX_ROOTS = 16
MAX_CONTEXTS = 256
MAX_EDGES = 2048
EXPERIMENTAL = "qs_pq_experimental"
BASE = "cryptography.hazmat.primitives.asymmetric."
PARAMS = frozenset(("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "ML-DSA-44",
                    "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s",
                    "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
                    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s",
                    "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f",
                    "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f"))
CLASSES = {}
for module, family, sizes in (("mlkem", "ML-KEM", (768, 1024)), ("mldsa", "ML-DSA", (44, 65, 87))):
    for size in sizes:
        for role in ("Private", "Public"):
            CLASSES[BASE + module + "." + family.replace("-", "") + str(size) + role + "Key"] = (family + "-" + str(size), role.lower())
MODULES = {EXPERIMENTAL, BASE + "mlkem", BASE + "mldsa"}
UNSUPPORTED_NAMES = frozenset(("oqs", "pyoqs", "pqcrypto", "pyspx", "liboqs"))
UNSUPPORTED_LABELS = frozenset((BASE + "mlkem.MLKEM512PrivateKey", BASE + "mlkem.MLKEM512PublicKey", BASE + "slhdsa"))
KNOWN_PREFIXES = {p for m in MODULES for p in (".".join(m.split(".")[:i]) for i in range(1, len(m.split(".")) + 1))}
UNKNOWN = None

def family(parameter):
    return next((f for f in ("ML-KEM", "ML-DSA", "SLH-DSA") if parameter.startswith(f + "-")), "unknown")

def result(status, facts=(), reasons=()):
    return {"status": status, "facts": list(facts), "reasons": sorted(set(reasons))}

def coord(node, lines):
    # AST byte columns -> UTF-16 one-based columns (matching JS source coordinates).
    line = lines[node.lineno - 1]
    leading = line.encode("utf-8")[:node.col_offset].decode("utf-8")
    return len(leading.encode("utf-16-le")) // 2 + 1

def static_module(path):
    p = PurePosixPath(path)
    parts = list(p.parts)
    if not parts or not path.endswith(".py"):
        return None
    if parts[-1] == "__init__.py":
        parts.pop()
    else:
        parts[-1] = parts[-1][:-3]
    return ".".join(parts) if parts and all(s.isidentifier() for s in parts) else None

def normalized_root(root):
    if (not isinstance(root, str) or not root or len(root.encode("utf-16-le", "surrogatepass")) // 2 > 512
            or root != unicodedata.normalize("NFC", root)):
        return False
    if root == ".":
        return True
    if root.startswith("/") or any(c in '\\:?#%<>"|*' or ord(c) < 32 or 127 <= ord(c) <= 159 or 0xD800 <= ord(c) <= 0xDFFF for c in root):
        return False
    excluded = {".git", ".svn", ".hg", ".agents", ".codex", "node_modules", ".next", ".nuxt", "dist", "build",
                "coverage", ".venv", "venv", "__pycache__", "vendor", "target", ".idea", ".env", ".npmrc",
                ".pypirc", ".netrc", ".aws", ".ssh", ".pytest_cache", ".ruff_cache", "evaluation",
                "holdout", "holdouts", "reserved", "reservation", "reservations", "reservation-metadata",
                "private-review", "private-reviews", "review-drafts", "human-labels", "evaluation-freeze", ".private",
                "__proto__", "constructor", "prototype"}
    protected = re.compile(r"^(?:holdout|reserved|reservation|evaluation-freeze|private-review|human-labels)(?:[-_.]|$)", re.I)
    device = re.compile(r"^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[.]|$)", re.I)
    parts = root.split("/")
    return len(parts) <= 24 and all(part not in ("", ".", "..") and part.casefold() not in excluded
                 and not part.endswith((" ", ".")) and not part.casefold().startswith(".env.")
                 and not protected.match(part) and not device.match(part) for part in parts)

def roots_valid(roots):
    if not isinstance(roots, list) or not 1 <= len(roots) <= MAX_ROOTS or not all(normalized_root(r) for r in roots):
        return False
    folded = [r.casefold() for r in roots]
    if len(set(folded)) != len(folded):
        return False
    return not any(a != b and (a == "." or b.startswith(a + "/")) for a in folded for b in folded)

def targets(node):
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.Tuple, ast.List)):
        return set().union(*(targets(n) for n in node.elts))
    if isinstance(node, (ast.Attribute, ast.Subscript)):
        return targets(node.value)
    return set()

class ScopeNames(ast.NodeVisitor):
    def __init__(self):
        self.locals = set()
        self.external = False
    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.locals.add(node.id)
    def visit_Import(self, node):
        self.locals.update(a.asname or a.name.split(".")[0] for a in node.names)
    def visit_ImportFrom(self, node):
        self.locals.update(a.asname or a.name for a in node.names)
        if any(a.name == "*" for a in node.names):
            self.external = True
    def visit_FunctionDef(self, node):
        self.locals.add(node.name)
    visit_AsyncFunctionDef = visit_FunctionDef
    visit_ClassDef = visit_FunctionDef
    def visit_Global(self, node):
        self.external = True
    visit_Nonlocal = visit_Global
    def visit_Lambda(self, node):
        pass
    def visit_MatchAs(self, node):
        if node.name:
            self.locals.add(node.name)
        self.generic_visit(node)
    visit_MatchStar = visit_MatchAs
    def visit_MatchMapping(self, node):
        if node.rest:
            self.locals.add(node.rest)
        self.generic_visit(node)
    def visit_ListComp(self, node):
        # Comprehension targets are in a separate scope. Named expressions
        # (if any) can bind the enclosing function.
        for child in ast.walk(node):
            if isinstance(child, ast.NamedExpr):
                self.locals.update(targets(child.target))
    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp
    def visit_ExceptHandler(self, node):
        if node.name:
            self.locals.add(node.name)
        self.generic_visit(node)

class Scanner:
    def __init__(self, files, project_roots=None):
        self.files = {}
        self.modules = {}
        self.lines = {}
        self.names = {}
        self.module_names = {}
        self.root_owner = {}
        self.case_names = {}
        self.project_roots = project_roots
        self.root_paths_seen = set()
        self.root_incomplete = False
        self.dynamic_loader = False
        self.edges = 0
        self.contexts = 0
        self.frames = {}
        self.environments = {}
        self.active = set()
        self.reasons = set()
        self.failed = False
        self.facts = {}
        self.unknown_sites = set()
        self.site_keys = {}
        self.functions = {}
        self.steps = 0
        self.invalid_providers = set()
        self.shadowed = set()
        total_nodes = 0
        for file in sorted(files, key=lambda x: x["input"]):
            path = file["path"]
            source = file["source"]
            self.files[path] = file
            self.lines[path] = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
            rel = path
            if project_roots is not None:
                owners = [r for r in project_roots if r == "." or path.startswith(r + "/")]
                if owners:
                    owner = owners[0]
                    self.root_paths_seen.add(owner)
                    self.root_owner[path] = owner
                    rel = path if owner == "." else path[len(owner)+1:]
                    first = rel.split("/")[0]
                    if first.endswith(".py"):
                        first = first[:-3]
                    if first.isidentifier():
                        self.shadowed.add(first)
                else:
                    rel = None
                    # Case-inconsistent actual paths are not selected by guess.
                    if any(path.casefold().startswith(r.casefold() + "/") for r in project_roots if r != "."):
                        self.reasons.add("ambiguous-binding")
            name = static_module(rel) if rel else None
            if name:
                self.module_names[path] = name
                self.names.setdefault(name, []).append(path)
                self.case_names.setdefault(name.casefold(), set()).add(name)
            try:
                tree = ast.parse(source)
                nodes = sum(1 for _ in ast.walk(tree))
                if nodes > MAX_NODES or total_nodes + nodes > 4 * MAX_NODES:
                    self.reasons.add("limit")
                    continue
                total_nodes += nodes
                self.modules[path] = tree
            except (SyntaxError, ValueError, RecursionError):
                self.reasons.add("unsupported-form")
                self.failed = True
        # An admitted top-level or namespace name shadows the external provider.
        self.shadowed.update(n.split(".")[0] for n in self.names)
        if project_roots is not None and len(self.root_paths_seen) != len(project_roots):
            self.root_incomplete = True
            self.reasons.add("unsupported-form")

    def tick(self):
        self.steps += 1
        if self.steps > 4 * MAX_NODES:
            self.reasons.add("limit")
            raise Limit

    def write(self, path, node, provider, parameter, operation, state, reason="none"):
        self.tick()
        if provider in self.invalid_providers:
            state, reason, parameter = "ambiguous", "ambiguous-binding", "unknown"
        if provider == "experimental" and reason == "none":
            reason = "experimental-provider"
        row = {"input": self.files[path]["input"], "line": node.lineno,
               "column": coord(node, self.lines[path]),
               "provider": provider,
               "provenance": {"python-cryptography": "documented", "experimental": "experimental"}.get(provider, "none"),
               "family": family(parameter), "parameter": parameter,
               "operation": operation, "state": state, "reason": reason}
        key = (row["input"], row["line"], row["column"], operation)
        self.site_keys.setdefault((path, id(node)), set()).add(key)
        if (path, id(node)) in self.unknown_sites and state in ("resolved", "operation-unknown", "configured"):
            row.update(state="ambiguous", reason="ambiguous-binding", parameter="unknown", family="unknown")
            self.reasons.add("ambiguous-binding")
        prior = self.facts.get(key)
        if prior is not None and prior != row:
            row = {**row, "family": "unknown", "parameter": "unknown",
                   "state": "ambiguous", "reason": "ambiguous-binding"}
            if prior["provider"] != provider:
                row.update(provider="unknown", provenance="none")
            self.reasons.add("ambiguous-binding")
        if len(self.facts) >= MAX_FACTS and key not in self.facts:
            self.reasons.add("limit")
            raise Limit
        self.facts[key] = row

    def unknown_call(self, path, node):
        site = (path, id(node))
        self.unknown_sites.add(site)
        for key in self.site_keys.get(site, ()):
            old = self.facts.get(key)
            if old and old["state"] in ("resolved", "operation-unknown", "configured"):
                old.update(state="ambiguous", reason="ambiguous-binding", parameter="unknown", family="unknown")
                self.reasons.add("ambiguous-binding")

    @staticmethod
    def shape(args, kws, required, optional=()):
        all_names = tuple(required) + tuple(optional)
        return (len(args) <= len(all_names) and not set(kws) - set(all_names)
                and not set(all_names[:len(args)]) & set(kws)
                and set(required) <= set(all_names[:len(args)]) | set(kws))

    @staticmethod
    def provider(qualified):
        return "experimental" if qualified.startswith(EXPERIMENTAL) else "python-cryptography"

    def external(self, qual):
        if self.project_roots is not None and qual in ("sys", "sys.path", "sys.meta_path", "sys.path_hooks", "importlib", "importlib.import_module", "importlib.util", "os", "os.chdir"):
            return ("loader", qual)
        if self.project_roots is not None and (self.dynamic_loader or self.root_incomplete):
            if qual in KNOWN_PREFIXES or qual in CLASSES or qual.startswith(EXPERIMENTAL + "."):
                self.reasons.add("unsupported-form")
                return UNKNOWN
        shadow = qual.split(".")[0] in self.shadowed
        if self.project_roots is not None:
            shadow |= qual.split(".")[0].casefold() in {n.casefold() for n in self.shadowed}
        if shadow:
            if qual in KNOWN_PREFIXES or qual in CLASSES:
                self.reasons.add("ambiguous-binding")
            return UNKNOWN
        if qual.split(".")[0] in UNSUPPORTED_NAMES:
            return ("unsupported-symbol",)
        if qual in UNSUPPORTED_LABELS:
            return ("unsupported-label",)
        if qual in KNOWN_PREFIXES or qual in CLASSES:
            return ("symbol", qual)
        if qual in (EXPERIMENTAL + ".kem", EXPERIMENTAL + ".signature"):
            return ("symbol", qual)
        return UNKNOWN

    def admitted(self, name, owner=None):
        self.edges += 1
        if self.edges > MAX_EDGES:
            self.reasons.add("limit")
            return None
        matches = self.names.get(name, [])
        if self.project_roots is not None and len(self.case_names.get(name.casefold(), set())) > 1:
            self.reasons.add("ambiguous-binding")
            return None
        if len(matches) != 1:
            if matches:
                self.reasons.add("ambiguous-binding")
            return None
        path = matches[0]
        if self.project_roots is not None:
            if self.dynamic_loader or self.root_incomplete:
                self.reasons.add("unsupported-form")
                return None
            if owner is not None and self.root_owner.get(path) != owner:
                self.reasons.add("ambiguous-binding")
                return None
        # Every package ancestor must be a unique, admitted regular package.
        parts = name.split(".")
        for i in range(1, len(parts)):
            if self.project_roots is None:
                if "/".join(parts[:i]) + "/__init__.py" not in self.files:
                    self.reasons.add("unsupported-form")
                    return None
                continue
            ancestor = ".".join(parts[:i])
            candidates = self.names.get(ancestor, [])
            if len(candidates) > 1 or len(self.case_names.get(ancestor.casefold(), set())) > 1:
                self.reasons.add("ambiguous-binding")
                return None
            if (len(candidates) != 1 or not candidates[0].endswith("/__init__.py")
                    or self.root_owner.get(candidates[0]) != self.root_owner.get(path)
                    or candidates[0] not in self.modules):
                self.reasons.add("unsupported-form")
                return None
        return path

    def modref(self, name, depth, owner=None, allow_active=False):
        path = self.admitted(name, owner)
        if path is not None:
            if self.project_roots is not None:
                # Check admitted package initializers before a submodule;
                # a parent already on the stack is not executed a second time.
                parts = name.split(".")
                for i in range(1, len(parts)):
                    parent = self.names[".".join(parts[:i])][0]
                    if parent not in self.active and self.module(parent, depth + 1) is None:
                        self.reasons.add("unsupported-form")
                        return UNKNOWN
                if self.dynamic_loader:
                    self.reasons.add("unsupported-form")
                    return UNKNOWN
                if allow_active and path in self.active:
                    return ("module", path)
            env = self.module(path, depth + 1)
            return ("module", path) if env is not None else UNKNOWN
        # A candidate rejected for collision/ancestry/coverage must never fall
        # through to an externally declared symbol.
        if self.project_roots is not None and (owner is not None or name in self.names or name.casefold() in self.case_names):
            self.reasons.add("unsupported-form")
            return UNKNOWN
        if self.edges > MAX_EDGES:
            return UNKNOWN
        value = self.external(name)
        if value is None and (self.project_roots is not None or any(n.endswith("." + name) for n in self.names)):
            # Nested candidate shape is reported only as incomplete coverage:
            # NEVER bind by stripping a prefix or suffix matching.
            self.reasons.add("unsupported-form")
        return value

    def attr(self, value, name, depth, import_child=False):
        if value is None:
            return UNKNOWN
        if value[0] in ("unsupported-symbol", "unsupported-label"):
            return value
        if value[0] == "module":
            path = value[1]
            env = self.environments.get(path, {})
            qual = self.module_names.get(path)
            owner = self.root_owner.get(path) if self.project_roots is not None else None
            # A bare package import does not prove an arbitrary submodule
            # attribute exists. Only an explicit import of the child in this
            # binding, a re-export by the package initializer, or a from-import
            # may establish the child. Do not share loaded-child authority
            # across independently analyzed entry modules.
            chains = value[2] if len(value) > 2 else ()
            child_chains = tuple(chain[1:] for chain in chains if chain and chain[0] == name)
            if child_chains and qual:
                child = self.modref(qual + "." + name, depth, owner)
                if child and child[0] == "module":
                    return (*child[:2], child_chains)
                return UNKNOWN
            if name in env:
                return env[name]
            if import_child and qual:
                return self.modref(qual + "." + name, depth, owner)
            if qual and qual + "." + name in self.names:
                self.reasons.add("unsupported-form")
            return UNKNOWN
        if value[0] == "loader":
            qual = value[1] + "." + name
            return ("loader", qual)
        if value[0] == "symbol":
            qual = value[1]
            if qual in CLASSES:
                return ("method", qual, name, "class")
            return self.external(qual + "." + name)
        if value[0] == "receiver":
            return ("receiver-method", *value[1:], name)
        if value[0] == "options":
            return UNKNOWN
        return UNKNOWN

    def import_name(self, path, node, value):
        if value and value[0] == "unsupported-label":
            self.write(path, node, "python-cryptography", "unknown", "reference", "unsupported", "unknown-algorithm")
            self.reasons.add("unknown-algorithm")
            return
        if value and value[0] == "unsupported-symbol":
            self.write(path, node, "unknown", "unknown", "reference", "unsupported", "unsupported-provider")
            self.reasons.add("unsupported-provider")
            return
        if value is None or value[0] != "symbol":
            return
        qual = value[1]
        if qual in MODULES or qual in CLASSES or qual.startswith(EXPERIMENTAL + "."):
            param = CLASSES[qual][0] if qual in CLASSES else "unknown"
            self.write(path, node, self.provider(qual), param, "reference", "import")

    def invalidate_loader(self):
        self.dynamic_loader = True
        self.invalid_providers.update(("python-cryptography", "experimental"))
        self.reasons.add("unsupported-form")

    def mutate(self, env, target):
        for n in targets(target):
            val = env.get(n)
            if val is not None and val[0] == "loader":
                self.invalidate_loader()
            if val is not None and val[0] in ("symbol", "receiver", "receiver-method", "method", "options", "module"):
                # Any aliases of an object may have been modified.
                if val[0] == "symbol":
                    self.invalid_providers.add(self.provider(val[1]))
                if val[0] == "method":
                    self.invalid_providers.add(self.provider(val[1]))
                if val[0] == "module":
                    # A local module may re-export either provider and expose
                    # its mutable attributes; do not retain cross-module
                    # authority after an arbitrary property mutation.
                    self.invalid_providers.update(("python-cryptography", "experimental"))
                    mod_env = self.environments.get(val[1], {})
                    mod_env.update({key: UNKNOWN for key in mod_env})
                for k, v in list(env.items()):
                    if v == val or (v and v[0] in ("receiver-method", "receiver") and val[0] == "receiver" and v[1:3] == val[1:3]):
                        env[k] = UNKNOWN
            env[n] = UNKNOWN
        self.reasons.add("ambiguous-binding")

    def assign(self, env, target, value):
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            # An arbitrary result cannot be interpreted as a key handle.
            for elt in target.elts:
                self.assign(env, elt, UNKNOWN)
        else:
            self.mutate(env, target)

    def merge(self, left, right):
        if any(left.get(k) != right.get(k) and (left.get(k) is not None or right.get(k) is not None) for k in left.keys() | right.keys()):
            self.reasons.add("ambiguous-binding")
        return {k: left.get(k) if left.get(k) == right.get(k) else UNKNOWN for k in left.keys() | right.keys()}

    def literal(self, node, path, env, depth):
        if node is None:
            return UNKNOWN
        self.tick()
        if isinstance(node, ast.Constant):
            if isinstance(node.value, str) and node.value in PARAMS:
                return ("parameter", node.value)
            return UNKNOWN
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            value = self.attr(self.literal(node.value, path, env, depth), node.attr, depth)
            if value and value[0] == "unsupported-label":
                self.write(path, node, "python-cryptography", "unknown", "reference", "unsupported", "unknown-algorithm")
                self.reasons.add("unknown-algorithm")
            if value and value[0] == "symbol" and value[1] in CLASSES:
                self.write(path, node, "python-cryptography", CLASSES[value[1]][0], "reference", "import")
            return value
        if isinstance(node, ast.Dict):
            # Only exact literal algorithm property, no spreads/computed keys.
            selected = UNKNOWN
            for k, v in zip(node.keys, node.values):
                if k is None or not isinstance(k, ast.Constant) or not isinstance(k.value, str):
                    self.reasons.add("unsupported-form")
                    return UNKNOWN
                item = self.literal(v, path, env, depth)
                if k.value == "algorithm":
                    selected = item if item and item[0] == "parameter" else UNKNOWN
            return ("options", selected)
        if isinstance(node, ast.IfExp):
            self.literal(node.test, path, env, depth)
            if isinstance(node.test, ast.Constant) and type(node.test.value) is bool:
                return self.literal(node.body if node.test.value else node.orelse, path, env, depth)
            left, right = dict(env), dict(env)
            a, b = self.literal(node.body, path, left, depth), self.literal(node.orelse, path, right, depth)
            env.update(self.merge(left, right))
            return a if a == b else UNKNOWN
        if isinstance(node, ast.Call):
            return self.call(node, path, env, depth)
        if isinstance(node, ast.NamedExpr):
            value = self.literal(node.value, path, env, depth)
            self.assign(env, node.target, value)
            return value
        # Unsupported forms are not mined for identifiers. Nested calls in simple
        # expressions can be inventoried without deriving the expression's result.
        if isinstance(node, (ast.BinOp, ast.UnaryOp, ast.Compare, ast.List, ast.Tuple, ast.Set)):
            for child in ast.iter_child_nodes(node):
                if isinstance(child, ast.expr):
                    self.literal(child, path, env, depth)
        if isinstance(node, ast.Lambda):
            # A declaration is not execution; defaults can be evaluated at
            # declaration but the body cannot be treated as an observed call.
            for default in node.args.defaults + [d for d in node.args.kw_defaults if d is not None]:
                self.literal(default, path, env, depth)
            self.reasons.add("unsupported-form")
        elif isinstance(node, (ast.BoolOp, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
                               ast.Subscript, ast.Await, ast.Yield, ast.YieldFrom)):
            # Unsupported expressions can hide assignments/calls and
            # monkey-patching. Invalidate every referenced tracked authority
            # rather than retaining an unjustified binding past the form.
            before = dict(env)
            for child in ast.walk(node):
                self.tick()
                if isinstance(child, ast.Name):
                    val = before.get(child.id)
                    if val and val[0] in ("symbol", "method", "options", "receiver", "receiver-method", "module", "loader"):
                        self.mutate(env, child)
                    if isinstance(child.ctx, ast.Store):
                        env[child.id] = UNKNOWN
            self.reasons.add("unsupported-form")
        return UNKNOWN

    def call(self, node, path, env, depth):
        fun = self.literal(node.func, path, env, depth)
        args = [self.literal(a, path, env, depth) for a in node.args]
        kws = {k.arg: self.literal(k.value, path, env, depth) for k in node.keywords}
        expanded = any(isinstance(a, ast.Starred) for a in node.args) or None in kws or len(kws) != len(node.keywords)
        if fun is None:
            self.unknown_call(path, node)
            # Opaque use of tracked receiver/options can mutate all aliases;
            # no inference from an unrelated method name.
            for val in args + list(kws.values()):
                if val and val[0] in ("options", "receiver", "symbol", "method", "receiver-method", "module", "loader"):
                    if val[0] == "loader":
                        self.invalidate_loader()
                    if val[0] in ("symbol", "method"):
                        self.invalid_providers.add(self.provider(val[1]))
                    if val[0] == "module":
                        self.invalid_providers.update(("python-cryptography", "experimental"))
                        mod_env = self.environments.get(val[1], {})
                        mod_env.update({key: UNKNOWN for key in mod_env})
                    for k, v in list(env.items()):
                        if v == val or (val[0] in ("receiver", "receiver-method") and v and v[0] in ("receiver", "receiver-method") and v[1:3] == val[1:3]):
                            env[k] = UNKNOWN
                    self.reasons.add("ambiguous-binding")
            if isinstance(node.func, ast.Attribute):
                # e.g. opts.update(...), ctx.rebind(...), or monkey-patching
                base = self.literal(node.func.value, path, env, depth)
                if base and base[0] in ("options", "receiver", "symbol", "module"):
                    self.mutate(env, node.func.value)
            if isinstance(node.func, ast.Name) and node.func.id in ("exec", "eval", "globals", "locals", "setattr", "delattr", "getattr", "__import__"):
                env.update({k: UNKNOWN for k in env})
                self.reasons.add("unsupported-form")
                if self.project_roots is not None:
                    self.invalidate_loader()
            return UNKNOWN
        if fun[0] == "loader":
            self.invalidate_loader()
            env.update({k: UNKNOWN for k in env})
            return UNKNOWN
        if fun[0] == "opaque-function":
            self.unknown_call(path, node)
            env.update({k: UNKNOWN for k in env})
            self.reasons.add("unsupported-form")
            return UNKNOWN
        if fun[0] == "unsupported-label":
            self.write(path, node, "python-cryptography", "unknown", "unknown", "unsupported", "unknown-algorithm")
            self.reasons.add("unknown-algorithm")
            return UNKNOWN
        if fun[0] == "unsupported-symbol":
            self.write(path, node, "unknown", "unknown", "unknown", "unsupported", "unsupported-provider")
            self.reasons.add("unsupported-provider")
            return UNKNOWN
        if fun[0] == "symbol" and fun[1] in CLASSES:
            self.write(path, node, "python-cryptography", CLASSES[fun[1]][0], "unknown", "unsupported", "unsupported-form")
            self.reasons.add("unsupported-form")
            return UNKNOWN
        if fun[0] == "function":
            return self.invoke(fun[1], args, kws, expanded, depth, path, env)
        if fun[0] == "symbol" and fun[1] in (EXPERIMENTAL + ".kem", EXPERIMENTAL + ".signature"):
            parameter = UNKNOWN
            if not expanded:
                if len(args) == 1 and not kws:
                    parameter = args[0]
                elif not args and set(kws) == {"algorithm"}:
                    parameter = kws["algorithm"]
                elif not args and set(kws) == {"options"}:
                    parameter = kws["options"]
                if parameter and parameter[0] == "options":
                    parameter = parameter[1]
            p = parameter[1] if parameter and parameter[0] == "parameter" else "unknown"
            f = family(p)
            if (fun[1].endswith(".kem") and f != "ML-KEM") or (fun[1].endswith(".signature") and f not in ("ML-DSA", "SLH-DSA")):
                p = "unknown"
            if p == "unknown":
                self.reasons.add("unknown-algorithm")
            self.write(path, node, "experimental", p, "configuration", "configured" if p != "unknown" else "ambiguous", "unknown-algorithm" if p == "unknown" else "none")
            return ("receiver", "experimental", p, "experimental-kem" if fun[1].endswith(".kem") else "experimental-signature")
        if fun[0] == "method":
            qual, name = fun[1:3]
            parameter, role = CLASSES[qual]
            if self.provider(qual) in self.invalid_providers:
                self.unknown_call(path, node)
                return UNKNOWN
            operation = None
            if name == "generate" and role == "private" and not args and not kws and not expanded:
                operation = "key-generation"
            elif ((name == "from_seed_bytes" and role == "private") or (name == "from_public_bytes" and role == "public")) and not expanded and ((len(args) == 1 and not kws) or (not args and set(kws) == {"data"})):
                operation = "key-import"
            if operation:
                self.write(path, node, "python-cryptography", parameter, operation, "resolved")
                return ("receiver", "python-cryptography", parameter, role)
            if name in ("generate", "from_seed_bytes", "from_public_bytes"):
                self.unknown_call(path, node)
                self.write(path, node, "python-cryptography", parameter, "unknown", "unsupported", "unsupported-form")
                self.reasons.add("unsupported-form")
            return UNKNOWN
        if fun[0] == "receiver-method":
            provider, parameter, role, name = fun[1:]
            if provider in self.invalid_providers:
                self.unknown_call(path, node)
                return UNKNOWN
            if expanded:
                self.unknown_call(path, node)
                self.write(path, node, provider, parameter, "unknown", "unsupported", "unsupported-form")
                self.reasons.add("unsupported-form")
                return UNKNOWN
            operation = None
            if provider == "experimental":
                operation = {"keygen": "key-generation", "import_key": "key-import", "export_key": "key-export"}.get(name)
                if role == "experimental-kem":
                    operation = {"encapsulate": "encapsulation", "decapsulate": "decapsulation"}.get(name, operation)
                else:
                    operation = {"sign": "sign", "verify": "verify"}.get(name, operation)
            else:
                if name == "public_key" and role == "private" and not args and not kws:
                    return ("receiver", provider, parameter, "public")
                if role == "public":
                    if ((name == "public_bytes" and self.shape(args, kws, ("encoding", "format"))) or
                        (name == "public_bytes_raw" and self.shape(args, kws, ()))):
                        operation = "key-export"
                    if family(parameter) == "ML-KEM" and name == "encapsulate" and not args and not kws:
                        operation = "encapsulation"
                    if family(parameter) == "ML-DSA" and ((name == "verify" and self.shape(args, kws, ("signature", "data"), ("context",))) or
                                                             (name == "verify_mu" and self.shape(args, kws, ("signature", "mu")))):
                        operation = "verify"
                else:
                    if ((name == "private_bytes" and self.shape(args, kws, ("encoding", "format", "encryption_algorithm"))) or
                        (name == "private_bytes_raw" and self.shape(args, kws, ()))):
                        operation = "key-export"
                    if family(parameter) == "ML-KEM" and name == "decapsulate" and self.shape(args, kws, ("ciphertext",)):
                        operation = "decapsulation"
                    if family(parameter) == "ML-DSA" and ((name == "sign" and self.shape(args, kws, ("data",), ("context",))) or
                                                             (name == "sign_mu" and self.shape(args, kws, ("mu",)))):
                        operation = "sign"
            if operation:
                self.write(path, node, provider, parameter, operation,
                           "resolved" if parameter != "unknown" else "operation-unknown",
                           "unknown-algorithm" if parameter == "unknown" else "none")
            else:
                self.reasons.add("unsupported-form")
                self.unknown_call(path, node)
                self.write(path, node, provider, parameter, "unknown", "unsupported", "unsupported-form")
                # Do not keep definite aliases after unsupported receiver methods.
                self.mutate(env, node.func.value if isinstance(node.func, ast.Attribute) else node.func)
            return UNKNOWN
        return UNKNOWN

    def invoke(self, key, args, kws, expanded, depth, caller, caller_env):
        self.contexts += 1
        if depth >= MAX_DEPTH or key in self.active or self.contexts > MAX_CONTEXTS:
            self.reasons.add("limit")
            return UNKNOWN
        path, node, defaults, captures = self.functions[key]
        spec = node.args
        if expanded or spec.vararg or spec.kwarg or spec.kwonlyargs or spec.posonlyargs:
            self.reasons.add("unsupported-form")
            return UNKNOWN
        names = [a.arg for a in spec.args]
        if len(args) > len(names) or set(kws) - set(names) or set(names[:len(args)]) & set(kws):
            self.reasons.add("unsupported-form")
            return UNKNOWN
        bound = dict(zip(names, args))
        bound.update(kws)
        for name in names:
            if name not in bound:
                if name not in defaults:
                    self.reasons.add("unsupported-form")
                    return UNKNOWN
                bound[name] = defaults[name]
        env = dict(caller_env if path == caller and depth == 0 else self.environments.get(path, {}))
        original_globals = dict(env)
        for names_, capture_env in captures:
            for n in names_:
                env[n] = capture_env.get(n)
        locals_ = ScopeNames()
        for statement in node.body:
            locals_.visit(statement)
        if locals_.external:
            # Unknown global/nonlocal effects can invalidate both the defining
            # module and any caller-held aliases.
            self.environments.get(path, {}).update({k: UNKNOWN for k in self.environments.get(path, {})})
            caller_env.update({k: UNKNOWN for k in caller_env})
            for names_, capture_env in captures:
                for n in names_:
                    capture_env[n] = UNKNOWN
            self.reasons.add("unsupported-form")
            return UNKNOWN
        for n in locals_.locals:
            env[n] = UNKNOWN
        env.update(bound)
        self.active.add(key)
        frame = (captures, set(names) | locals_.locals)
        self.frames.setdefault(path, []).append(frame)
        try:
            value, returned = self.block(node.body, path, env, depth + 1)
            # Copy invalidations of argument aliases back to callers conservatively.
            for name, v in bound.items():
                if env.get(name) is None and v and v[0] in ("receiver", "options", "symbol", "module"):
                    for k, vv in list(caller_env.items()):
                        if vv == v:
                            caller_env[k] = UNKNOWN
            # A mutation of a free global object inside a wrapper affects the
            # module (and callers holding an alias), unlike a local name bind.
            for name, old in original_globals.items():
                if name not in locals_.locals and name not in bound and old and env.get(name) is None:
                    module_env = self.environments.get(path, {})
                    if name in module_env:
                        module_env[name] = UNKNOWN
                    for k, v in list(caller_env.items()):
                        if v == old:
                            caller_env[k] = UNKNOWN
            # Propagate invalidation of captured mutable aliases into their
            # lexical cells, never assign a new value to an outer name.
            for names_, capture_env in captures:
                for n in names_ - locals_.locals - set(names):
                    if capture_env.get(n) is not None and env.get(n) is None:
                        capture_env[n] = UNKNOWN
            return value if returned else UNKNOWN
        finally:
            self.frames[path].pop()
            self.active.discard(key)

    def block(self, body, path, env, depth):
        for index, node in enumerate(body):
            self.tick()
            if isinstance(node, ast.Import):
                for alias in node.names:
                    val = self.modref(alias.name, depth)
                    self.import_name(path, alias, val)
                    if alias.asname:
                        env[alias.asname] = val
                    else:
                        names = alias.name.split(".")
                        root = names[0]
                        prior = env.get(root)
                        base = self.modref(root, depth)
                        if len(names) > 1 and val and val[0] == "module" and base and base[0] == "module":
                            chains = set(prior[2]) if prior and prior[:2] == base[:2] and len(prior) > 2 else set()
                            chains.add(tuple(names[1:]))
                            base = (*base[:2], tuple(sorted(chains)))
                        env[root] = base
            elif isinstance(node, ast.ImportFrom):
                name = node.module or ""
                owner = None
                if node.level:
                    logical = self.module_names.get(path)
                    parts = logical.split(".") if logical else []
                    if self.project_roots is not None:
                        owner = self.root_owner.get(path)
                        if owner is None or not logical:
                            self.reasons.add("unsupported-form")
                            env.update({a.asname or a.name: UNKNOWN for a in node.names})
                            continue
                    if not path.endswith("/__init__.py"):
                        parts = parts[:-1]
                    if node.level > len(parts):
                        self.reasons.add("unsupported-form")
                        env.update({a.asname or a.name: UNKNOWN for a in node.names})
                        continue
                    name = ".".join(parts[:len(parts) - node.level + 1] + ([name] if name else []))
                module = self.modref(name, depth, owner, bool(node.level))
                for alias in node.names:
                    if alias.name == "*":
                        env.update({k: UNKNOWN for k in env})
                        self.reasons.add("unsupported-form")
                        continue
                    value = self.attr(module, alias.name, depth, import_child=True)
                    # A namespace parent does not authorize external fallback.
                    self.import_name(path, alias, value)
                    env[alias.asname or alias.name] = value
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if isinstance(node, ast.AsyncFunctionDef) or node.decorator_list or (self.project_roots is None and self.frames.get(path)):
                    env[node.name] = ("opaque-function",)
                    self.reasons.add("unsupported-form")
                else:
                    captures = []
                    key = (path, node.lineno, node.col_offset)
                    if self.frames.get(path):
                        if len(self.functions) >= MAX_CONTEXTS:
                            self.reasons.add("limit")
                            env[node.name] = UNKNOWN
                            continue
                        prior, names_ = self.frames[path][-1]
                        captures = prior + [(names_, env)]
                        key += (len(self.functions),)
                    defaults = {a.arg: self.literal(v, path, env, depth) for a, v in zip(node.args.args[len(node.args.args)-len(node.args.defaults):], node.args.defaults)}
                    self.functions[key] = (path, node, defaults, captures)
                    env[node.name] = ("function", key)
            elif isinstance(node, ast.Assign):
                # A flat, arity-matched literal tuple of lexical names and
                # constants has known right-before-left evaluation. Preserve
                # provider aliases through this assignment without inventing
                # a tuple returned by an opaque function, iterable or
                # destructuring pattern. The tuple never enters the flow env.
                if (len(node.targets) == 1 and isinstance(node.targets[0], (ast.Tuple, ast.List))
                        and isinstance(node.value, ast.Tuple)
                        and len(node.targets[0].elts) == len(node.value.elts)
                        and len(node.value.elts) <= 16
                        and all(isinstance(t, ast.Name) for t in node.targets[0].elts)
                        and all(isinstance(v, (ast.Name, ast.Constant)) for v in node.value.elts)):
                    values = [self.literal(v, path, env, depth) for v in node.value.elts]
                    for target, value in zip(node.targets[0].elts, values):
                        self.assign(env, target, value)
                else:
                    value = self.literal(node.value, path, env, depth)
                    for target in node.targets:
                        self.assign(env, target, value)
            elif isinstance(node, ast.AnnAssign):
                self.assign(env, node.target, self.literal(node.value, path, env, depth))
            elif isinstance(node, ast.AugAssign):
                self.literal(node.value, path, env, depth)
                self.mutate(env, node.target)
            elif isinstance(node, ast.Expr):
                self.literal(node.value, path, env, depth)
            elif isinstance(node, ast.If):
                self.literal(node.test, path, env, depth)
                if isinstance(node.test, ast.Constant) and type(node.test.value) is bool:
                    v, returned = self.block(node.body if node.test.value else node.orelse, path, env, depth)
                    if returned:
                        return v, True
                    continue
                left, right = dict(env), dict(env)
                a, ar = self.block(node.body, path, left, depth)
                b, br = self.block(node.orelse, path, right, depth)
                if ar and br:
                    env.update(self.merge(left, right))
                    if a != b:
                        self.reasons.add("ambiguous-binding")
                    return (a if a == b else UNKNOWN), True
                if ar != br:
                    # Observe the remaining reachable path, without evaluating
                    # the condition or treating either path as runtime evidence.
                    continuing = right if ar else left
                    other, other_returned = self.block(body[index+1:], path, continuing, depth)
                    stopped = a if ar else b
                    env.update(self.merge(left, right))
                    if not other_returned:
                        self.reasons.add("unsupported-form")
                    if stopped != other or not other_returned:
                        self.reasons.add("ambiguous-binding")
                    return stopped if other_returned and stopped == other else UNKNOWN, True
                merged = self.merge(left, right)
                env.update(merged)
            elif isinstance(node, ast.Return):
                return self.literal(node.value, path, env, depth), True
            elif isinstance(node, ast.Raise):
                self.reasons.add("unsupported-form")
                return UNKNOWN, True
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    self.mutate(env, target)
            elif isinstance(node, ast.ClassDef):
                env[node.name] = UNKNOWN
                self.reasons.add("unsupported-form")
            elif isinstance(node, (ast.Pass,)):
                pass
            else:
                # Unsupported loops/try/match/with can rebind names or mutate
                # objects; never carry definite bindings across their boundary.
                for child in ast.walk(node):
                    if isinstance(child, ast.Name):
                        val = env.get(child.id)
                        if val and val[0] == "loader":
                            self.invalidate_loader()
                        if val and val[0] in ("symbol", "method"):
                            self.invalid_providers.add(self.provider(val[1]))
                env.update({k: UNKNOWN for k in env})
                self.reasons.add("unsupported-form")
                if depth > 0 and any(isinstance(n, (ast.Return, ast.Raise)) for n in ast.walk(node)):
                    return UNKNOWN, True
        return UNKNOWN, False

    def module(self, path, depth):
        if path in self.active or depth >= MAX_DEPTH:
            self.reasons.add("limit")
            return None
        if path in self.environments:
            return self.environments[path]
        if path not in self.modules:
            return None
        env = {}
        self.active.add(path)
        self.environments[path] = env
        try:
            self.block(self.modules[path].body, path, env, depth)
        finally:
            self.active.discard(path)
        return env

    def run(self):
        try:
            for path in sorted(self.files):
                self.module(path, 0)
        except (Limit, RecursionError):
            self.reasons.add("limit")
        facts = sorted(self.facts.values(), key=lambda f: (f["input"], f["line"], f["column"], f["operation"]))
        return result("failed" if self.failed and not self.modules else "partial" if self.reasons else "bounded", facts, self.reasons)

class Limit(Exception):
    pass

def scan(payload):
    if not isinstance(payload, dict) or set(payload) not in ({"files"}, {"files", "projectRoots"}) or not isinstance(payload["files"], list):
        return result("failed", reasons=["unsupported-form"])
    files = payload["files"]
    project_roots = payload.get("projectRoots")
    if "projectRoots" in payload and not roots_valid(project_roots):
        return result("failed", reasons=["unsupported-form"])
    if len(files) > MAX_FILES:
        return result("partial", reasons=["limit"])
    seen_path, seen_id = set(), set()
    for f in files:
        if not isinstance(f, dict) or set(f) != {"path", "source", "input"}:
            return result("failed", reasons=["unsupported-form"])
        path, source, idx = f["path"], f["source"], f["input"]
        if not isinstance(path, str) or not isinstance(source, str) or type(idx) is not int or not 1 <= idx <= MAX_FILES:
            return result("failed", reasons=["unsupported-form"])
        if (not path or len(path) > 1024 or any(ord(ch) < 32 for ch in path) or path.startswith("/") or "\\" in path or ":" in path or
                any(p in ("", ".", "..") for p in path.split("/")) or not path.endswith(".py") or path in seen_path or idx in seen_id):
            return result("failed", reasons=["unsupported-form"])
        if project_roots is not None and not normalized_root(path):
            return result("failed", reasons=["unsupported-form"])
        if len(source.encode("utf-8")) > MAX_SOURCE:
            return result("partial", reasons=["limit"])
        seen_path.add(path)
        seen_id.add(idx)
    if sum(len(f["source"].encode("utf-8")) for f in files) > MAX_BYTES:
        return result("partial", reasons=["limit"])
    return Scanner(files, project_roots).run()

def strict_pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate")
        out[k] = v
    return out

def invalid_constant(_):
    raise ValueError("nonfinite")

def main():
    try:
        data = sys.stdin.buffer.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            out = result("partial", reasons=["limit"])
        else:
            out = scan(json.loads(data, object_pairs_hook=strict_pairs, parse_constant=invalid_constant))
    except (ValueError, TypeError, RecursionError, UnicodeError):
        out = result("failed", reasons=["unsupported-form"])
    print(json.dumps(out, sort_keys=True, ensure_ascii=True, separators=(",", ":")))

if __name__ == "__main__":
    main()

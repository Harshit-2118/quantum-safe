# Copyright (c) 2026 QuantumSafe Scanner Contributors
# SPDX-License-Identifier: MIT
"""Bounded source-only import and value flow for supported digest calls."""
import ast
import re

HASHES = {
    "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha512": "SHA-512", "sha3224": "SHA3-224",
    "ripemd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "whirlpool": "Whirlpool",
}
MODULE_ATTRIBUTES = {
    "hashlib": {"pbkdf2_hmac", "scrypt", "new", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s"},
    "hmac": {"new"},
    "importlib": {"import_module"},
    "builtins": {"bytes", "__import__", "getattr", "setattr", "delattr", "staticmethod", "classmethod", "property", "object", "isinstance", "issubclass", "super"},
}
IMPLICIT_BUILTINS = {"bytes", "__import__", "getattr", "setattr", "delattr", "staticmethod", "classmethod", "property", "object", "isinstance", "issubclass", "super"}
OBJECT_KEY = ("<builtins.object>", 0)
CRYPTOGRAPHY_MODULES = {
    "cryptography", "cryptography.hazmat", "cryptography.hazmat.primitives",
    "cryptography.hazmat.primitives.asymmetric", "cryptography.hazmat.primitives.asymmetric.rsa",
    "cryptography.hazmat.primitives.asymmetric.ec", "cryptography.hazmat.primitives.asymmetric.ed25519",
    "cryptography.hazmat.primitives.asymmetric.x25519", "cryptography.hazmat.primitives.ciphers",
    "cryptography.hazmat.primitives.ciphers.aead",
}
CRYPTOGRAPHY_MODULES.add("cryptography.hazmat.primitives.asymmetric.x448")
MODULE_ATTRIBUTES.update({
    "cryptography": {"hazmat"}, "cryptography.hazmat": {"primitives"},
    "cryptography.hazmat.primitives": {"asymmetric", "ciphers"},
    "cryptography.hazmat.primitives.asymmetric": {"rsa", "ec", "ed25519", "x25519", "x448"},
    "cryptography.hazmat.primitives.asymmetric.rsa": {"generate_private_key"},
    "cryptography.hazmat.primitives.asymmetric.ec": {"generate_private_key"},
    "cryptography.hazmat.primitives.asymmetric.ed25519": {"Ed25519PrivateKey"},
    "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey": {"generate"},
    "cryptography.hazmat.primitives.asymmetric.x25519": {"X25519PrivateKey"},
    "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey": {"generate"},
    "cryptography.hazmat.primitives.ciphers": {"aead"},
    "cryptography.hazmat.primitives.ciphers.aead": {"AESGCM", "ChaCha20Poly1305"},
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM": {"generate_key"},
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305": {"generate_key"},
})
MODULE_ATTRIBUTES["cryptography.hazmat.primitives.asymmetric.x448"] = {"X448PrivateKey"}
MODULE_ATTRIBUTES["cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey"] = {"generate"}
CRYPTO_APIS = {
    "hashlib.pbkdf2_hmac": ("PBKDF2 API", "key-derivation"),
    "hashlib.scrypt": ("scrypt API", "key-derivation"),
    "cryptography.hazmat.primitives.asymmetric.x448.X448PrivateKey.generate": ("X448", "key-generation"),
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": ("RSA key generation", "key-generation"),
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key": ("EC key generation", "key-generation"),
    "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate": ("Ed25519", "key-generation"),
    "cryptography.hazmat.primitives.asymmetric.x25519.X25519PrivateKey.generate": ("X25519", "key-generation"),
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM": ("AES-GCM", "aead-configuration"),
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305": ("ChaCha20-Poly1305", "aead-configuration"),
    "cryptography.hazmat.primitives.ciphers.aead.AESGCM.generate_key": ("AES-GCM", "symmetric-key-generation"),
    "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305.generate_key": ("ChaCha20-Poly1305", "symmetric-key-generation"),
}


# Bound source operations only. Keep module imports separate from class members.
for provider in ("Crypto", "Cryptodome"):
    for suffix, rule, operation in (
        ("PublicKey.RSA.generate", "RSA key generation", "key-generation"),
        ("PublicKey.ECC.generate", "EC key generation", "key-generation"),
        ("Cipher.AES.new", "AES-GCM", "aead-configuration"),
        ("Cipher.ChaCha20_Poly1305.new", "ChaCha20-Poly1305", "aead-configuration"),
        ("Protocol.KDF.PBKDF2", "PBKDF2 API", "key-derivation"),
        ("Protocol.KDF.scrypt", "scrypt API", "key-derivation"),
    ):
        path = provider + "." + suffix
        CRYPTO_APIS[path] = (rule, operation)
        parts = path.split(".")
        for index in range(1, len(parts)):
            module = ".".join(parts[:index])
            CRYPTOGRAPHY_MODULES.add(module)
            MODULE_ATTRIBUTES.setdefault(module, set()).add(parts[index])
    MODULE_ATTRIBUTES[provider + ".Cipher.AES"].add("MODE_GCM")

CRYPTOGRAPHY_MODULES.update(("nacl", "nacl.public", "nacl.signing"))
MODULE_ATTRIBUTES["nacl"] = {"public", "signing"}
for module, key_class, family in (("nacl.public", "PrivateKey", "X25519"),
                                  ("nacl.signing", "SigningKey", "Ed25519")):
    MODULE_ATTRIBUTES.setdefault(module, set()).add(key_class)
    MODULE_ATTRIBUTES[module + "." + key_class] = {"generate"}
    CRYPTO_APIS[module + "." + key_class + ".generate"] = (family, "key-generation")
MODULE_ATTRIBUTES["nacl.signing"].add("VerifyKey")
CRYPTO_APIS["nacl.signing.SigningKey"] = ("Ed25519", "signature-configuration")
CRYPTO_APIS["nacl.signing.VerifyKey"] = ("Ed25519", "verification-configuration")


# Only methods reached via a supported constructor are bound operations.
MODULE_ATTRIBUTES["nacl"].add("secret")
MODULE_ATTRIBUTES["nacl.public"].update(("Box", "SealedBox"))
MODULE_ATTRIBUTES.update({
    "nacl.secret": {"SecretBox"},
    "jwt": {"encode", "decode", "decode_complete", "PyJWT"},
    "bcrypt": {"gensalt", "hashpw", "checkpw"},
    "argon2": {"PasswordHasher", "low_level"},
    "argon2.low_level": {"Type", "hash_secret", "hash_secret_raw", "verify_secret"},
})
CRYPTOGRAPHY_MODULES.update(("nacl.secret", "jwt", "bcrypt", "argon2", "argon2.low_level"))
CRYPTO_APIS.update({
    "jwt.encode": ("PyJWT API", "token-encoding"),
    "jwt.decode": ("PyJWT API", "token-decoding"),
    "jwt.decode_complete": ("PyJWT API", "token-decoding"),
    "bcrypt.gensalt": ("bcrypt API", "salt-generation"),
    "bcrypt.hashpw": ("bcrypt API", "password-hashing"),
    "bcrypt.checkpw": ("bcrypt API", "password-verification"),
    "argon2.low_level.hash_secret": ("Argon2 API", "password-hashing"),
    "argon2.low_level.hash_secret_raw": ("Argon2 API", "password-hashing"),
    "argon2.low_level.verify_secret": ("Argon2 API", "password-verification"),
})
PROVIDER_METHODS = {
    "nacl.signing.SigningKey.sign": ("Ed25519", "signing"),
    "nacl.signing.VerifyKey.verify": ("Ed25519", "verification"),
    "argon2.PasswordHasher.hash": ("Argon2 API", "password-hashing"),
    "argon2.PasswordHasher.verify": ("Argon2 API", "password-verification"),
    "argon2.PasswordHasher.check_needs_rehash": ("Argon2 API", "rehash-check"),
}
for method in ("encode", "decode", "decode_complete"):
    PROVIDER_METHODS["jwt.PyJWT." + method] = CRYPTO_APIS["jwt." + method]
for box in ("nacl.public.Box", "nacl.public.SealedBox", "nacl.secret.SecretBox"):
    rule = "PyNaCl SecretBox API" if box.startswith("nacl.secret.") else "PyNaCl Box API"
    PROVIDER_METHODS[box + ".encrypt"] = (rule, "encryption")
    PROVIDER_METHODS[box + ".decrypt"] = (rule, "decryption")
PROVIDER_FACTORIES = {path.rsplit(".", 1)[0]: path.rsplit(".", 1)[0] for path in PROVIDER_METHODS}
PROVIDER_FACTORIES["nacl.signing.SigningKey.generate"] = "nacl.signing.SigningKey"


CRYPTOGRAPHY_MODULES.update(("nacl.utils", "os", "secrets", "random"))
MODULE_ATTRIBUTES["nacl"].add("utils")
MODULE_ATTRIBUTES["nacl.public"].add("PublicKey")
MODULE_ATTRIBUTES.update({"nacl.utils": {"random", "randombytes_deterministic"},
                          "os": {"urandom"}, "secrets": {"token_bytes"}, "random": {"randbytes"}})
BYTE_GENERATORS = {"os.urandom": "random", "secrets.token_bytes": "random", "nacl.utils.random": "random",
                   "random.randbytes": "non-crypto-random", "nacl.utils.randombytes_deterministic": "deterministic"}


JWT_ALGORITHMS = {"none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512",
                  "ES256", "ES256K", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}
JWT_CLAIMS = ("exp", "nbf", "iat", "aud", "iss", "sub", "jti")


def jwt_configuration(node, encoding, literal):
    """Report explicit call-site settings only. Never export user-controlled strings."""
    unknown = object()
    args = {item.arg: item.value for item in node.keywords}

    def argument(name, index=None):
        if index is not None and len(node.args) > index:
            if name in args or any(isinstance(arg, ast.Starred) for arg in node.args[:index+1]):
                return unknown
            return literal(node.args[index])
        if name in args:
            return literal(args[name])
        if None in args or (index is not None and any(isinstance(arg, ast.Starred) for arg in node.args)):
            return unknown
        return None

    def setting(mapping, name):
        if mapping is None or (isinstance(mapping, ast.Constant) and mapping.value is None):
            return None
        if not isinstance(mapping, ast.Dict) or len(mapping.keys) > 64:
            return unknown
        result = None
        for key, item in zip(mapping.keys, mapping.values):
            if not isinstance(key, ast.Constant):
                result = unknown
            elif key.value == name:
                result = item
        return result

    def names(expr, allowed, single=False):
        if expr is None:
            return "omitted", []
        if single or isinstance(expr, ast.Constant):
            items = [expr]
        elif isinstance(expr, (ast.List, ast.Tuple)) and len(expr.elts) <= 32:
            items = expr.elts
        else:
            return "unknown", []
        known = [item.value for item in items if isinstance(item, ast.Constant)
                 and isinstance(item.value, str) and item.value in allowed]
        return ("explicit" if len(known) == len(items) else "unknown"), known

    def flag(expr):
        if expr is None:
            return "omitted"
        if isinstance(expr, ast.Constant) and type(expr.value) is bool:
            return "enabled" if expr.value else "disabled"
        return "unknown"

    algorithm = argument("algorithm" if encoding else "algorithms", 2)
    if encoding:
        header = setting(argument("headers", 3), "alg")
        if header is not None:
            algorithm = header
    status, algorithms = names(algorithm, JWT_ALGORITHMS, encoding)
    warnings = []
    if "none" in algorithms:
        warnings.append("unsigned-algorithm-selected")
    result = dict(algorithmSelection=status, algorithms=algorithms, warnings=warnings)
    if encoding:
        return result

    options = argument("options", 3)
    signature = flag(setting(options, "verify_signature"))
    if signature == "disabled":
        warnings.append("signature-verification-disabled")
    checks = {claim: flag(setting(options, "verify_" + claim)) for claim in JWT_CLAIMS}
    for claim, state in checks.items():
        if state == "disabled":
            warnings.append("claim-check-disabled-" + claim)
    required_status, required = names(setting(options, "require"), JWT_CLAIMS)
    targets = {}
    for name in ("audience", "issuer", "subject"):
        target = argument(name)
        if target is None and (len(node.args) > 4 or any(isinstance(a, ast.Starred) for a in node.args)):
            target = unknown  # Later positional parameters differ by provider version.
        targets[name] = ("omitted" if target is None else "unknown" if target is unknown else
                         "null" if isinstance(target, ast.Constant) and target.value is None else "supplied")
    result.update(verifySignature=signature, claimChecks=checks, requiredClaims=required,
                  requiredClaimsStatus=required_status, claimArguments=targets,
                  strictAudience=flag(setting(options, "strict_aud")))
    return result


def external_provider(module, project=None):
    if module not in CRYPTOGRAPHY_MODULES and module not in ("hashlib", "hmac", "importlib", "builtins"):
        return False
    root = module.split(".")[0]
    return not (project and any(name == root or name.startswith(root + ".") for name in project.index))


def class_reference(classes, key):
    if key == OBJECT_KEY:
        return dict(path="", line=0, name="builtins.object", builtin=True)
    spec = classes[key]
    return dict(path=spec["path"], line=spec["line"], name=spec["name"], builtin=False)


def analyze_flow(tree, text, filename="", project=None):
    lines = text.split("\n")
    runtime = project.runtime if project else dict(calls=[], unresolved=set(), stack=[], skipped={},
                                                  invocations=0, steps=0, limitReached=False)
    calls, unresolved = runtime["calls"], runtime["unresolved"]
    definitions, defaults, call_values = {}, {}, {}
    method_modes = {}
    method_classes = {}
    method_cells = set()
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
            if kind in ("provider-instance", "provider-method"):
                runtime.setdefault("invalidProviders", set()).add(key[1])
                continue
            if kind == "bound-method":
                kind, key = key[2:]
            elif kind == "super":
                pending.append(value("class", key[0], []))
                pending.append(value("class", key[2][:2], []))
                kind, key = key[1:]
            if kind not in ("class", "instance") or (kind, key) in seen:
                continue
            seen.add((kind, key))
            runtime.setdefault("invalidClasses" if kind == "class" else "invalidInstances", set()).add(key)
            if kind == "instance":
                pending.extend(runtime.get("instances", {}).get(key, {}).values())
            else:
                pending.extend(classes.get(key, {}).get("attrs", {}).values())

    integer_writes = {}
    for item in ast.walk(tree):
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
            integer_writes[item.id] = integer_writes.get(item.id, 0) + 1
        if isinstance(item, (ast.Global, ast.Nonlocal)):
            for name in item.names:
                integer_writes[name] = 100000
    unstable_integer_names = {name for name, count in integer_writes.items() if count > 1}

    unstable_assignment_lines = {item.lineno for item in ast.walk(tree) if isinstance(item, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and any(isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store) and child.id in unstable_integer_names for child in ast.walk(item))}

    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    dictionary_assignments = {}
    name_reads = {}
    for item in ast.walk(tree):
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load):
            name_reads[item.id] = name_reads.get(item.id, 0) + 1
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            dictionary_assignments[item.targets[0].id] = item

    dictionary_snapshots = {}
    dictionary_values = runtime.setdefault("kdfDictionaries", {})
    dictionary_dependencies = runtime.setdefault("kdfDictionaryDependencies", {})
    invalid_dictionaries = runtime.setdefault("kdfInvalidDictionaries", set())
    unsafe_factories = runtime.setdefault("kdfUnsafeFactories", set())
    dictionary_factories = runtime.setdefault("kdfDictionaryFactories", {})

    def kdf_entry_value(binding, extra):
        if binding is None:
            return None
        trace = binding["trace"] + extra
        markers = {step["kind"]: step for step in trace if step["kind"] in ("kdf-dictionary-constant", "kdf-factory-return")}
        trace = [step for step in trace if step["kind"] not in markers] + list(markers.values())
        return value(binding["kind"], binding["value"], trace)

    checking_kdf_factories = set()

    def safe_kdf_use(node, env):
        parent = parents.get(node)
        if isinstance(parent, ast.Assign) and parent.value is node and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
            return safe_kdf_name(parent.targets[0].id, env)
        if isinstance(parent, ast.Dict) and any(key is None and item is node for key, item in zip(parent.keys, parent.values)):
            return safe_kdf_use(parent, env)
        if isinstance(parent, ast.Return):
            function = parent
            while function in parents and not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function = parents[function]
            return isinstance(function, ast.FunctionDef) and safe_kdf_factory(function, env)
        if isinstance(parent, ast.Expr):
            return True
        call = parent if isinstance(parent, ast.Call) else parents.get(parent) if isinstance(parent, ast.keyword) else None
        target = resolve(call.func, env) if isinstance(call, ast.Call) else None
        if isinstance(parent, ast.keyword) and parent.arg is None and target and target["kind"] == "symbol" and CRYPTO_APIS.get(target["value"], (None, None))[1] == "key-derivation":
            return True
        if target and target["kind"] == "function":
            state = project.load(target["value"][0]) if project and target["value"][0] != filename else None
            function = state["functionInfo"](target["value"][1])[0] if state else definitions.get(target["value"][1])
            if function:
                positional = function.args.posonlyargs + function.args.args
                parameter = positional[call.args.index(node)].arg if node in call.args and call.args.index(node) < len(positional) else parent.arg if isinstance(parent, ast.keyword) else None
                return bool(parameter and (state["kdfNameSafe"](parameter) if state else safe_kdf_name(parameter, env)))
        return False

    def safe_kdf_factory(function, env):
        if function.lineno in checking_kdf_factories or len(checking_kdf_factories) >= 4:
            return False
        if not isinstance(parents.get(function), ast.Module) or integer_writes.get(function.name, 0) or function.decorator_list or isinstance(function, ast.AsyncFunctionDef):
            return False
        checking_kdf_factories.add(function.lineno)
        try:
            for ref in ast.walk(tree):
                runtime["steps"] += 1
                if runtime["steps"] > 20000:
                    runtime["limitReached"] = True
                    return False
                if not isinstance(ref, ast.Name) or ref.id != function.name:
                    continue
                call = parents.get(ref)
                if not isinstance(call, ast.Call) or call.func is not ref or not safe_kdf_use(call, env):
                    return False
            return True
        finally:
            checking_kdf_factories.remove(function.lineno)

    def safe_kdf_name(name, env, seen=None):
        seen = set() if seen is None else seen
        if name in seen or len(seen) >= 20 or name in unstable_integer_names:
            return False
        next_seen = seen | {name}
        for ref in ast.walk(tree):
            runtime["steps"] += 1
            if runtime["steps"] > 20000:
                runtime["limitReached"] = True
                return False
            if not isinstance(ref, ast.Name) or ref.id != name:
                continue
            parent = parents.get(ref)
            if isinstance(ref.ctx, ast.Store):
                if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and parent.targets[0] is ref:
                    continue
                return False
            if isinstance(parent, ast.Dict) and any(key is None and item is ref for key, item in zip(parent.keys, parent.values)):
                continue
            if isinstance(parent, ast.Assign) and parent.value is ref and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
                if safe_kdf_name(parent.targets[0].id, env, next_seen):
                    continue
            if isinstance(parent, ast.Return) and safe_kdf_use(ref, env):
                continue
            if isinstance(parent, ast.keyword) and parent.arg is None:
                call = parents.get(parent)
                target = resolve(call.func, env) if isinstance(call, ast.Call) else None
                if target and target["kind"] == "symbol" and CRYPTO_APIS.get(target["value"], (None, None))[1] == "key-derivation":
                    continue
            call = parent if isinstance(parent, ast.Call) else parents.get(parent) if isinstance(parent, ast.keyword) else None
            target = resolve(call.func, env) if isinstance(call, ast.Call) else None
            if target and target["kind"] == "function":
                state = project.load(target["value"][0]) if project and target["value"][0] != filename else None
                function = state["functionInfo"](target["value"][1])[0] if state else definitions.get(target["value"][1])
                positional = function.args.posonlyargs + function.args.args if function else []
                parameter = None
                if ref in call.args and call.args.index(ref) < len(positional):
                    parameter = positional[call.args.index(ref)].arg
                elif isinstance(parent, ast.keyword) and parent.arg in {arg.arg for arg in positional + function.args.kwonlyargs}:
                    parameter = parent.arg
                if parameter and (state["kdfNameSafe"](parameter) if state else safe_kdf_name(parameter, env, next_seen)):
                    continue
            return False
        return True

    def kdf_dictionary(node, call, env, seen=None, dependencies=None):
        seen = set() if seen is None else seen
        if isinstance(node, ast.Dict):
            if len(node.keys) > 64 or any(key is not None and (not isinstance(key, ast.Constant) or type(key.value) is not str) for key in node.keys):
                return None
            keys = [key.value for key in node.keys if key is not None]
            if len(set(keys)) != len(keys):
                return None
            captured = dictionary_snapshots.get((id(env), id(node)))
            # Keep the environment alive in the cache: Python may otherwise reuse its id.
            if captured is not None and captured[0] is env:
                if dependencies is not None:
                    dependencies.update(dictionary_dependencies.get(captured[2], {captured[2]}))
                return captured[1]
            return None
        if isinstance(node, (ast.Call, ast.Attribute)):
            captured = resolve(node, env)
            if captured and captured["kind"] == "kdf-dictionary":
                if dependencies is not None:
                    dependencies.update(dictionary_dependencies.get(captured["value"], {captured["value"]}))
                return {key: (item, kdf_entry_value(binding, captured["trace"]))
                        for key, (item, binding) in dictionary_values.get(captured["value"], {}).items()}
            return None
        if isinstance(node, ast.Name):
            captured = env.get(node.id)
            if captured and captured["kind"] == "kdf-dictionary":
                declaration = dictionary_assignments.get(node.id)
                if declaration is not None and declaration.lineno >= node.lineno:
                    return None
                if not safe_kdf_name(node.id, env):
                    invalid_dictionaries.add(captured["value"])
                    return None
                if dependencies is not None:
                    dependencies.update(dictionary_dependencies.get(captured["value"], {captured["value"]}))
                return {key: (item, kdf_entry_value(binding, captured["trace"]))
                        for key, (item, binding) in dictionary_values.get(captured["value"], {}).items()}
        if not isinstance(node, ast.Name) or node.id in seen or len(seen) >= 20 or integer_writes.get(node.id) != 1:
            return None
        declaration = dictionary_assignments.get(node.id)
        if declaration is None or declaration.lineno >= node.lineno:
            return None
        # Same statement list only: conditional definitions, closures and cross-module objects stay unknown.
        statement = call
        while statement in parents and not isinstance(parents[statement], (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            statement = parents[statement]
        if parents.get(declaration) is not parents.get(statement):
            return None
        for ref in ast.walk(tree):
            runtime["steps"] += 1
            if runtime["steps"] > 20000:
                runtime["limitReached"] = True
                return None
            if not isinstance(ref, ast.Name) or ref.id != node.id or ref is declaration.targets[0]:
                continue
            parent = parents.get(ref)
            if isinstance(parent, ast.keyword) and parent.arg is None and parents.get(parent) is call:
                continue
            if isinstance(parent, ast.Dict) and any(key is None and item is ref for key, item in zip(parent.keys, parent.values)):
                continue
            if isinstance(parent, ast.Assign) and parent.value is ref and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name) and parent.targets[0].id in seen:
                continue
            return None
        return kdf_dictionary(declaration.value, call, env, seen | {node.id}, dependencies)

    def kdf_resolve(node, env):
        if node is None or any(isinstance(child, ast.Name) and child.id in unstable_integer_names for child in ast.walk(node)):
            return None
        found = resolve(node, env)
        if found and any(step.get("path", filename) == filename and step.get("line") in unstable_assignment_lines for step in found["trace"]):
            return None
        return found

    def resolve(node, env, depth=0):
        if depth > 20:
            return None
        if isinstance(node, ast.Dict):
            captured = dictionary_snapshots.get((id(env), id(node)))
            if captured and captured[0] is env and captured[1] is not None:
                return value("kdf-dictionary", captured[2], [evidence(node, "kdf-dictionary-value")])
            return None
        if isinstance(node, ast.Call):
            return call_values.get((id(env), id(node)))
        if isinstance(node, ast.Name):
            found = env.get(node.id)
            if project and found and found["kind"] == "function" and found["value"][0] != filename:
                for ref in ast.walk(tree):
                    runtime["steps"] += 1
                    if runtime["steps"] > 20000:
                        runtime["limitReached"] = True
                        return None
                    if isinstance(ref, ast.Name) and isinstance(ref.ctx, ast.Load) and ref.id == node.id:
                        parent = parents.get(ref)
                        if not isinstance(parent, ast.Call) or parent.func is not ref:
                            unsafe_factories.add(found["value"])
            if found and found["kind"] == "kdf-dictionary" and not safe_kdf_name(node.id, env):
                invalid_dictionaries.add(found["value"])
                return None
            return None if found and found["kind"] == "integer" and node.id in unstable_integer_names else found
        if isinstance(node, ast.Attribute):
            base = resolve(node.value, env, depth + 1)
            if base and base["kind"] == "provider-instance":
                provider, identity = base["value"]
                if identity in runtime.get("invalidProviders", ()):
                    return None
                if provider == "nacl.signing.SigningKey" and node.attr == "verify_key":
                    return value("provider-instance", ("nacl.signing.VerifyKey", identity), base["trace"])
                method = provider + "." + node.attr
                if method in PROVIDER_METHODS:
                    return value("provider-method", (method, identity), base["trace"])
                return None
            if base and base["kind"] in ("class", "instance", "super"):
                return member(base, node.attr, node)
            if base and base["kind"] == "module" and project:
                item = project.export(base["value"], node.attr)
                if item:
                    if item["kind"] in ("kdf-dictionary", "function"):
                        root = node.value
                        while isinstance(root, ast.Attribute):
                            root = root.value
                        unsafe_namespace = not isinstance(root, ast.Name)
                        if isinstance(root, ast.Name):
                            unsafe_namespace = any(isinstance(ref, ast.Name) and ref.id == root.id and isinstance(ref.ctx, ast.Load) and
                                (not isinstance(parents.get(ref), ast.Attribute) or parents[ref].value is not ref)
                                for ref in ast.walk(tree))
                        if item["kind"] == "kdf-dictionary" and (unsafe_namespace or not safe_kdf_use(node, env)):
                            invalid_dictionaries.add(item["value"])
                            return None
                        if item["kind"] == "function" and (unsafe_namespace or not isinstance(parents.get(node), ast.Call) or parents[node].func is not node):
                            unsafe_factories.add(item["value"])
                    return value(item["kind"], item["value"], base["trace"] + item["trace"])
            if base and base["kind"] == "symbol":
                return value("symbol", base["value"] + "." + node.attr, base["trace"])
        if isinstance(node, ast.Constant) and isinstance(node.value, bytes) and len(node.value) <= 256:
            return value("byte-literal", node.value.hex(), [evidence(node, "bounded-bytes")])
        if isinstance(node, ast.Constant) and type(node.value) is int and abs(node.value) <= 9007199254740991:
            return value("integer", node.value, [evidence(node, "bounded-integer")])
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
            operand = resolve(node.operand, env, depth + 1)
            if operand and operand["kind"] == "integer":
                return value("integer", -operand["value"] if isinstance(node.op, ast.USub) else operand["value"], operand["trace"] + [evidence(node, "bounded-integer")])
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod, ast.Pow)):
            left, right = resolve(node.left, env, depth + 1), resolve(node.right, env, depth + 1)
            if isinstance(node.op, ast.Mult) and left and right:
                data, count = (left, right) if left["kind"] == "byte-literal" else (right, left)
                if data["kind"] == "byte-literal" and count["kind"] == "integer" and 0 <= count["value"] <= 256:
                    if len(data["value"]) * count["value"] <= 512:
                        return value("byte-literal", data["value"] * count["value"], data["trace"] + count["trace"])
            if isinstance(node.op, ast.Add) and left and right and left["kind"] == right["kind"] == "literal":
                combined = left["value"] + right["value"]
                return value("literal", combined, left["trace"] + right["trace"]) if len(combined) <= 128 else None
            if left and right and left["kind"] == right["kind"] == "integer":
                a, b = left["value"], right["value"]
                if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and b == 0 or isinstance(node.op, ast.Pow) and not 0 <= b <= 53:
                    return None
                result = a+b if isinstance(node.op, ast.Add) else a-b if isinstance(node.op, ast.Sub) else a*b if isinstance(node.op, ast.Mult) else a//b if isinstance(node.op, ast.FloorDiv) else a%b if isinstance(node.op, ast.Mod) else a**b
                if abs(result) <= 9007199254740991:
                    return value("integer", result, left["trace"] + right["trace"] + [evidence(node, "bounded-integer")])
                return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) <= 128:
            return value("literal", node.value, [evidence(node, "literal")])
        return None

    def class_record(node, spec, attribute, receiver, status, reason="", origin=None, column=None, defined_by=None):
        records = runtime.setdefault("methodResolution", {})
        origin = filename if origin is None else origin
        owner = class_reference(classes, defined_by) if defined_by else dict(path=spec["path"], line=spec["line"], name=spec["name"], builtin=False)
        key = (origin, node.lineno, node.col_offset, spec["path"], spec["line"], attribute, receiver, status, reason, owner["path"], owner["line"])
        if key not in records:
            if len(records) >= 256:
                runtime["limitReached"] = True
                return False
            records[key] = dict(path=origin, line=node.lineno, column=coordinate(node)["column"] if column is None else column,
                                classPath=spec["path"], classLine=spec["line"], className=spec["name"],
                                attribute=attribute, receiverKind=receiver, status=status, reason=reason,
                                definingClass=owner)
        return True

    def hierarchy_invalid(key):
        return any(base in runtime.get("invalidClasses", set()) for base in classes[key]["mro"])

    def find_member(key, name, after=None):
        order = classes[key]["mro"]
        if after is not None:
            if after not in order:
                return None, None
            order = order[order.index(after) + 1:]
        for owner in order:
            if owner != OBJECT_KEY and name in classes[owner]["attrs"]:
                return owner, classes[owner]["attrs"][name]
        return None, None

    def member(base, name, node):
        proxy = base["kind"] == "super"
        after = None
        if proxy:
            after, receiver_kind, receiver_value = base["value"]
            base = value(receiver_kind, receiver_value, base["trace"])
        key = base["value"][:2]
        spec = classes.get(key)
        if not spec:
            return None
        reason = spec["reason"] if not spec["supported"] else ""
        if hierarchy_invalid(key) or (base["kind"] == "instance" and base["value"] in runtime.get("invalidInstances", set())):
            reason = "receiver-state-invalidated"
        if reason:
            class_record(node, spec, name, base["kind"], "unresolved", reason)
            return None
        if proxy and name.startswith("__") and name != "__init__":
            class_record(node, spec, name, "super", "unresolved", "unsupported-super-reflection")
            invalidate_receivers([base, value("class", after, []), value("class", key, [])])
            return None
        owner, item = find_member(key, name, after)
        opaque = owner is not None and item is None and name not in classes[owner]["plainAttrs"]
        if base["kind"] == "instance" and not proxy and not opaque:
            fields = runtime["instances"].get(base["value"], {})
            if name in fields:
                item = fields[name]
                class_record(node, spec, name, "instance-field", "resolved" if item else "unresolved", "" if item else "unknown-field-value")
                return value(item["kind"], item["value"], base["trace"] + item["trace"] + [evidence(node, "instance-field")]) if item else None
        if proxy and owner is None and name == "__init__" and OBJECT_KEY in spec["mro"][spec["mro"].index(after) + 1:]:
            if class_record(node, spec, name, "super", "resolved", defined_by=OBJECT_KEY):
                return value("object-init", (base["kind"], base["value"]), base["trace"] + [evidence(node, "super-binding")])
            return None
        if not item:
            class_record(node, spec, name, base["kind"], "unresolved", "unsupported-or-missing-member")
            if opaque:
                invalidate_receivers([base])
            return None
        defining = classes[owner]
        mode = defining["modes"].get(name, "instance" if item["kind"] == "function" else "value")
        result = item
        if mode == "class" or (mode == "instance" and base["kind"] == "instance"):
            receiver_kind = "class" if mode == "class" else "instance"
            receiver_value = key if mode == "class" else base["value"]
            result = value("bound-method", (*item["value"], receiver_kind, receiver_value), item["trace"])
        access = "super-" + mode if proxy else "unbound" if mode == "instance" and base["kind"] == "class" else mode
        if not class_record(node, spec, name, access, "resolved", defined_by=owner):
            return None
        inherited = [dict(path=defining["path"], line=defining["line"], kind="inherited-member")] if owner != key else []
        return value(result["kind"], result["value"], base["trace"] + result["trace"] + inherited + [evidence(node, "super-binding" if proxy else "method-binding")])

    def define_class(node, env, functions):
        key = (filename, node.lineno)
        if len(classes) >= 256:
            runtime["limitReached"] = True
            return None
        spec = dict(path=filename, line=node.lineno, name=node.name, supported=True, reason="", attrs={}, modes={}, plainAttrs=set(), bases=[], mro=[key, OBJECT_KEY])
        classes[key] = spec
        def reject(reason):
            spec.update(supported=False, reason=reason)
        if node.decorator_list or node.keywords:
            reject("metaclass-or-class-decorator")
        for base_node in node.bases:
            base = resolve(base_node, env)
            if identity(base) == ("symbol", "builtins.object"):
                spec["bases"].append(OBJECT_KEY)
            elif base and base["kind"] == "class" and classes[base["value"]]["supported"] and not hierarchy_invalid(base["value"]):
                spec["bases"].append(base["value"])
            else:
                reject("unknown-or-unsupported-base")
        if len(spec["bases"]) > 16:
            runtime["limitReached"] = True
            reject("base-count-limit")
        if len(set(spec["bases"])) != len(spec["bases"]):
            reject("duplicate-bases")
        if spec["supported"]:
            bases = spec["bases"] or [OBJECT_KEY]
            sequences = [list(classes[base]["mro"]) if base != OBJECT_KEY else [OBJECT_KEY] for base in bases] + [list(bases)]
            order = [key]
            while any(sequences):
                sequences = [sequence for sequence in sequences if sequence]
                head = next((sequence[0] for sequence in sequences if not any(sequence[0] in other[1:] for other in sequences)), None)
                if head is None:
                    reject("inconsistent-mro")
                    break
                order.append(head)
                for sequence in sequences:
                    if sequence[0] == head:
                        sequence.pop(0)
                if len(order) > 32:
                    runtime["limitReached"] = True
                    reject("mro-size-limit")
                    break
            spec["mro"] = order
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
                if any(isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load) and child.id in ("super", "__class__")
                       for part in statement.body for child in ast.walk(part)):
                    method_cells.add(statement.lineno)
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
        if not spec["supported"] or hierarchy_invalid(key):
            return unknown(spec["reason"] or "receiver-state-invalidated")
        init_owner, init = find_member(key, "__init__")
        if init_owner is not None and (not init or classes[init_owner]["modes"].get("__init__") != "instance"):
            return unknown("unsupported-constructor")
        if any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords):
            return unknown("expanded-arguments")
        if not init and (node.args or node.keywords):
            return unknown("invalid-arguments")
        if len(runtime.setdefault("instances", {})) >= 256:
            runtime["limitReached"] = True
            return unknown("instance-budget")
        if init:
            info = function_info(init)
            if not info:
                return unknown("unavailable-initializer")
            function, captured = info
            positional = function.args.posonlyargs + function.args.args
            problem = initializer_problem(function, key)
            if problem:
                return unknown(problem)
            args = [value("instance", (*key, len(runtime["instances"])), binding["trace"])] + arguments
            supplied = {arg.arg for arg in positional[:len(args)]}
            allowed = {arg.arg for arg in function.args.args + function.args.kwonlyargs}
            keyword_names = [kw.arg for kw in node.keywords]
            if len(args) > len(positional) or len(set(keyword_names)) != len(keyword_names) or any(kw.arg not in allowed or kw.arg in supplied for kw in node.keywords):
                return unknown("invalid-arguments")
            supplied.update(kw.arg for kw in node.keywords)
            if any(arg.arg not in supplied and arg.arg not in captured for arg in positional + function.args.kwonlyargs):
                return unknown("invalid-arguments")
        instance = value("instance", (*key, len(runtime["instances"])), binding["trace"] + [evidence(node, "instance-construction", call_file)])
        runtime["instances"][instance["value"]] = {}
        if init:
            initializing = runtime.setdefault("initializing", set())
            initializing.add(instance["value"])
            before = runtime["invocations"]
            entry = (instance["value"], *init["value"])
            entries = runtime.setdefault("initializerEntries", set())
            entries.add(entry)
            try:
                invoke(node, init, env, [instance] + arguments, keywords, call_file, call_column)
            finally:
                entries.remove(entry)
                initializing.remove(instance["value"])
            if (runtime["invocations"] == before or instance["value"] in runtime.get("invalidInstances", set()) or
                    hierarchy_invalid(key) or runtime["limitReached"]):
                return unknown("constructor-analysis-incomplete")
        if not class_record(node, spec, "__init__", "constructor", "resolved", origin=call_file, column=call_column,
                            defined_by=init_owner or OBJECT_KEY):
            return None
        return instance

    def initializer_problem(function, key):
        positional = function.args.posonlyargs + function.args.args
        if not positional or function.args.vararg or function.args.kwarg:
            return "unsupported-constructor"
        receiver = positional[0].arg
        for statement in function.body:
            if not isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Pass, ast.Expr)):
                return "complex-constructor"
            for child in ast.walk(statement):
                if isinstance(child, (ast.IfExp, ast.BoolOp, ast.NamedExpr, ast.Lambda, ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp)):
                    return "branching-constructor-expression"
                if isinstance(child, (ast.Attribute, ast.Subscript)) and isinstance(child.ctx, (ast.Store, ast.Del)):
                    owner, item = find_member(key, child.attr) if isinstance(child, ast.Attribute) else (None, None)
                    if (not isinstance(child, ast.Attribute) or not isinstance(child.value, ast.Name) or child.value.id != receiver or
                            child.attr.startswith("__") or (owner is not None and item is None and child.attr not in classes[owner]["plainAttrs"])):
                        return "unsupported-constructor-write"
        return ""

    def function_info(binding):
        owner, line = binding["value"]
        if owner == filename:
            return definitions[line], defaults.get(line, {})
        state = project.load(owner) if project else None
        return state["functionInfo"](line) if state else None

    def super_resolution(node, binding, env):
        if identity(binding) != ("symbol", "builtins.super"):
            return None
        records = runtime.setdefault("superResolution", {})
        anchor, receiver = None, None
        def record(status, reason=""):
            anchor_key = anchor["value"] if anchor else OBJECT_KEY
            receiver_key = receiver["value"][:2] if receiver else OBJECT_KEY
            key = (filename, node.lineno, node.col_offset, anchor_key, receiver_key, status, reason)
            if key not in records:
                if len(records) >= 256:
                    runtime["limitReached"] = True
                    return False
                records[key] = dict(path=filename, line=node.lineno, column=coordinate(node)["column"], status=status, reason=reason,
                                    anchor=class_reference(classes, anchor_key) if anchor else None,
                                    receiver=class_reference(classes, receiver_key) if receiver else None,
                                    receiverKind=receiver["kind"] if receiver else "")
            return True
        def unknown(reason):
            runtime.setdefault("invalidInstances", set()).update(runtime.get("initializing", set()))
            record("unresolved", reason)
            return None
        if (project and project.invalidated) or "builtins" in runtime.get("mutatedRoots", set()):
            return unknown("super-state-mutated")
        if node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args) or len(node.args) not in (0, 2):
            return unknown("unsupported-super-arguments")
        if node.args:
            anchor, receiver = resolve(node.args[0], env), resolve(node.args[1], env)
        else:
            frames = runtime.get("methodFrames", [])
            frame = frames[-1] if frames else None
            if not frame or frame["anchor"] is None:
                return unknown("no-lexical-class-cell")
            anchor = value("class", frame["anchor"], [])
            receiver = frame["env"].get(frame["first"]) if frame["first"] else None
        if not anchor or anchor["kind"] != "class":
            anchor = None
            return unknown("unknown-super-anchor")
        if not receiver or receiver["kind"] not in ("class", "instance"):
            receiver = None
            return unknown("unknown-super-receiver")
        key = receiver["value"][:2]
        spec = classes[key]
        if not spec["supported"] or hierarchy_invalid(key) or receiver["value"] in runtime.get("invalidInstances", set()):
            return unknown("receiver-state-invalidated")
        if anchor["value"] not in spec["mro"]:
            return unknown("receiver-not-subclass")
        if not record("resolved"):
            return None
        return value("super", (anchor["value"], receiver["kind"], receiver["value"]), binding["trace"] + anchor["trace"] + receiver["trace"] + [evidence(node, "super-proxy")])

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

    def jwt_literal(expr):
        # Only single-use, same-block declarations. Any other read may escape or mutate.
        if not isinstance(expr, ast.Name) or name_reads.get(expr.id) != 1 or integer_writes.get(expr.id) != 1:
            return expr
        declaration = dictionary_assignments.get(expr.id)
        if not declaration or declaration.lineno >= expr.lineno:
            return expr
        statement = expr
        while statement in parents and not isinstance(statement, ast.stmt):
            if isinstance(statement, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return expr
            statement = parents[statement]
        scope = parents.get(declaration)
        if not isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)) or parents.get(statement) is not scope:
            return expr
        if not isinstance(statement, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)):
            return expr
        for item in scope.body:
            runtime["steps"] += 1
            if runtime["steps"] > 20000:
                runtime["limitReached"] = True
                return expr
            if declaration.lineno < item.lineno < statement.lineno and not isinstance(item, ast.Assign):
                return expr
        return declaration.value

    def password_parameters(node, env, callee, receiver=None):
        # Never serialize a password, encoded digest or salt.
        def argument(name, index=None):
            supplied = [kw.value for kw in node.keywords if kw.arg == name]
            if index is not None and len(node.args) > index:
                if any(isinstance(arg, ast.Starred) for arg in node.args[:index + 1]):
                    return None
                supplied.append(node.args[index])
            return supplied[0] if len(supplied) == 1 else None

        def number(name, index):
            found = kdf_resolve(argument(name, index), env)
            return found["value"] if found and found["kind"] == "integer" else None

        if callee.endswith((".checkpw", ".verify", ".verify_secret")):
            return {"saltSource": "encoded-hash"}
        if callee == "bcrypt.gensalt":
            return {"rounds": number("rounds", 0), "saltSource": "generated"}
        constructor = callee == "argon2.PasswordHasher"
        if constructor or callee.startswith("argon2.low_level."):
            offset = 0 if constructor else 2
            variant = kdf_resolve(argument("type", 6), env)
            types = {"argon2.low_level.Type." + name: "Argon2" + name.lower() for name in ("I", "D", "ID")}
            params = {"timeCost": number("time_cost", offset), "memoryKiB": number("memory_cost", offset + 1),
                      "parallelism": number("parallelism", offset + 2), "outputBytes": number("hash_len", offset + 3),
                      "variant": types.get(variant["value"]) if variant and variant["kind"] == "symbol" else None}
            if constructor:
                params["saltBytes"] = number("salt_len", 4)
                return params
        else:
            params = dict(runtime.get("argonSettings", {}).get(receiver, {}))
        if callee.endswith(".check_needs_rehash"):
            return dict(params, saltSource="rehash-target")
        high_level = callee == "argon2.PasswordHasher.hash"
        salt = argument("salt", None if high_level else 1)
        if high_level and ((salt is None and not any(k.arg is None for k in node.keywords))
                           or (isinstance(salt, ast.Constant) and salt.value is None)):
            return dict(params, saltSource="provider-managed")
        params.pop("saltBytes", None)
        source = kdf_resolve(salt, env)
        if source and source["kind"] == "bcrypt-salt" and callee == "bcrypt.hashpw":
            return dict(rounds=source["value"], saltSource="generated")
        if source and source["kind"] == "byte-literal":
            raw = bytes.fromhex(source["value"])
            if callee == "bcrypt.hashpw":
                match = re.fullmatch(rb"\$2[aby]\$(\d\d)\$[./A-Za-z0-9]{22}(?:[./A-Za-z0-9]{31})?", raw)
                if match:
                    params["rounds"] = int(match.group(1))
            else:
                params["saltBytes"] = len(raw)
            return dict(params, saltSource="literal")
        return dict(params, saltSource="unknown")

    def nacl_argument(node, name, index=0):
        matches = [kw.value for kw in node.keywords if kw.arg == name]
        if len(node.args) > index and not any(isinstance(arg, ast.Starred) for arg in node.args[:index + 1]):
            matches.append(node.args[index])
        return matches[0] if len(matches) == 1 else None

    def material(expr, env):
        # The second tuple member is internal only, never included in a report.
        found = resolve(expr, env)
        if found and found["kind"] == "byte-literal":
            return "literal", ("bytes", found["value"])
        if found and found["kind"] == "nacl-material":
            return found["value"]
        return "unknown", None

    def box_key(node, env, provider, receiver):
        if provider == "nacl.secret.SecretBox":
            source, key = material(nacl_argument(node, "key"), env)
            # Different encoders can interpret identical source bytes differently.
            if len(node.args) > 1 or any(k.arg in ("encoder", None) for k in node.keywords):
                key = None
            return source, key or receiver
        if provider == "nacl.public.Box":
            source, private = material(nacl_argument(node, "private_key"), env)
            _, public = material(nacl_argument(node, "public_key", 1), env)
            return source, (private, public) if private and public else receiver
        if provider == "nacl.public.SealedBox":
            source, _ = material(nacl_argument(node, "receiver_key"), env)
            return source, receiver
        return "unknown", receiver

    def key_warnings(source):
        if source == "literal":
            return ["hardcoded-key"]
        if source in ("non-crypto-random", "deterministic"):
            return ["review-key-generator"]
        return []

    def box_settings(node, env, callee, receiver, operation):
        source, key = runtime["boxKeys"][receiver]
        encrypt = operation == "encryption"
        nonce_id = None
        if callee.startswith("nacl.public.SealedBox."):
            nonce = "provider-managed"
        else:
            arg = nacl_argument(node, "nonce", 1)
            dynamic = any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords)
            if (arg is None and not dynamic) or (isinstance(arg, ast.Constant) and arg.value is None):
                nonce = "provider-managed" if encrypt else "embedded"
            else:
                nonce, nonce_id = material(arg, env)
        warnings = key_warnings(source)
        if encrypt and nonce in ("literal", "deterministic", "non-crypto-random"):
            warnings.append("predictable-nonce-source")
        if encrypt and nonce_id is not None:
            site = (filename, node.lineno, node.col_offset)
            first = runtime.setdefault("nonceSites", {}).setdefault((key, nonce_id), site)
            if first != site:
                warnings.append("possible-nonce-reuse")
        return dict(keySource=source, nonceSource=nonce, warnings=warnings)

    def inspect_call(node, env, conditional):
        binding = resolve(node.func, env)
        if not binding or binding["kind"] not in ("symbol", "provider-method"):
            return
        if binding["kind"] == "provider-method":
            callee, identity = binding["value"]
            if identity in runtime.get("invalidProviders", ()):
                return
            operations = PROVIDER_METHODS
        else:
            callee = binding["value"]
            operations = CRYPTO_APIS
        if not (callee.startswith("hashlib.") or callee == "hmac.new" or callee in operations):
            return
        if callee.split(".")[0] in runtime.get("mutatedRoots", set()):
            unresolved.add((filename, node.lineno, node.col_offset))
            return
        argument = None
        algorithm = None
        api = {}
        kdf_trace = []
        if callee in operations:
            algorithm, operation = operations[callee]
            pycrypto = callee.startswith(("Crypto.", "Cryptodome."))
            if callee.endswith(".Cipher.AES.new"):
                modes = [kw.value for kw in node.keywords if kw.arg == "mode"] + node.args[1:2]
                mode = resolve(modes[0], env) if len(modes) == 1 else None
                if (not mode or mode["kind"] != "symbol" or mode["value"] != callee[:-3] + "MODE_GCM"
                        or any(isinstance(arg, ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords)):
                    unresolved.add((filename, node.lineno, node.col_offset))
                    return
                argument = mode
            api = dict(operation=operation, algorithmStatus="known-family", keySizeStatus="unverified")
            if callee.startswith("nacl.signing.SigningKey"):
                if operation == "signing":
                    source = runtime["signingKeys"][identity]
                elif operation == "key-generation":
                    source = "generated"
                else:
                    source, _ = material(nacl_argument(node, "seed"), env)
                api["nacl"] = dict(keySource=source, nonceSource="not-applicable", warnings=key_warnings(source))
            if algorithm in ("PyNaCl Box API", "PyNaCl SecretBox API"):
                api["nacl"] = box_settings(node, env, callee, identity, operation)
            if algorithm in ("bcrypt API", "Argon2 API"):
                settings = password_parameters(node, env, callee, binding["value"][1] if binding["kind"] == "provider-method" else None)
                api["passwordParameters"] = {k: v for k, v in settings.items() if v is not None}
            if algorithm == "PyJWT API":
                api["algorithmStatus"] = "unresolved-key-type"
                api["jwt"] = jwt_configuration(node, operation == "token-encoding", jwt_literal)
            if operation == "key-derivation":
                parameters = {}
                expanded = []
                dictionaries_known = True
                dictionary_bindings = {}
                kdf_dependencies = set()
                for keyword in node.keywords:
                    if keyword.arg is not None:
                        expanded.append((keyword.arg, keyword.value))
                    else:
                        entries = kdf_dictionary(keyword.value, node, env, dependencies=kdf_dependencies)
                        if entries is None:
                            dictionaries_known = False
                        else:
                            for key, (value_node, captured) in entries.items():
                                expanded.append((key, value_node))
                                dictionary_bindings[id(value_node)] = captured
                            kdf_trace.append(evidence(keyword.value, "kdf-options-dictionary"))
                if not any(isinstance(a, ast.Starred) for a in node.args) and dictionaries_known and len({name for name, _ in expanded}) == len(expanded):
                    def selected(name, index=None):
                        found = [value_node for key, value_node in expanded if key == name]
                        if index is not None and len(node.args) > index:
                            found.append(node.args[index])
                        return found[0] if len(found) == 1 else None
                    def parameter_value(value_node):
                        if id(value_node) in dictionary_bindings:
                            return dictionary_bindings[id(value_node)]
                        return kdf_resolve(value_node, env)
                    pb = algorithm == "PBKDF2 API"
                    if pycrypto:
                        fields = (("iterations", "count", 3), ("outputBytes", "dkLen", 2)) if pb else (
                            ("outputBytes", "key_len", 2), ("N", "N", 3), ("r", "r", 4), ("p", "p", 5))
                    else:
                        fields = (("iterations", "iterations", 3), ("outputBytes", "dklen", 4)) if pb else (
                            ("outputBytes", "dklen", None), ("N", "n", None), ("r", "r", None), ("p", "p", None))
                    for field, name, index in fields:
                        value_node = selected(name, index)
                        observed = parameter_value(value_node)
                        if observed and observed["kind"] == "integer":
                            parameters[field] = observed["value"]
                            kdf_trace.extend(observed["trace"])
                    digest_node = selected("hash_name", 0) if pb and not pycrypto else None
                    digest_value = parameter_value(digest_node)
                    if digest_value and digest_value["kind"] == "literal":
                        parameters["digest"] = digest_value["value"]
                        kdf_trace.extend(digest_value["trace"])
                    salt_node = selected("salt", 1 if pycrypto else 2 if pb else None)
                    salt_value = parameter_value(salt_node)
                    if salt_value and salt_value["kind"] == "byte-literal":
                        parameters.update(saltLiteral=True, saltBytes=len(salt_value["value"]) // 2)
                        kdf_trace.extend(salt_value["trace"])
                    if salt_value and salt_value["kind"] == "literal":
                        parameters["saltLiteral"] = True
                        kdf_trace.extend(salt_value["trace"])
                        try:
                            parameters["saltBytes"] = len(salt_value["value"].encode("utf-8"))
                        except UnicodeEncodeError:
                            pass
                    if isinstance(salt_node, ast.Constant) and isinstance(salt_node.value, (str, bytes)):
                        parameters["saltLiteral"] = True
                        try:
                            parameters["saltBytes"] = len(salt_node.value.encode("utf-8") if isinstance(salt_node.value, str) else salt_node.value)
                        except UnicodeEncodeError:
                            pass
                api["kdfParameters"] = parameters
                api["kdfDependencies"] = list(kdf_dependencies)
            if algorithm == "RSA key generation" and not any(isinstance(arg, ast.Starred) for arg in node.args) and not any(kw.arg is None for kw in node.keywords):
                size_name, index = ("bits", 0) if pycrypto else ("key_size", 1)
                sizes = [kw.value for kw in node.keywords if kw.arg == size_name] + node.args[index:index + 1]
                if len(sizes) == 1 and isinstance(sizes[0], ast.Constant) and type(sizes[0].value) is int and 512 <= sizes[0].value <= 65536:
                    bits = sizes[0].value
                    api.update(keySizeBits=bits, keySizeStatus="literal-configuration")
                    if bits in (512, 1024, 2048, 3072, 4096):
                        algorithm = "RSA-" + str(bits)
                    argument = value("evidence", None, [evidence(sizes[0], "key-size-literal")])
        elif callee == "hashlib.new":
            selected = next((kw.value for kw in node.keywords if kw.arg == "name"), node.args[0] if node.args else None)
            argument = resolve(selected, env) if selected is not None else None
        elif callee == "hmac.new":
            selected = next((kw.value for kw in node.keywords if kw.arg == "digestmod"), node.args[2] if len(node.args) > 2 else None)
            argument = resolve(selected, env) if selected is not None else None
        else:
            algorithm = {"hashlib.md5": "MD5", "hashlib.sha1": "SHA-1",
                         "hashlib.sha224": "SHA-224", "hashlib.sha256": "SHA-256", "hashlib.sha512": "SHA-512",
                         "hashlib.sha3_224": "SHA3-224"}.get(callee)
        if not api and argument and argument["kind"] in ("symbol", "literal"):
            label = argument["value"].removeprefix("hashlib.") if argument["kind"] == "symbol" else argument["value"]
            algorithm = HASHES.get(label.replace("_", "").replace("-", "").lower())
        if callee == "hmac.new":
            algorithm = {"MD5": "HMAC-MD5", "SHA-1": "HMAC-SHA1"}.get(algorithm)
        if not algorithm:
            unresolved.add((filename, node.lineno, node.col_offset))
            return
        # Preserve the construction marker when several fields share long constant traces.
        dictionary_steps = [step for step in kdf_trace if step["kind"] in ("kdf-dictionary-constant", "kdf-factory-return")]
        if dictionary_steps:
            kdf_trace = [step for step in kdf_trace if step["kind"] not in ("kdf-dictionary-constant", "kdf-factory-return")] + list({step["kind"]: step for step in dictionary_steps}.values())
        context = [step for trace in runtime.get("contextTraces", []) for step in trace]
        trace = binding["trace"] + context + (argument["trace"] if argument else []) + kdf_trace + [evidence(node, "call")]
        trace = value("evidence", None, trace)["trace"]
        calls.append({
            "path": filename,
            "algorithm": algorithm, "resolvedCallee": callee,
            "start": coordinate(node), "end": coordinate(node, True),
            "matchedText": ast.get_source_segment(text, node.func),
            "evidence": trace if len(trace) <= 8 else trace[:1] + trace[-7:], "conditional": conditional,
            "callChains": [list(stack)] if stack else [],
            **({"kdfContext": bool(stack) and all(runtime.get("kdfRootedCalls", []))} if "kdfParameters" in api else {}),
            **api,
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
        if external_provider(module, project):
            imported = value("symbol", module.split(".")[0] if importer == "builtins.__import__" and not fromlist else module, [])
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
            if target and target["kind"] in ("class", "instance", "super"):
                key = target["value"][2][:2] if target["kind"] == "super" else target["value"][:2]
                if target["kind"] == "super":
                    invalidate_receivers([target, value("class", target["value"][0], []), value("class", key, [])])
                if any(item is None and name not in classes[owner]["plainAttrs"] for owner in classes[key]["mro"] if owner != OBJECT_KEY
                       for name, item in classes[owner]["attrs"].items()):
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
        if not target or target["kind"] not in ("module", "symbol", "class", "instance", "super"):
            return unknown("unsupported-target")
        target_name = classes[target["value"][2][:2]]["name"] if target["kind"] == "super" else classes[target["value"][:2]]["name"] if target["kind"] in ("class", "instance") else target["value"]
        if target["kind"] == "symbol" and target_name.split(".")[0] in runtime.get("mutatedRoots", set()):
            return unknown("module-state-mutated")
        item = None
        if target["kind"] in ("class", "instance", "super"):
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

    body_inventory = [False]

    def invoke(node, binding, env, arguments=None, keywords=None, call_file=None, call_column=None):
        if body_inventory[0]:
            return None
        if binding and binding["kind"] == "object-init":
            kind, key = binding["value"]
            expected = 0 if kind == "instance" else 1
            if len(node.args) != expected or node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
                invalidate_receivers([value(kind, key, [])])
                skip("invalid-object-initializer-arguments")
            return None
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
            result = state["invoke"](node, binding, env, arguments, keywords, call_file, call_column)
            if result and result["kind"] == "kdf-dictionary" and not safe_kdf_use(node, env):
                invalid_dictionaries.add(result["value"])
                unsafe_factories.add(binding["value"])
                return None
            return result
        if binding["kind"] == "class":
            return construct(node, binding, env, arguments, keywords, call_file, call_column)
        if binding["kind"] == "bound-method":
            receiver_kind, receiver_value = binding["value"][2:]
            if hierarchy_invalid(receiver_value[:2]) or receiver_value in runtime.get("invalidInstances", set()):
                skip("receiver-state-invalidated")
                return None
            receiver = value(receiver_kind, receiver_value, binding["trace"])
            return invoke(node, value("function", (owner, line), binding["trace"]), env,
                          [receiver] + arguments, keywords, call_file, call_column)
        function = definitions[line]
        constructor = method_modes.get(line) == "constructor" and arguments and arguments[0] and arguments[0]["kind"] == "instance" and arguments[0]["value"] in runtime.get("initializing", set())
        if constructor:
            frames = runtime.get("methodFrames", [])
            frame = frames[-1] if frames else None
            parent_receiver = frame["env"].get(frame["first"]) if frame and frame["first"] else None
            direct_entry = (arguments[0]["value"], owner, line) in runtime.get("initializerEntries", set())
            direct_chain = frame and frame["constructor"] and parent_receiver and identity(parent_receiver) == identity(arguments[0])
            problem = initializer_problem(function, arguments[0]["value"][:2])
            if problem or not (direct_entry or direct_chain):
                skip(problem or "initializer-through-unsupported-helper")
                invalidate_receivers(arguments)
                return None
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
        rooted_calls = runtime.setdefault("kdfRootedCalls", [])
        parameter_names = {arg.arg for item in ast.walk(tree) if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) for arg in item.args.posonlyargs + item.args.args + item.args.kwonlyargs}
        unbound_parameter = any(isinstance(child, ast.Name) and child.id in parameter_names and not env.get(child.id) for arg in list(node.args) + [keyword.value for keyword in node.keywords] for child in ast.walk(arg))
        rooted_calls.append(rooted_calls[-1] if rooted_calls else not unbound_parameter)
        stack.append(edge)
        context_traces = runtime.setdefault("contextTraces", [])
        context_traces.append(binding["trace"])
        frames = runtime.setdefault("methodFrames", [])
        frames.append(dict(anchor=method_classes.get(line) if line in method_cells and "__class__" not in local else None,
                           first=positional[0].arg if positional else None, env=inner, constructor=bool(constructor)))
        try:
            returned, result = block(function.body, inner, True)
        finally:
            stack.pop()
            rooted_calls.pop()
            context_traces.pop()
            frames.pop()
        if returned and result:
            if result["kind"] == "kdf-dictionary":
                if not safe_kdf_factory(function, env):
                    return None
                dictionary_factories.setdefault(result["value"], set()).add((filename, function.lineno))
                return value(result["kind"], result["value"], binding["trace"] + result["trace"] + [evidence(node, "kdf-factory-return", call_file)])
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
            if binding and binding["kind"] in ("class", "instance", "super", "bound-method", "provider-instance", "provider-method"):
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
        if isinstance(node, ast.Dict):
            entries = {}
            unpacking_known = True
            dependencies = set()
            for key, item in zip(node.keys, node.values):
                expression(key, env, conditional)
                expression(item, env, conditional)
                if key is None:
                    spread = kdf_dictionary(item, node, env, dependencies=dependencies)
                    if spread is None:
                        unpacking_known = False
                    else:
                        entries.update(spread)
                    continue
                # Capture at construction, never re-resolve against the later call environment.
                captured = None
                if not any(isinstance(child, (ast.Call, ast.Attribute, ast.Subscript, ast.NamedExpr)) for child in ast.walk(item)):
                    found = kdf_resolve(item, env)
                    if found and found["kind"] in ("integer", "literal", "byte-literal"):
                        captured = value(found["kind"], found["value"], found["trace"] + [evidence(item, "kdf-dictionary-constant")])
                if isinstance(key, ast.Constant) and type(key.value) is str:
                    entries[key.value] = (item, captured)
            explicit_keys = [key.value for key in node.keys if isinstance(key, ast.Constant) and type(key.value) is str]
            valid_keys = all(key is None or isinstance(key, ast.Constant) and type(key.value) is str for key in node.keys)
            known = unpacking_known and valid_keys and len(node.keys) <= 64 and len(entries) <= 64 and len(set(explicit_keys)) == len(explicit_keys)
            identity_key = (filename, len(dictionary_values))
            if known:
                dictionary_values[identity_key] = entries
                dictionary_dependencies[identity_key] = dependencies | {identity_key}
            dictionary_snapshots[(id(env), id(node))] = (env, entries if known else None, identity_key)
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
            proxy = super_resolution(node, binding, env)
            call_values[(id(env), id(node))] = imported if imported is not None else dispatched if dispatched is not None else proxy if proxy is not None else invoke(node, binding, env)
            if binding and binding["kind"] == "symbol" and binding["value"] in PROVIDER_FACTORIES:
                provider = PROVIDER_FACTORIES[binding["value"]]
                identity = object()
                if provider == "nacl.signing.SigningKey":
                    source = "generated" if binding["value"].endswith(".generate") else material(nacl_argument(node, "seed"), env)[0]
                    runtime.setdefault("signingKeys", {})[identity] = source
                if provider in ("nacl.public.Box", "nacl.public.SealedBox", "nacl.secret.SecretBox"):
                    runtime.setdefault("boxKeys", {})[identity] = box_key(node, env, provider, identity)
                if provider == "argon2.PasswordHasher":
                    runtime.setdefault("argonSettings", {})[identity] = password_parameters(node, env, provider)
                call_values[(id(env), id(node))] = value("provider-instance", (provider, identity),
                                                         binding["trace"] + [evidence(node, "provider-construction")])
            if binding and binding["kind"] == "symbol" and binding["value"].split(".")[0] not in runtime.get("mutatedRoots", set()):
                target = binding["value"]
                origin = BYTE_GENERATORS.get(target)
                if target == "builtins.bytes" and len(node.args) == 1 and not node.keywords:
                    length = resolve(node.args[0], env)
                    if length and length["kind"] == "integer" and 0 <= length["value"] <= 256:
                        call_values[(id(env), id(node))] = value("byte-literal", "00" * length["value"], length["trace"])
                if target == "nacl.public.PrivateKey.generate":
                    origin = "generated"
                elif target == "nacl.public.PublicKey":
                    origin = "public-key"
                if origin:
                    call_values[(id(env), id(node))] = value("nacl-material", (origin, object()), binding["trace"])
                elif target == "nacl.public.PrivateKey":
                    source, _ = material(nacl_argument(node, "private_key"), env)
                    call_values[(id(env), id(node))] = value("nacl-material", (source, object()), binding["trace"])
            if (binding and binding["kind"] == "symbol" and binding["value"] == "bcrypt.gensalt"
                    and "bcrypt" not in runtime.get("mutatedRoots", set())):
                rounds = password_parameters(node, env, "bcrypt.gensalt")["rounds"]
                call_values[(id(env), id(node))] = value("bcrypt-salt", rounds, binding["trace"] + [evidence(node, "salt-generation")])
            guard_type = resolve(node.args[1], env) if len(node.args) == 2 and not node.keywords else None
            pure_type_guard = (binding and binding["kind"] == "symbol" and
                               binding["value"] in ("builtins.isinstance", "builtins.issubclass") and guard_type and
                               guard_type["kind"] == "class" and classes[guard_type["value"]]["supported"])
            known_handler = binding and (binding["kind"] in ("provider-method", "function", "class", "bound-method", "object-init") or
                                         (binding["kind"] == "symbol" and binding["value"] in
                                          ("builtins.getattr", "builtins.setattr", "builtins.delattr", "builtins.super")))
            if not pure_type_guard and not known_handler:
                escaped = [resolve(arg, env) for arg in node.args] + [resolve(kw.value, env) for kw in node.keywords]
                if isinstance(node.func, ast.Attribute):
                    escaped.append(resolve(node.func.value, env))
                if binding and binding["kind"] in ("class", "instance"):
                    escaped.append(binding)
                invalidate_receivers(escaped)
                runtime.setdefault("invalidInstances", set()).update(runtime.get("initializing", set()))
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
                        elif external_provider(module, project) and not getattr(node, "level", 0):
                            symbol = (module if alias.asname else module.split(".")[0]) if isinstance(node, ast.Import) else module + "." + alias.name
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
        # Unsupported decorators block dispatch, but not lexical source inventory.
        # Never register these methods as callable summaries or infer receiver types.
        rejected = {spec["line"] for spec in classes.values() if spec["path"] == filename and not spec["supported"]}
        extra = [method for cls in ast.walk(tree) if isinstance(cls, ast.ClassDef) and cls.lineno in rejected
                 for method in cls.body if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for function in list(functions) + [f for f in extra if f not in functions]:
            env = dict(stable)
            local = set().union(*(names_written(node) for node in function.body)) if function.body else set()
            parameters = function.args.posonlyargs + function.args.args + function.args.kwonlyargs
            parameters += [arg for arg in (function.args.vararg, function.args.kwarg) if arg]
            local.update(arg.arg for arg in parameters)
            for name in local:
                env.pop(name, None)
            if function.lineno in method_classes and "__class__" not in local:
                env["__class__"] = value("class", method_classes[function.lineno], [])
            inventory = function in extra
            before = len(calls)
            body_inventory[0] = inventory
            try:
                block(function.body, env, True)
            finally:
                body_inventory[0] = False
            if inventory:
                for call in calls[before:]:
                    call["callChains"] = []
                    call["evidence"].append(evidence(function, "declared-body-only"))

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
        return {"exports": exports, "invoke": invoke, "baseline": lambda: baseline(functions, stable),
                "functionInfo": lambda line: (definitions[line], defaults.get(line, {})),
                "kdfNameSafe": lambda name: safe_kdf_name(name, stable)}

    baseline(functions, stable)
    return flow_result(runtime)


def flow_result(runtime):
    unique = {}
    for call in runtime["calls"]:
        key = (call["path"], call["start"]["line"], call["start"]["column"], call["algorithm"], call["resolvedCallee"])
        if key not in unique:
            unique[key] = call
        else:
            if "nacl" in call:
                previous = unique[key]["nacl"]
                for field in ("nonceSource", "keySource"):
                    if previous[field] != call["nacl"][field]:
                        previous[field] = "unknown"
                previous["warnings"] = sorted(set(previous["warnings"] + call["nacl"]["warnings"]))
            if "passwordParameters" in call:
                previous = unique[key]["passwordParameters"]
                current = call["passwordParameters"]
                shared = {k: v for k, v in previous.items() if current.get(k) == v}
                shared.setdefault("saltSource", "unknown")
                unique[key]["passwordParameters"] = shared
            if "kdfParameters" in call:
                previous = unique[key]
                previous["kdfDependencies"] = list(set(previous.get("kdfDependencies", [])) | set(call.get("kdfDependencies", [])))
                old_context, new_context = previous.get("kdfContext", bool(previous["callChains"])), call.get("kdfContext", bool(call["callChains"]))
                if not old_context and new_context:
                    previous["kdfParameters"] = dict(call["kdfParameters"])
                    previous["kdfContext"] = True
                elif old_context == new_context:
                    previous["kdfParameters"] = {name: value for name, value in previous.get("kdfParameters", {}).items() if name in call["kdfParameters"] and call["kdfParameters"][name] == value}
            for chain in call["callChains"]:
                if chain not in unique[key]["callChains"]:
                    unique[key]["callChains"].append(chain)
    invalid_ids = runtime.setdefault("kdfInvalidDictionaries", set())
    for identity_key, factories in runtime.get("kdfDictionaryFactories", {}).items():
        if factories.intersection(runtime.get("kdfUnsafeFactories", set())):
            invalid_ids.add(identity_key)
    emitted_calls = []
    for call in unique.values():
        emitted = {key: item for key, item in call.items() if key not in ("kdfContext", "kdfDependencies")}
        if set(call.get("kdfDependencies", [])).intersection(runtime.get("kdfInvalidDictionaries", set())) or call.get("kdfDependencies") and runtime.get("kdfProjectIncomplete"):
            emitted["kdfParameters"] = {}
        emitted_calls.append(emitted)
    return {"calls": emitted_calls, "unresolvedCalls": len(runtime["unresolved"]),
            "interproceduralCalls": runtime["invocations"], "skippedCalls": runtime["skipped"],
            "limitReached": runtime["limitReached"],
            "dynamicImports": [item for _, item in sorted(runtime.get("dynamicImports", {}).items())],
            "dynamicDispatch": [item for _, item in sorted(runtime.get("dynamicDispatch", {}).items())],
            "classDefinitions": [dict(path=spec["path"], line=spec["line"], name=spec["name"],
                                      supported=spec["supported"], reason=spec["reason"],
                                      bases=[class_reference(runtime["classes"], base) for base in spec["bases"]],
                                      mro=[class_reference(runtime["classes"], base) for base in spec["mro"]] if spec["supported"] else [])
                                 for _, spec in sorted(runtime.get("classes", {}).items())],
            "methodResolution": [item for _, item in sorted(runtime.get("methodResolution", {}).items())],
            "superResolution": [item for _, item in sorted(runtime.get("superResolution", {}).items())]}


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
            if item["kind"] == "kdf-dictionary" and not state["kdfNameSafe"](name):
                self.runtime.setdefault("kdfInvalidDictionaries", set()).add(item["value"])
                return None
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
        if external_provider(name, self):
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
        self.runtime["kdfProjectIncomplete"] = bool(self.issues) or self.invalidated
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
                                         methodResolution=[item for item in result["methodResolution"] if item["path"] == filename],
                                         superResolution=[item for item in result["superResolution"] if item["path"] == filename])
                           for filename in sorted(self.sources)}
        return result

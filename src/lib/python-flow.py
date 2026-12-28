# Copyright (c) 2026 QuantumSafe Scanner Contributors
# SPDX-License-Identifier: MIT
"""Bounded source-only import and value flow for supported digest calls."""
import ast
import re

HASHES = {
    "md4": "MD4", "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512", "sha3224": "SHA3-224",
    "ripemd128": "RIPEMD-128", "ripemd160": "RIPEMD-160", "whirlpool": "Whirlpool",
}
MODULE_ATTRIBUTES = {
    "hashlib": {"pbkdf2_hmac", "scrypt", "new", "file_digest", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
                "sha3_224", "sha3_256", "sha3_384", "sha3_512", "shake_128", "shake_256", "blake2b", "blake2s"},
    "hmac": {"new", "digest", "compare_digest"},
    "functools": {"partial"}, "dataclasses": {"dataclass"}, "asyncio": {"run", "gather"},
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
# Hash algorithm objects are configuration constructors, not proof of a digest
# operation. Only explicit supported provider members resolve; a type reference
# without a call never enters inspect_call.
CRYPTO_HASH_MODULE = "cryptography.hazmat.primitives.hashes"
CRYPTO_HASH_CONSTRUCTORS = {
    CRYPTO_HASH_MODULE + ".MD5": "MD5",
    CRYPTO_HASH_MODULE + ".SHA1": "SHA-1",
    CRYPTO_HASH_MODULE + ".SHA224": "SHA-224",
    CRYPTO_HASH_MODULE + ".SHA256": "SHA-256",
    CRYPTO_HASH_MODULE + ".SHA512": "SHA-512",
    CRYPTO_HASH_MODULE + ".SHA3_224": "SHA3-224",
}
CRYPTOGRAPHY_MODULES.add(CRYPTO_HASH_MODULE)
MODULE_ATTRIBUTES["cryptography.hazmat.primitives"].add("hashes")
MODULE_ATTRIBUTES[CRYPTO_HASH_MODULE] = {name.rsplit(".", 1)[1] for name in CRYPTO_HASH_CONSTRUCTORS}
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

AES_CIPHER = "cryptography.hazmat.primitives.ciphers"
AES_HIGH = AES_CIPHER + ".aead.AESGCM"
AES_ALGORITHM = AES_CIPHER + ".algorithms.AES"
AES_PY = ("Crypto.Cipher.AES", "Cryptodome.Cipher.AES")
AES_MODES = ("ECB", "CBC", "CTR", "GCM")
CRYPTOGRAPHY_MODULES.update((AES_CIPHER + ".algorithms", AES_CIPHER + ".modes"))
MODULE_ATTRIBUTES[AES_CIPHER].update(("Cipher", "algorithms", "modes"))
MODULE_ATTRIBUTES[AES_CIPHER + ".algorithms"] = {"AES"}
MODULE_ATTRIBUTES[AES_CIPHER + ".modes"] = set(AES_MODES)
for _py_aes in AES_PY:
    MODULE_ATTRIBUTES[_py_aes].update("MODE_" + mode for mode in AES_MODES)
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

# Provider-bound ChaCha methods are operations, not standalone text matches.
# Use a distinct receiver token so local overrides/escapes invalidate aliases.
_CHACHA_AEAD = "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305"
for _method, _role in (("encrypt", "encryption"), ("decrypt", "decryption"),
                       ("encrypt_into", "encryption"), ("decrypt_into", "decryption")):
    PROVIDER_METHODS[_CHACHA_AEAD + "." + _method] = ("ChaCha20-Poly1305", _role)
PROVIDER_FACTORIES[_CHACHA_AEAD] = _CHACHA_AEAD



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


JWT_UNKNOWN = object()
JWT_MAX_PROPERTIES = 64
JWT_MAX_DEPTH = 6


class JWTMapping:
    """Bounded local dictionary state; entries never go on the wire."""
    def __init__(self, entries=None, incomplete=False):
        self.entries = {} if entries is None else entries
        self.incomplete = incomplete
        self.tainted = False


def jwt_configuration(node, encoding, literal):
    """Bind explicit call-site settings, never provider defaults or user strings."""
    unknown = JWT_UNKNOWN
    positional = ("payload", "key", "algorithm", "headers") if encoding else ("jwt", "key", "algorithms", "options")
    args = {}
    ambiguous = (len(node.args) + len(node.keywords) > JWT_MAX_PROPERTIES
                 or any(isinstance(arg, ast.Starred) for arg in node.args)
                 or len(node.args) > len(positional))
    if not ambiguous:
        for name, arg in zip(positional, node.args):
            args[name] = arg if name in ("payload", "jwt", "key") else literal(arg)
        for kw in node.keywords:
            supplied = kw.value if kw.arg in ("payload", "jwt", "key") else literal(kw.value)
            if kw.arg is not None:
                entries = {kw.arg: supplied}
            elif isinstance(supplied, JWTMapping) and not supplied.tainted and not supplied.incomplete:
                entries = supplied.entries
            else:
                ambiguous = True
                break
            if len(args) + len(entries) > JWT_MAX_PROPERTIES or any(name in args for name in entries):
                ambiguous = True
                break
            args.update(entries)

    ambiguous |= positional[0] not in args or (encoding and "key" not in args)

    def argument(name):
        return unknown if ambiguous else args.get(name)

    def setting(mapping, name):
        if mapping is None or (isinstance(mapping, ast.Constant) and mapping.value is None):
            return None
        if not isinstance(mapping, JWTMapping) or mapping.tainted:
            return unknown
        return mapping.entries.get(name, unknown if mapping.incomplete else None)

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

    algorithm = argument("algorithm" if encoding else "algorithms")
    if encoding:
        header = setting(argument("headers"), "alg")
        if header is not None:
            algorithm = header
    status, algorithms = names(algorithm, JWT_ALGORITHMS, encoding)
    warnings = []
    if "none" in algorithms:
        warnings.append("unsigned-algorithm-selected")
    result = dict(algorithmSelection=status, algorithms=algorithms, warnings=warnings)
    if encoding:
        return result

    options = argument("options")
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
        targets[name] = ("omitted" if target is None else "unknown" if target is unknown else
                         "null" if isinstance(target, ast.Constant) and target.value is None else "supplied")
    result.update(verifySignature=signature, claimChecks=checks, requiredClaims=required,
                  requiredClaimsStatus=required_status, claimArguments=targets,
                  strictAudience=flag(setting(options, "strict_aud")))
    return result


def external_provider(module, project=None):
    if module not in CRYPTOGRAPHY_MODULES and module not in ("hashlib", "hmac", "importlib", "builtins", "functools", "dataclasses", "asyncio"):
        return False
    root = module.split(".")[0]
    return not (project and any(name == root or name.startswith(root + ".") for name in project.index))


def class_reference(classes, key):
    if key == OBJECT_KEY:
        return dict(path="", line=0, name="builtins.object", builtin=True)
    spec = classes[key]
    return dict(path=spec["path"], line=spec["line"], name=spec["name"], builtin=False)


def value(kind, data, trace):
    unique = []
    for step in trace:
        if step not in unique:
            unique.append(step)
    bounded = unique if len(unique) <= 8 else unique[:1] + unique[-7:]
    return {"kind": kind, "value": data, "trace": bounded}


def identity(binding):
    return None if binding is None else (binding["kind"], binding["value"])


def static_sequence_index(index):
    sign=1
    if isinstance(index,ast.UnaryOp) and isinstance(index.op,(ast.UAdd,ast.USub)):
        sign=-1 if isinstance(index.op,ast.USub) else 1
        index=index.operand
    return sign*index.value if isinstance(index,ast.Constant) and type(index.value) is int else None


def names_written(node):
    # Comprehension iteration variables are local to their implicit
    # scope; attribute/subscript stores and walrus stores can still
    # affect the enclosing scope and must stay in the write set.
    comp_targets = {item for clause in ast.walk(node) if isinstance(clause, ast.comprehension)
                    for item in ast.walk(clause.target)
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Store)}
    names = {child.id for child in ast.walk(node)
             if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del))
             and child not in comp_targets}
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


def nacl_argument(node, name, index=0):
    matches = [kw.value for kw in node.keywords if kw.arg == name]
    if len(node.args) > index and not any(isinstance(arg, ast.Starred) for arg in node.args[:index + 1]):
        matches.append(node.args[index])
    return matches[0] if len(matches) == 1 else None


def key_warnings(source):
    if source == "literal":
        return ["hardcoded-key"]
    if source in ("non-crypto-random", "deterministic"):
        return ["review-key-generator"]
    return []


def aes_members(state):
    stage = state["stage"]
    mode = state["mode"]
    direction = state["direction"]
    if stage == "high":
        return {"encrypt", "decrypt", "encrypt_into", "decrypt_into"}
    if stage == "cipher":
        return {"encryptor", "decryptor"}
    if stage == "stream":
        members = {"update", "update_into", "finalize"}
        if mode == "GCM":
            members.add("authenticate_additional_data")
            members.add("tag" if direction == "encrypt" else "finalize_with_tag")
        return members
    if stage == "py":
        if mode == "GCM":
            return {"encrypt", "decrypt", "encrypt_and_digest", "decrypt_and_verify", "digest", "verify", "update", "nonce"}
        if mode in ("ECB", "CBC", "CTR"):
            return {"encrypt", "decrypt"} | ({"iv"} if mode == "CBC" else {"nonce"} if mode == "CTR" else set())
    return set()


def aes_arg(node, names, index=None):
    if isinstance(names, str):
        names = (names,)
    if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
        return None, "unknown"
    values = [kw.value for kw in node.keywords if kw.arg in names]
    if index is not None and len(node.args) > index:
        values.append(node.args[index])
    if len(values) == 1:
        return values[0], "supplied"
    return None, "unknown" if values else "omitted"


def aes_arg_usable(item):
    expr, status = item
    return status == "supplied" and not (isinstance(expr,ast.Constant) and expr.value is None)


def aes_managed_omission(node, keywords):
    # Reflect the definite API's omission path, never actual RNG success.
    # Unexpected/duplicate options or extra positional values are opaque.
    names = [kw.arg for kw in node.keywords]
    return (len(node.args) <= 2 and not any(isinstance(arg, ast.Starred) for arg in node.args)
            and len(names) == len(set(names)) and all(name in keywords for name in names))


def aes_info(provider, mode, stage, direction="unknown"):
    return dict(provider=provider,mode=mode,stage=stage,direction=direction,fields={},identities={},argument_sites={})


def aes_call_shape(node, positional, keywords=()):
    if len(node.args) > len(positional) or any(isinstance(arg,ast.Starred) for arg in node.args):
        return False
    named = [kw.arg for kw in node.keywords]
    return len(named) == len(set(named)) and all(name in positional[len(node.args):] or name in keywords
                                               for name in named)


def aes_payload_shape(node, stage, name):
    # Reuse review needs a plausible invocation with a supplied payload.
    # Keep call-site inventory for omitted, malformed or opaque arguments.
    allowed = {
        ("high","encrypt"): ("nonce","data","associated_data"),
        ("py","encrypt"): ("plaintext","output"),
        ("py","encrypt_and_digest"): ("plaintext","output"),
        ("stream","update"): ("data",),
        ("stream","update_into"): ("data","buf"),
    }.get((stage,name))
    if not allowed or not aes_call_shape(node,allowed):
        return False
    if stage == "high":
        return (aes_arg_usable(aes_arg(node,"nonce",0)) and aes_arg_usable(aes_arg(node,"data",1))
                and aes_arg(node,"associated_data",2)[1] == "supplied")
    if name == "update_into" and not aes_arg_usable(aes_arg(node,"buf",1)):
        return False
    return aes_arg_usable(aes_arg(node,allowed[0],0))


def aes_order_use(frame, statement, reaches):
    # A bounded syntactic handoff, not proof of release. Direct return
    # or a named consumer (or write/send) is distinguishable from local
    # storage/conversion; unsupported aliases stay unknown.
    if isinstance(statement,ast.Return) and reaches(statement.value):
        return statement,False
    root = getattr(statement,"value",None)
    if not isinstance(root,ast.Call):
        return None,False
    passing = any(reaches(item) for item in root.args) or any(reaches(kw.value) for kw in root.keywords)
    if not passing:
        return None,False
    if (root in frame["escapes"] or root in frame["transforms"] or any(isinstance(item,ast.Starred) for item in root.args)
            or any(kw.arg is None for kw in root.keywords)):
        return None,True
    if not (isinstance(root.func,ast.Name) or isinstance(root.func,ast.Attribute) and
            isinstance(root.func.value,ast.Name) and root.func.attr in ("write","send","sendall")):
        return None,True
    return root,False


def closed_callable_symbol(path):
    return (path in CRYPTO_APIS or path in CRYPTO_HASH_CONSTRUCTORS or path in PROVIDER_FACTORIES
            or path in BYTE_GENERATORS or path in ("hmac.new", "hmac.digest") or
            path.startswith("hashlib.") and path.split(".",1)[1] in MODULE_ATTRIBUTES["hashlib"])


def kdf_entry_value(binding, extra):
    if binding is None:
        return None
    trace = binding["trace"] + extra
    markers = {step["kind"]: step for step in trace if step["kind"] in ("kdf-dictionary-constant", "kdf-factory-return")}
    trace = [step for step in trace if step["kind"] not in markers] + list(markers.values())
    return value(binding["kind"], binding["value"], trace)


def lexical_condition(node, depth=0):
    # Unknown conditions may choose a branch, but only side-effect-free
    # lexical tests can establish a reusable common binding. Calls,
    # property reads and subscripts can expose mutable provider objects.
    if depth > 12:
        return False
    if isinstance(node, (ast.Name, ast.Constant)):
        return True
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return lexical_condition(node.operand, depth+1)
    if isinstance(node, ast.BoolOp) and len(node.values) <= 64:
        return all(lexical_condition(part, depth+1) for part in node.values)
    return False


class SourceSites:
    """Per-module source coordinates and provenance, independent of flow state."""
    def __init__(self, lines, filename):
        self.lines = lines
        self.filename = filename

    def coordinate(self, node, end=False):
        line = node.end_lineno if end else node.lineno
        byte = node.end_col_offset if end else node.col_offset
        physical = self.lines[line - 1]
        bom = line == 1 and physical.startswith("\ufeff")
        if bom:
            physical = physical[1:]
        prefix = physical.encode("utf-8")[:byte].decode("utf-8")
        return {"line": line, "column": len(prefix.encode("utf-16-le")) // 2 + int(bom) + 1}

    def evidence(self, node, kind, origin=None):
        item = {"line": node.lineno, "kind": kind}
        if origin or self.filename:
            item["path"] = self.filename if origin is None else origin
        return item


class StaticSyntax:
    """No target evaluation: bounded built-in literal and pattern decisions."""
    def __init__(self):
        self.unknown = object()

    def static_literal(self, node):
        if isinstance(node, ast.Constant) and type(node.value) in (
                type(None), type(Ellipsis), bool, int, float, complex, str, bytes):
            return node.value
        if (isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub))
                and isinstance(node.operand, ast.Constant) and type(node.operand.value) in (int, float, complex)):
            return -node.operand.value if isinstance(node.op, ast.USub) else node.operand.value
        return self.unknown

    def constant_truth(self, test, depth=0):
        # Built-in AST literals only: no source-controlled truth, comparison,
        # overloaded operators, calls, or execution.
        if depth > 12:
            return None
        literal = self.static_literal(test)
        if literal is not self.unknown:
            return bool(literal)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            inner = self.constant_truth(test.operand, depth+1)
            return None if inner is None else not inner
        if isinstance(test, ast.BoolOp) and len(test.values) <= 64:
            for part in test.values:
                truth = self.constant_truth(part, depth+1)
                if truth is None:
                    return None
                if isinstance(test.op, ast.And) and not truth or isinstance(test.op, ast.Or) and truth:
                    return truth
            return truth
        if isinstance(test, ast.IfExp):
            truth = self.constant_truth(test.test, depth+1)
            return None if truth is None else self.constant_truth(test.body if truth else test.orelse, depth+1)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            left, right = self.static_literal(test.left), self.static_literal(test.comparators[0])
            if left is self.unknown or right is self.unknown:
                return None
            op = test.ops[0]
            if isinstance(op, (ast.Eq, ast.NotEq)):
                equal = left == right
                return equal if isinstance(op, ast.Eq) else not equal
            if (isinstance(op, (ast.Is, ast.IsNot)) and
                    all(type(x) in (type(None), type(Ellipsis), bool) for x in (left, right))):
                same = left is right
                return same if isinstance(op, ast.Is) else not same
        return None

    def match_pattern(self, pattern, subject, depth=0):
        """Bounded scalar pattern/capture proof; None means no trusted dispatch."""
        if depth > 8:
            return None
        if isinstance(pattern, ast.MatchAs):
            decision = (True, ()) if pattern.pattern is None else self.match_pattern(pattern.pattern, subject, depth+1)
            if decision is None:
                return None
            matched, names = decision
            return matched, names + ((pattern.name,) if matched and pattern.name is not None else ())
        if isinstance(pattern, ast.MatchOr) and len(pattern.patterns) <= 16:
            for alternative in pattern.patterns:
                decision = self.match_pattern(alternative, subject, depth+1)
                if decision is None or decision[1]:
                    return None
                if decision[0]:
                    return True, ()
            return False, ()
        if subject is self.unknown:
            return None
        if isinstance(pattern, ast.MatchSingleton):
            return subject is pattern.value, ()
        if isinstance(pattern, ast.MatchValue):
            other = self.static_literal(pattern.value)
            if other is not self.unknown:
                return subject == other, ()
        return None

    def reaches_back_edge(self, statements):
        """One-way proof: only return False when this body cannot run twice."""
        budget = 128

        def effects(section):
            nonlocal budget
            for statement in section:
                budget -= 1
                if budget < 0:
                    return True, True
                if isinstance(statement, ast.Continue):
                    return False, True
                if isinstance(statement, (ast.Break, ast.Return, ast.Raise)):
                    return False, False
                if isinstance(statement, ast.If):
                    truth = self.constant_truth(statement.test)
                    left_falls, left_repeats = effects(statement.body) if truth is not False else (False, False)
                    right_falls, right_repeats = effects(statement.orelse) if truth is not True else (False, False)
                    if left_repeats or right_repeats:
                        return True, True
                    if not left_falls and not right_falls:
                        return False, False
                elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                    # A transfer in an inner loop's else targets the outer
                    # loop; transfers in its body belong to the inner loop.
                    if effects(statement.orelse)[1]:
                        return True, True
                elif isinstance(statement, (ast.With, ast.AsyncWith, ast.Try, getattr(ast, "TryStar", ast.Try), ast.Match)):
                    # These compounds can transform transfers. Do not use
                    # them to certify single-iteration entry bindings.
                    return True, True
            return True, False

        falls, repeats = effects(statements)
        return falls or repeats



class LexicalAuthority:
    """Own module-local lexical proof caches; never owns project or flow bindings."""
    def __init__(self, parents, digest_subscript_names, integer_writes, project, runtime):
        self.parents = parents
        self.digest_subscript_names = digest_subscript_names
        self.integer_writes = integer_writes
        self.project = project
        self.runtime = runtime
        self.digest_name_index = None
        self.digest_assignment_cache = {}
        self.sequence_authority_cache = {}
        self.sequence_candidate_names = {ref.value.id for ref in parents if isinstance(ref,ast.Subscript)
                                         and isinstance(ref.value,ast.Name) and isinstance(ref.ctx,ast.Load)}
        self.namespace_authority_cache = {}

    def charged_iterator_step(self):
        self.runtime["steps"] += 1
        if self.runtime["steps"] > 20000:
            self.runtime["limitReached"] = True
            return False
        return True

    def digest_lexical_owner(self, node):
        scope_types = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                       ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
        current = node
        while current is not None and not isinstance(current, scope_types):
            current = self.parents.get(current)
        return current

    def digest_dictionary_allowed(self, display):
        # This is intentionally separate from KDF dictionary authority. Only
        # direct construction plus nonescaping constant-key reads can provide
        # a digest selector. The actual environment still proves dominance.
        if display in self.digest_assignment_cache:
            return self.digest_assignment_cache[display]
        self.digest_assignment_cache[display] = False
        parent = self.parents.get(display)
        if isinstance(parent, ast.Subscript) and parent.value is display and isinstance(parent.ctx, ast.Load):
            if isinstance(parent.slice, ast.Constant) and type(parent.slice.value) is str:
                self.digest_assignment_cache[display] = True
                return True
            return False
        if (not isinstance(parent, ast.Assign) or parent.value is not display or len(parent.targets) != 1
                or not isinstance(parent.targets[0], ast.Name)):
            return False
        target = parent.targets[0]
        name = target.id
        if name not in self.digest_subscript_names or self.integer_writes.get(name) != 1:
            return False
        if self.digest_name_index is None:
            refs = {key: [] for key in self.digest_subscript_names}
            shadowed = set()
            hazard = False
            namespace_hazards = {"globals", "locals", "vars", "exec", "eval", "__import__", "__dict__",
                                 "__globals__", "__builtins__", "modules", "import_module"}
            for item in self.parents:
                if isinstance(item, ast.Name):
                    if item.id in refs:
                        refs[item.id].append(item)
                    hazard |= item.id in namespace_hazards
                elif isinstance(item, ast.Attribute):
                    hazard |= item.attr in namespace_hazards
                elif isinstance(item, ast.Constant) and type(item.value) is str:
                    hazard |= item.value in namespace_hazards
                elif isinstance(item, (ast.Import, ast.ImportFrom)):
                    for alias in item.names:
                        shadowed.add(alias.asname or alias.name.split(".")[0])
                        hazard |= alias.name in namespace_hazards or alias.name == "*"
                elif isinstance(item, ast.arg):
                    shadowed.add(item.arg)
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                                       ast.MatchAs, ast.MatchStar)):
                    shadowed.add(item.name)
                elif isinstance(item, ast.MatchMapping):
                    shadowed.add(item.rest)
                elif isinstance(item, (ast.Global, ast.Nonlocal)):
                    shadowed.update(item.names)
                elif type(item).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple"):
                    shadowed.add(item.name)
            self.digest_name_index = refs, shadowed, hazard
        refs, shadowed, hazard = self.digest_name_index
        if hazard or name in shadowed:
            return False
        owner = self.digest_lexical_owner(parent)
        if not isinstance(owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            return False
        # Module-scope dictionaries may be exported and changed elsewhere in
        # a multi-source graph. Only function-local/ephemeral displays have
        # the closed per-file authority proved above.
        if self.project and (self.project.invalidated or isinstance(owner, ast.Module) and len(self.project.sources) != 1):
            return False
        for ref in refs[name]:
            if ref is target:
                continue
            use = self.parents.get(ref)
            if not (isinstance(ref.ctx, ast.Load) and isinstance(use, ast.Subscript) and use.value is ref
                    and isinstance(use.ctx, ast.Load) and isinstance(use.slice, ast.Constant)
                    and type(use.slice.value) is str and self.digest_lexical_owner(ref) is owner):
                return False
        self.digest_assignment_cache[display] = True
        return True

    def literal_sequence_allowed(self, display):
        # Direct list displays or one lexical assignment with only bounded
        # constant-index reads. Never generalize a mutable escaped list.
        if not isinstance(display,(ast.List,ast.Tuple)) or not (0<len(display.elts)<=32) or not all(
                isinstance(v,ast.Constant) and type(v.value) is str and len(v.value)<=128 for v in display.elts):
            return False
        if display in self.sequence_authority_cache:return self.sequence_authority_cache[display]
        self.sequence_authority_cache[display]=False
        use=self.parents.get(display)
        if isinstance(use,ast.Subscript) and use.value is display and isinstance(use.ctx,ast.Load):
            return static_sequence_index(use.slice) is not None
        if not (isinstance(use,ast.Assign) and use.value is display and len(use.targets)==1 and isinstance(use.targets[0],ast.Name)):
            return False
        dest=use.targets[0];name=dest.id;owner=self.digest_lexical_owner(use)
        if (name not in self.sequence_candidate_names or self.integer_writes.get(name)!=1 or len(self.parents)>12000
                or not isinstance(owner,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef))
                or self.project and (self.project.invalidated or isinstance(owner,ast.Module) and len(self.project.sources)!=1)):
            return False
        hazards={"globals","locals","vars","exec","eval","__import__","__dict__","__globals__","__builtins__","modules","import_module"}
        for ref in self.parents:
            if not self.charged_iterator_step():return False
            if (isinstance(ref,ast.Name) and ref.id in hazards or isinstance(ref,ast.Attribute) and ref.attr in hazards
                    or isinstance(ref,ast.Constant) and type(ref.value) is str and ref.value in hazards):
                return False
            if isinstance(ref,ast.Name) and ref.id==name and ref is not dest:
                read=self.parents.get(ref)
                if (not isinstance(ref.ctx,ast.Load) or not isinstance(read,ast.Subscript) or read.value is not ref
                        or not isinstance(read.ctx,ast.Load) or static_sequence_index(read.slice) is None
                        or self.digest_lexical_owner(ref) is not owner):
                    return False
            elif isinstance(ref,(ast.Import,ast.ImportFrom)) and any(a.name=="*" or (a.asname or a.name.split(".")[0])==name for a in ref.names):
                return False
            elif isinstance(ref,ast.arg) and ref.arg==name or isinstance(ref,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.ExceptHandler,ast.MatchAs,ast.MatchStar)) and ref.name==name:
                return False
            elif isinstance(ref,ast.MatchMapping) and ref.rest==name or isinstance(ref,(ast.Global,ast.Nonlocal)) and name in ref.names:
                return False
        self.sequence_authority_cache[display]=True
        return True

    def closed_stdlib_namespace(self, root):
        if root not in self.namespace_authority_cache:
            self.namespace_authority_cache[root]=self.compute_stdlib_namespace_authority(root)
        return self.namespace_authority_cache[root]

    def compute_stdlib_namespace_authority(self, root):
        # The fresh lanes admit only a canonical, nonescaping imported
        # namespace; direct members may be captured as aliases by the normal
        # value flow, but module object mutation or reflection denies proof.
        names, members = set(), set()
        for n in self.parents:
            if isinstance(n, ast.Import):
                names.update(a.asname or root for a in n.names if a.name == root)
            elif isinstance(n, ast.ImportFrom) and n.level==0 and n.module==root:
                members.update(a.asname or a.name for a in n.names if a.name in MODULE_ATTRIBUTES[root])
        if len(self.parents) > 12000:
            return False
        for n in self.parents:
            if isinstance(n, ast.Name) and n.id in names:
                access = self.parents.get(n)
                if (not isinstance(n.ctx, ast.Load) or not isinstance(access, ast.Attribute)
                        or access.value is not n or access.attr not in MODULE_ATTRIBUTES[root]
                        or not isinstance(access.ctx, ast.Load)):
                    return False
            if isinstance(n,ast.Name) and n.id in members:
                use=self.parents.get(n)
                if (not isinstance(n.ctx,ast.Load) or
                        not ((isinstance(use,ast.Call) and use.func is n) or
                             root=="dataclasses" and isinstance(use,ast.ClassDef) and n in use.decorator_list)):
                    return False
            if isinstance(n, ast.Name) and n.id in ("globals", "locals", "vars", "exec", "eval", "__import__"):
                return False
            if isinstance(n, ast.Attribute) and n.attr in ("__dict__", "__getattribute__", "__setattr__"):
                return False
        return True


class BindingJoins:
    """Borrow shared iterator facts, report lost bindings, mutate only destination env."""
    def __init__(self, iterator_facts, provider_roots, skip):
        self.iterator_facts = iterator_facts
        self.provider_roots = provider_roots
        self.skip = skip

    def binding_scope(self, binding):
        if binding is None:
            return 0
        kind = binding["kind"]
        if kind == "provider-iterator":
            return self.iterator_facts[binding["value"]]["scope"]
        if kind in ("provider-instance", "provider-method") or (
                kind == "symbol" and binding["value"].split(".")[0] in self.provider_roots):
            return 2
        # A generic helper or source module may wrap a supported operation, but
        # losing its binding does not establish loss of a known provider.
        return int(kind in ("symbol", "module", "function", "class", "instance", "bound-method", "super", "closure", "closure-template"))

    def note_lost_iterator_binding(self, binding):
        if any(step["kind"] == "bounded-iterator-target" for step in binding["trace"]):
            self.skip("control-flow-iterator-target")

    def note_join(self, scope, provider_reason="control-flow-binding-join"):
        if scope:
            self.skip(provider_reason if scope == 2 else "control-flow-unresolved-binding")

    def join_continuing(self, env, paths):
        # Compare at most the two branches of this construct, never enumerate paths.
        joined = dict(paths[0])
        lost_scope = 0
        for path in paths[1:]:
            for name in joined.keys() | path.keys():
                first, other = joined.get(name), path.get(name)
                if first is other:
                    continue
                if identity(first) != identity(other):
                    lost_scope = max(lost_scope, self.binding_scope(first), self.binding_scope(other))
                    joined.pop(name, None)
                elif first and other:
                    joined[name] = value(first["kind"], first["value"], first["trace"] + other["trace"])
        self.note_join(lost_scope)
        env.clear()
        env.update(joined)

    def without_writes(self, env, names, provider_reason="control-flow-binding-join"):
        copy = {name: item for name, item in env.items() if name not in names}
        self.note_join(max((self.binding_scope(env.get(name)) for name in names), default=0), provider_reason)
        return copy

    def merge_exits(self, destination, source):
        for kind, result in source.items():
            if kind not in destination:
                destination[kind] = result
            elif kind in ("break", "continue"):
                # Keep a single conservative binding state for each abrupt
                # loop exit, not a list of every path.
                joined = {}
                self.join_continuing(joined, [destination[kind], result])
                destination[kind] = joined
            elif kind == "return":
                earlier = destination[kind]
                if earlier is result:
                    continue
                if earlier and result and identity(earlier) == identity(result):
                    destination[kind] = value(earlier["kind"], earlier["value"], earlier["trace"] + result["trace"])
                else:
                    self.note_join(max(self.binding_scope(earlier), self.binding_scope(result)))
                    destination[kind] = None


class FlowDiagnostics:
    """File-scoped reasons over a shared project counter map."""
    def __init__(self, runtime, skipped, filename):
        self.runtime = runtime
        self.skipped = skipped
        self.filename = filename

    def skip(self, reason):
        self.skipped[reason] = self.skipped.get(reason, 0) + 1
        if reason.startswith("control-flow-") or reason in ("aes-reuse-budget","aes-order-budget"):
            # Keep fixed coverage reasons scoped to the file in project mode.
            scoped = self.runtime.setdefault("controlFlowByFile", {}).setdefault(self.filename, {})
            scoped[reason] = scoped.get(reason, 0) + 1


class AesOrder:
    """Bounded per-module ordering analysis over borrowed AST nodes and result rows."""
    def __init__(self, parents, sites, skip):
        self.parents = parents
        self.sites = sites
        self.skip = skip
        self.frames = []
        self.steps = 0

    def enter(self):
        frame = dict(statements=[],current=None,outputs=[],checks={},checked=set(),opaque={},escapes=set(),
                     transforms=set(),window_lost=False)
        self.frames.append(frame)
        return frame

    def leave(self):
        self.frames.pop()

    def aes_order_record(self, node, state, name, role, identity, auth, row):
        if not self.frames or state["mode"] != "GCM" or state["direction"] != "decrypt":
            return
        frame = self.frames[-1]
        statement = frame["current"]
        stage = state["stage"]
        combined = (stage == "high" and name == "decrypt") or (stage == "py" and name == "decrypt_and_verify")
        if role == "decrypt" or role == "update":
            row["aes"]["authenticationOrder"] = "unknown"
            if stage == "stream":
                usable = name == "update" and aes_call_shape(node,("data",)) and aes_arg_usable(aes_arg(node,"data",0))
            elif stage == "high":
                usable = (aes_call_shape(node,("nonce","data","associated_data")) and
                          aes_arg_usable(aes_arg(node,"nonce",0)) and aes_arg_usable(aes_arg(node,"data",1)) and
                          aes_arg(node,"associated_data",2)[1] == "supplied")
            else:
                allowed = ("ciphertext","received_mac_tag","output") if combined else ("ciphertext","output")
                usable = (aes_call_shape(node,allowed) and aes_arg_usable(aes_arg(node,"ciphertext",0)) and
                          not aes_arg_usable(aes_arg(node,"output",len(allowed)-1)))
            if usable and (not combined or auth == "verify-attempt") and identity not in frame["checked"]:
                frame["outputs"].append((len(frame["statements"])-1,node,identity,combined,row))
        elif auth == "verify-attempt" and (
                (name == "finalize" and aes_call_shape(node,())) or
                (name == "finalize_with_tag" and aes_call_shape(node,("tag",))) or
                (name == "verify" and aes_call_shape(node,("received_mac_tag",)))):
            # Only an unwrapped, standalone check is ordered with a later use.
            if isinstance(statement,ast.Expr) and statement.value is node:
                frame["checks"].setdefault(statement,[]).append((identity,node))
                frame["checked"].add(identity)
            else:
                frame["opaque"].setdefault(statement,set()).add(identity)
        elif name in ("verify","finalize_with_tag","finalize") and (
                any(isinstance(arg,ast.Starred) for arg in node.args) or any(kw.arg is None for kw in node.keywords)):
            # A dynamic check is neither proof of a check nor proof of no check.
            frame["opaque"].setdefault(statement,set()).add(identity)

    def aes_order_notes(self, row, use=None, check=None):
        steps = [dict(path=self.sites.filename,kind=kind,**self.sites.coordinate(site)) for kind,site in
                 (("aes-output-use",use),("aes-tag-check",check)) if site is not None and self.sites.filename]
        if not steps:
            return
        trace = row["evidence"]
        room = 8 - len(steps)
        if len(trace) > room:
            mandatory = [item for item in trace if item["kind"].startswith("aes-") and item["kind"].endswith("-argument")
                         or item["kind"] == "call"]
            spare = room - len(mandatory)
            extras = [item for item in trace if item not in mandatory][:max(0,spare)]
            trace = [item for item in trace if item in mandatory or item in extras][-room:]
        row["evidence"] = trace + steps

    def aes_order_finish(self, frame):
        if not frame["outputs"]:
            return
        statements = frame["statements"]
        barriers = (ast.If,ast.For,ast.AsyncFor,ast.While,ast.Try,getattr(ast,"TryStar",ast.Try),ast.With,
                    ast.AsyncWith,ast.Match,ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Assert)
        for offset,origin,receiver,combined,row in frame["outputs"]:
            initial = statements[offset]
            outer = self.parents.get(initial)
            while outer is not None and not isinstance(outer,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Module)):
                if isinstance(outer,(ast.Try,getattr(ast,"TryStar",ast.Try),ast.ExceptHandler,ast.With,ast.AsyncWith)):
                    break
                outer = self.parents.get(outer)
            if outer is not None and not isinstance(outer,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Module)):
                continue
            direct = lambda expr: expr is origin
            use,ambiguous = aes_order_use(frame,initial,direct)
            check = origin if combined else None
            later = check
            order = ("after-check-attempt" if check is not None else "before-check") if use is not None else None
            tracked = set()
            if not use and not ambiguous and isinstance(initial,(ast.Assign,ast.AnnAssign)) and direct(initial.value):
                targets = initial.targets if isinstance(initial,ast.Assign) else [initial.target]
                if all(isinstance(target,ast.Name) for target in targets):
                    tracked.update(target.id for target in targets)
            if order is None and not tracked:
                continue
            if isinstance(initial,(ast.Return,ast.Raise)) or check is not None and order is not None:
                row["aes"]["authenticationOrder"] = order
                self.aes_order_notes(row,use,check)
                continue
            count = 0
            for statement in statements[offset+1:offset+33]:
                count += 1
                self.steps += 1
                if self.steps > 4096:
                    if self.steps == 4097:
                        self.skip("aes-order-budget")
                    ambiguous = True
                    break
                matched = next((site for owner,site in frame["checks"].get(statement,()) if owner is receiver),None)
                if matched is not None:
                    later = matched
                    if order is not None:
                        break
                    continue
                if isinstance(statement,barriers) or receiver in frame["opaque"].get(statement,()):
                    ambiguous = True
                    break
                if order is not None:
                    continue
                reaches = lambda expr: isinstance(expr,ast.Name) and expr.id in tracked
                use,ambiguous = aes_order_use(frame,statement,reaches)
                if use is not None:
                    check = later
                    order = "after-check-attempt" if check is not None else "before-check"
                    if order == "after-check-attempt" or isinstance(statement,ast.Return):
                        break
                    continue
                if ambiguous:
                    break
                if isinstance(statement,(ast.Assign,ast.AnnAssign)) and reaches(statement.value):
                    targets = statement.targets if isinstance(statement,ast.Assign) else [statement.target]
                    if all(isinstance(target,ast.Name) for target in targets) and len(tracked) + len(targets) <= 16:
                        tracked.update(target.id for target in targets)
                        continue
                # Any unmodeled read or complex statement is an ordering barrier.
                # Only a small bounded AST visit is permitted per step.
                for i,part in enumerate(ast.walk(statement)):
                    if i >= 64 or isinstance(part,ast.Name) and isinstance(part.ctx,ast.Load) and part.id in tracked:
                        ambiguous = True
                        break
                if ambiguous or isinstance(statement,(ast.Return,ast.Raise,ast.Break,ast.Continue)):
                    break
                tracked.difference_update(names_written(statement))
                if not tracked:
                    break
            else:
                if offset+1+count < len(statements):
                    if not frame["window_lost"]:
                        self.skip("aes-order-budget")
                        frame["window_lost"] = True
                    ambiguous = True
            if order is not None:
                row["aes"]["authenticationOrder"] = order
                self.aes_order_notes(row,use,check or later)
            elif tracked and not ambiguous:
                row["aes"]["authenticationOrder"] = "buffered"



def provider_member(base, node, runtime, aes_states, skip):
    """Resolve supported receiver members against shared invalidation and AES state."""
    provider, identity = base["value"]
    if identity in runtime.get("invalidProviders", ()):
        state = aes_states.get(identity)
        if state and node.attr in aes_members(state):
            skip("control-flow-aes-state")
        return None
    if provider == "nacl.signing.SigningKey" and node.attr == "verify_key":
        return value("provider-instance", ("nacl.signing.VerifyKey", identity), base["trace"])
    method = provider + "." + node.attr
    state = aes_states.get(identity)
    if state and node.attr in aes_members(state):
        return value("provider-method", (method, identity), base["trace"])
    if (state and state["stage"] == "py" and state["mode"] in ("unknown","unsupported") and
            node.attr in ("encrypt","decrypt","encrypt_and_digest","decrypt_and_verify","update","digest","verify")):
        skip("control-flow-aes-state")
        return None
    if method in PROVIDER_METHODS:
        return value("provider-method", (method, identity), base["trace"])
    return None


def resolved_binary(node, left, right, evidence):
    """Combine already-resolved bounded scalars without touching the environment."""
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
    return None


class ImportedFunctionEscapes:
    """Lazy lexical escape index with original shared budget and invalidation timing."""
    def __init__(self, tree, parents, runtime, unsafe_factories):
        self.tree = tree
        self.parents = parents
        self.runtime = runtime
        self.unsafe_factories = unsafe_factories
        self.escaped_names = None

    def charge_lookup(self, node, found):
        if self.escaped_names is None:
            escaped = set()
            for ref in ast.walk(self.tree):
                self.runtime["steps"] += 1
                if self.runtime["steps"] > 20000:
                    self.runtime["limitReached"] = True
                    return False
                if isinstance(ref, ast.Name) and isinstance(ref.ctx, ast.Load):
                    parent = self.parents.get(ref)
                    if not isinstance(parent, ast.Call) or parent.func is not ref:
                        escaped.add(ref.id)
                        # Preserve an already-observed escape of the
                        # current binding even if a later node exhausts
                        # the budget before the index can be published.
                        if ref.id == node.id:
                            self.unsafe_factories.add(found["value"])
            self.escaped_names = escaped
        if node.id in self.escaped_names:
            self.unsafe_factories.add(found["value"])
        return True


def classify_kdf_options(node, env, algorithm, pycrypto, kdf_dictionary, kdf_resolve, evidence):
    """Bind only admitted KDF options, returning settings and ordered evidence."""
    api = {}
    kdf_trace = []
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
    return api, kdf_trace


def consumer_evidence(node, env, callee, parents, immediate_next, resolve, mutated_roots, evidence):
    """Source-only consumer proof; never asserts runtime purpose or verification."""
    consumer=[]
    outer=parents.get(node)
    if isinstance(outer,ast.Call) and isinstance(outer.func,(ast.Name,ast.Attribute)) and not outer.keywords:
        selected_outer=resolve(outer.func,env)
        owner=selected_outer["value"] if selected_outer and selected_outer["kind"]=="symbol" else ""
        if owner.split(".")[0] not in mutated_roots():
            if (callee=="hmac.digest" and owner=="hmac.compare_digest" and len(outer.args)==2 and
                    sum(a is node for a in outer.args)==1 and all(a is node or isinstance(a,(ast.Name,ast.Constant)) for a in outer.args)
                    and all(isinstance(a,(ast.Name,ast.Attribute,ast.Constant)) for a in node.args)
                    and not node.keywords):
                consumer.append(evidence(outer,"consumer-mac-comparison"))
            if (callee in ("hashlib.pbkdf2_hmac","hashlib.scrypt") and owner in (AES_HIGH,_CHACHA_AEAD)
                    and len(outer.args)==1 and outer.args[0] is node and
                    all(isinstance(a,(ast.Name,ast.Constant)) for a in node.args)
                    and all(kw.arg is not None and isinstance(kw.value,(ast.Name,ast.Constant)) for kw in node.keywords)):
                consumer.append(evidence(outer,"consumer-aead-key"))
    if not consumer and callee in ("hmac.digest", "hashlib.pbkdf2_hmac", "hashlib.scrypt"):
        # A one-shot MAC or KDF may be connected to the next source
        # consumer through a direct single-name store and at most one
        # name copy. No alias escape, deferred body, intervening call,
        # attribute store or branch is admitted. This proves only a
        # lexical consumer relationship; it does not establish successful
        # authentication, valid key length or actual invocation.
        statement = parents.get(node)
        if (isinstance(statement, ast.Assign) and statement.value is node and
                len(statement.targets) == 1 and isinstance(statement.targets[0], ast.Name) and
                all(isinstance(a, (ast.Name, ast.Constant)) for a in node.args) and
                all(kw.arg is not None and isinstance(kw.value, (ast.Name, ast.Constant)) for kw in node.keywords)):
            stored = statement.targets[0].id
            assigned = {stored}
            following = immediate_next.get(statement)
            if (isinstance(following, ast.Assign) and len(following.targets) == 1 and
                    isinstance(following.targets[0], ast.Name) and
                    isinstance(following.value, ast.Name) and following.value.id == stored):
                stored = following.targets[0].id
                assigned.add(stored)
                following = immediate_next.get(following)
            outer = following.value if isinstance(following, (ast.Expr, ast.Assign, ast.Return)) else None
            if isinstance(following, ast.Assign) and (len(following.targets) != 1 or not isinstance(following.targets[0], ast.Name)):
                outer = None
            # Reading the consumer expression must not select an alias
            # just overwritten by either of the modeled stores.
            root = outer.func if isinstance(outer, ast.Call) else None
            while isinstance(root, ast.Attribute):
                root = root.value
            if (isinstance(outer, ast.Call) and isinstance(root, ast.Name) and root.id not in assigned
                    and not outer.keywords and all(isinstance(a, (ast.Name, ast.Constant)) for a in outer.args)
                    and sum(isinstance(a, ast.Name) and a.id == stored for a in outer.args) == 1
                    and not any(isinstance(a, ast.Name) and a.id in assigned and a.id != stored for a in outer.args)):
                resolved = resolve(outer.func, env)
                owner = resolved["value"] if resolved and resolved["kind"] == "symbol" else ""
                # The one-shot MAC call was signature-checked before
                # algorithm identification. KDF calls must separately
                # satisfy the required positional/keyword grammar.
                pos = (("hash_name", "password", "salt", "iterations", "dklen") if callee == "hashlib.pbkdf2_hmac"
                       else ("password",))
                allowed = set(pos) if callee == "hashlib.pbkdf2_hmac" else {"password", "salt", "n", "r", "p", "maxmem", "dklen"}
                required = set(pos[:4]) if callee == "hashlib.pbkdf2_hmac" else {"password", "salt", "n", "r", "p"}
                keyword_names = [kw.arg for kw in node.keywords]
                supplied = set(pos[:len(node.args)])
                kdf_shape = (len(node.args) <= len(pos) and len(keyword_names) == len(set(keyword_names))
                             and not supplied.intersection(keyword_names) and
                             set(keyword_names) <= allowed and required <= supplied.union(keyword_names))
                if owner.split(".")[0] not in mutated_roots():
                    if callee == "hmac.digest" and owner == "hmac.compare_digest" and len(outer.args) == 2:
                        consumer.append(evidence(outer, "consumer-mac-comparison"))
                    elif callee != "hmac.digest" and kdf_shape and owner in (AES_HIGH, _CHACHA_AEAD) and len(outer.args) == 1:
                        consumer.append(evidence(outer, "consumer-aead-key"))
    return consumer


def call_display(node, callee, api, selected, syntax_text, coordinate):
    """Project the callable or explicit digest selector token, never payload text."""
    matched_text = ast.get_source_segment(syntax_text, node.func)
    display_span = None
    if callee in ("hashlib.new", "hashlib.file_digest", "hmac.new", "hmac.digest"):
        # Reuse text only at the explicit algorithm selector, not the
        # message, key, data or unrelated nested call. A computed
        # selector has no single lexical token to re-use.
        end = coordinate(selected, True)
        start = end
        if isinstance(selected, (ast.Name, ast.Constant)):
            start = coordinate(selected)
        elif isinstance(selected, ast.Attribute):
            selector_text = ast.get_source_segment(syntax_text, selected)
            if selector_text and selector_text.endswith(selected.attr):
                start = {"line": end["line"], "column": end["column"] - len(selected.attr.encode("utf-16-le")) // 2}
        display_span = {"start": start, "end": end}
    elif not api and (callee in CRYPTO_HASH_CONSTRUCTORS or
                    callee.startswith("hashlib.") and callee != "hashlib.new"):
        end = coordinate(node.func, True)
        start = end  # complex callable or normalized token: no text merge
        if isinstance(node.func, ast.Name):
            start = coordinate(node.func)
        elif isinstance(node.func, ast.Attribute) and matched_text and matched_text.endswith(node.func.attr):
            start = {"line": end["line"], "column": end["column"] - len(node.func.attr.encode("utf-16-le")) // 2}
        display_span = {"start": start, "end": end}
    return matched_text, display_span


class AesInputs:
    """Record key/IV/nonce/tag inputs on the owned configuration without raw source."""
    def __init__(self, sites, material, parents, aes_lengths):
        self.sites = sites
        self.material = material
        self.parents = parents
        self.aes_lengths = aes_lengths
        self.aes_parameter_cache = {}

    def aes_material(self, expr, env):
        source, identity = self.material(expr, env)
        if source == "unknown" and isinstance(expr, ast.Name) and env.get(expr.id) is None:
            scope = self.parents.get(expr)
            while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ListComp,
                                                                   ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.ClassDef)):
                scope = self.parents.get(scope)
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if scope not in self.aes_parameter_cache:
                    args = scope.args
                    parameters = {arg.arg for arg in args.posonlyargs + args.args + args.kwonlyargs}
                    written = set().union(*(names_written(node) for node in scope.body))
                    self.aes_parameter_cache[scope] = parameters - written
                if expr.id in self.aes_parameter_cache[scope]:
                    source = "caller-supplied"
        length = None
        if source == "literal" and identity:
            length = len(identity[1]) // 2
        elif identity is not None:
            length = self.aes_lengths.get(identity)
        return source, identity, length

    def aes_argument_site(self, state, aspect, item):
        expr, status = item
        state["argument_sites"].pop(aspect, None)
        if status == "supplied" and expr is not None and self.sites.filename:
            # Track the argument expression site, never its text or identifier.
            state["argument_sites"][aspect] = dict(path=self.sites.filename, kind="aes-" + aspect + "-argument",
                                                    **self.sites.coordinate(expr))

    def aes_input(self, state, aspect, item, env, provider_managed=False):
        self.aes_argument_site(state, aspect, item)
        expr, status = item
        source, identity, length = self.aes_material(expr, env)
        if provider_managed and status == "omitted":
            source = "provider-managed"
        state["fields"][aspect + "Source"] = source
        state["identities"][aspect] = identity
        if aspect != "key":
            state["fields"][aspect + "Argument"] = status
        if length is not None and aspect in ("key", "iv", "nonce"):
            state["fields"][aspect + "Bytes"] = length



def bind_invocation_arguments(function, node, arguments, keywords, defaults, skip):
    """Bind already-resolved arguments/defaults; preserve validation order."""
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
    return positional, supplied, captured, parameters


class JWTLexicalState:
    """One module analysis owns lexical JWT options, independent of flow joins.

    The project or isolated analysis owns the shared runtime limit bit. The
    lexical indexes are borrowed read-only; frames, the dedicated step
    counter and cached lexical hazards belong to this module analysis.
    Mapping values preserve object identity so aliases are tainted together.
    """
    def __init__(self, runtime, parents, dictionary_assignments, jwt_reads, integer_writes):
        self.runtime = runtime
        self.parents = parents
        self.dictionary_assignments = dictionary_assignments
        self.reads = jwt_reads
        self.integer_writes = integer_writes
        self.frames = []
        self.steps = 0
        self.lexical_hazards = {}

    def enter_frame(self, env):
        state = (env, {}, [None])
        self.frames.append(state)
        return state

    def leave_frame(self):
        self.frames.pop()

    def tick(self):
        self.steps += 1
        if self.steps <= 20000:
            return True
        self.runtime["limitReached"] = True
        return False

    def named_sequence(self, expr):
        # Recover only a single read of a literal string sequence in the same
        # straight-line block. Separate reads include mutations and escapes.
        decl = self.dictionary_assignments.get(expr.id)
        if (not decl or not isinstance(decl.value, (ast.List, ast.Tuple))
                or self.reads.get(expr.id) != 1 or self.integer_writes.get(expr.id) != 1
                or len(decl.value.elts) > 32
                or not all(isinstance(e, ast.Constant) and type(e.value) is str for e in decl.value.elts)):
            return expr
        owner = self.parents.get(decl)
        if not isinstance(owner, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            return expr
        stmt = expr
        while stmt in self.parents and not isinstance(stmt, ast.stmt):
            if not self.tick() or isinstance(stmt, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                return expr
            stmt = self.parents[stmt]
        if self.parents.get(stmt) is not owner or not isinstance(stmt, (ast.Assign, ast.Expr, ast.Return, ast.AnnAssign)):
            return expr
        seen = False
        for part in owner.body:
            if not self.tick():
                return expr
            if part is stmt:
                return decl.value if seen else expr
            if part is decl:
                seen = True
            elif seen:
                if not (isinstance(part, ast.Assign) and len(part.targets) == 1 and isinstance(part.targets[0], ast.Name)):
                    return expr
                for item in ast.walk(part.value):
                    if not self.tick() or not isinstance(item, (ast.Dict, ast.List, ast.Tuple, ast.Constant, ast.Load)):
                        return expr
        return expr

    def literal(self, expr, bindings, depth=0, work=None):
        if work is None:
            work = [512]
        work[0] -= 1
        if depth > JWT_MAX_DEPTH or work[0] < 0 or not self.tick():
            return JWT_UNKNOWN
        if isinstance(expr, ast.Name):
            return bindings[expr.id] if expr.id in bindings else self.named_sequence(expr)
        if not isinstance(expr, ast.Dict):
            return expr
        if len(expr.keys) > JWT_MAX_PROPERTIES:
            return JWT_UNKNOWN
        result = JWTMapping()
        for key, item in zip(expr.keys, expr.values):
            contents = self.literal(item, bindings, depth + 1, work)
            if work[0] < 0:
                return JWT_UNKNOWN
            if key is None:
                if not isinstance(contents, JWTMapping) or contents.tainted:
                    result.entries.clear()
                    result.incomplete = True
                    continue
                if contents.incomplete:
                    result.entries.clear()
                    result.incomplete = True
                result.entries.update(contents.entries)
            elif isinstance(key, ast.Constant) and type(key.value) is str:
                result.entries[key.value] = contents
            else:
                return JWT_UNKNOWN
            if len(result.entries) > JWT_MAX_PROPERTIES:
                return JWT_UNKNOWN
        return result

    def poison(self, mappings):
        todo = list(mappings)
        while todo:
            item = todo.pop()
            if not self.tick():
                return
            if isinstance(item, JWTMapping) and not item.tainted:
                item.tainted = True
                todo.extend(item.entries.values())

    def poison_refs(self, node, bindings):
        if node is None or not bindings:
            return
        for part in ast.walk(node):
            if not self.tick():
                bindings.clear()
                return
            if isinstance(part, ast.Name) and part.id in bindings:
                self.poison((bindings[part.id],))

    def plain(self, node, bindings, depth=0):
        """Allow plain dictionary construction; otherwise invalidate escaped aliases."""
        if node is None:
            return
        if not self.tick() or depth > JWT_MAX_DEPTH:
            self.poison_refs(node, bindings)
            return
        if isinstance(node, (ast.Name, ast.Constant)):
            return
        if isinstance(node, ast.Dict) and len(node.keys) <= JWT_MAX_PROPERTIES:
            for key, item in zip(node.keys, node.values):
                if key is not None and not (isinstance(key, ast.Constant) and type(key.value) is str):
                    self.poison_refs(key, bindings)
                self.plain(item, bindings, depth + 1)
            return
        self.poison_refs(node, bindings)

    def call_state(self, node, env):
        if not self.frames or self.steps > 20000:
            return {}
        owner, bindings, allowed = self.frames[-1]
        return bindings if owner is env and node is allowed[0] else {}

    def prepare(self, node, env, bindings, allowed, resolve):
        # The exact statement root may read modeled options. Opaque calls
        # through containers, closure capture and unsupported statement flow
        # invalidate relevant state rather than preserving an old value.
        allowed[0] = None
        if not bindings:
            return
        expr = node.value if isinstance(node, (ast.Expr, ast.Return, ast.Assign, ast.AnnAssign)) else None
        # Suspend or reflective namespace access can invalidate the
        # time-sensitive state even if this expression never names the map.
        for part in ast.walk(node):
            if not self.tick() or isinstance(part, (ast.Await, ast.Yield, ast.YieldFrom)) or (
                    isinstance(part, ast.Call) and isinstance(part.func, ast.Name)
                    and part.func.id in ("exec", "eval", "globals", "locals", "vars")):
                bindings.clear()
                return
        if isinstance(expr, ast.Call):
            binding = resolve(expr.func, env)
            callee = binding["value"] if binding and binding["kind"] == "symbol" else (
                binding["value"][0] if binding and binding["kind"] == "provider-method" else "")
            if callee and (CRYPTO_APIS.get(callee) or PROVIDER_METHODS.get(callee) or ("", ""))[0] == "PyJWT API":
                allowed[0] = expr
                self.poison_refs(expr.func, bindings)
                for i, arg in enumerate(expr.args):
                    if 2 <= i <= 3:
                        self.plain(arg, bindings)
                    else:
                        self.poison_refs(arg, bindings)
                for kw in expr.keywords:
                    if kw.arg is None:
                        self.plain(kw.value, bindings)
                        supplied = self.literal(kw.value, bindings)
                        if isinstance(supplied, JWTMapping) and not supplied.tainted and not supplied.incomplete:
                            self.poison(item for key, item in supplied.entries.items() if key not in ("options", "headers"))
                        else:
                            self.poison_refs(kw.value, bindings)
                    elif kw.arg in ("options", "headers", "algorithm", "algorithms", "audience", "issuer", "subject"):
                        self.plain(kw.value, bindings)
                        if kw.arg not in ("options", "headers"):
                            self.poison_refs(kw.value, bindings)
                    else:
                        self.poison_refs(kw.value, bindings)
                return
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            if isinstance(node, ast.AnnAssign):
                self.poison_refs(node.annotation, bindings)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if len(targets) == 1 and isinstance(targets[0], ast.Name):
                self.plain(expr, bindings)
                return
            if len(targets) == 1 and self.write_parts(targets[0], expr) is not None:
                return
        # Plain RHS reads assigned to a name are handled above. Any other
        # use, including subscript extracts routed to opaque code, is unsafe.
        self.poison_refs(node, bindings)

    @staticmethod
    def write_parts(target, expr):
        if (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                and isinstance(target.slice, ast.Constant) and type(target.slice.value) is str
                and isinstance(expr, (ast.Constant, ast.Name))):
            return target.value.id, target.slice.value

    def hazards(self, stmt):
        # A binding can escape by closure capture before its assignment.
        # Reject names referenced inside other lexical scopes or declared
        # global/nonlocal in this scope, regardless of source order.
        owner = self.parents.get(stmt)
        scopes = (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
        while owner is not None and not isinstance(owner, scopes):
            owner = self.parents.get(owner)
        if owner is None:
            return None
        if owner in self.lexical_hazards:
            return self.lexical_hazards[owner]
        hazards = set()
        pending = [(node, False) for node in owner.body]
        while pending:
            node, nested = pending.pop()
            if not self.tick():
                return None
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                 ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                nested = True
            if isinstance(node, ast.Name) and nested:
                hazards.add(node.id)
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                hazards.update(node.names)
            pending.extend((child, nested) for child in ast.iter_child_nodes(node))
        self.lexical_hazards[owner] = hazards
        return hazards

    def finish(self, node, bindings):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            # Python scope/resolution imports and pattern bindings are either
            # opaque or reassigned; never let the old known dictionary survive.
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    if alias.name == "*":
                        bindings.clear()
                    else:
                        bindings.pop(alias.asname or alias.name.split(".")[0], None)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bindings.pop(node.name, None)
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if len(targets) != 1:
            # Chained/destructuring assignment is outside the local grammar.
            for target in targets:
                self.poison_refs(target, bindings)
            return
        target, expr = targets[0], node.value
        if isinstance(node, ast.AnnAssign) and not isinstance(node.annotation, (ast.Name, ast.Constant)):
            # Permit subscription-only annotations such as dict[str, bool].
            # Executable annotations may run after assignment, outside the
            # tracked write grammar.
            if not isinstance(node.annotation, ast.Subscript) or any(
                    not isinstance(part, (ast.Subscript, ast.Name, ast.Tuple, ast.Constant, ast.Load))
                    for part in ast.walk(node.annotation)):
                self.poison_refs(expr, bindings)
                self.poison_refs(target, bindings)
                return
        if isinstance(target, ast.Name):
            captured = self.literal(expr, bindings) if isinstance(expr, (ast.Name, ast.Dict)) else None
            bindings.pop(target.id, None)
            if isinstance(captured, JWTMapping):
                hazards = self.hazards(node)
                if hazards is not None and target.id not in hazards and len(bindings) < JWT_MAX_PROPERTIES:
                    bindings[target.id] = captured
                else:
                    self.poison((captured,))
            return
        parts = self.write_parts(target, expr)
        if parts is None:
            # Evaluating a complex assignment target follows the RHS. A
            # resolved RHS provider call may have been a supported read,
            # but the target can still escape the map before a later call.
            self.poison_refs(target, bindings)
            return
        name, key = parts
        mapping = bindings.get(name)
        if mapping is None:
            self.poison_refs(expr, bindings)
            return
        # Update only a uniquely held local map. A shallow dictionary copy
        # may still hold nested references; unsupported alias writes taint
        # every view of that original object.
        if (mapping.tainted or mapping.incomplete or
                sum(other is mapping for other in bindings.values()) != 1 or
                (key not in mapping.entries and len(mapping.entries) >= JWT_MAX_PROPERTIES)):
            self.poison((mapping,))
            self.poison((bindings.get(expr.id),) if isinstance(expr, ast.Name) else ())
        else:
            new = self.literal(expr, bindings)
            if isinstance(new, JWTMapping):
                self.poison((mapping, new))
            else:
                mapping.entries[key] = new



class ReceiverState:
    """Borrow shared receiver maps and invalidate aliases by their original identity."""
    def __init__(self, runtime, classes, iterator_facts):
        self.runtime = runtime
        self.classes = classes
        self.iterator_facts = iterator_facts

    def invalidate_receivers(self, items):
        pending, seen = list(items), set()
        while pending:
            item = pending.pop()
            if not item:
                continue
            kind, key = item["kind"], item["value"]
            if kind == "provider-iterator":
                if (kind, key) not in seen:
                    seen.add((kind, key))
                    pending.extend(self.iterator_facts[key]["items"])
                continue
            if kind in ("provider-instance", "provider-method"):
                self.runtime.setdefault("invalidProviders", set()).add(key[1])
                continue
            if kind == "closure":
                self.runtime.setdefault("invalidClosures",set()).add(key[2])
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
            self.runtime.setdefault("invalidClasses" if kind == "class" else "invalidInstances", set()).add(key)
            if kind == "instance":
                pending.extend(self.runtime.get("instances", {}).get(key, {}).values())
            else:
                pending.extend(self.classes.get(key, {}).get("attrs", {}).values())

    def hierarchy_invalid(self, key):
        return any(base in self.runtime.get("invalidClasses", set()) for base in self.classes[key]["mro"])

    def find_member(self, key, name, after=None):
        order = self.classes[key]["mro"]
        if after is not None:
            if after not in order:
                return None, None
            order = order[order.index(after) + 1:]
        for owner in order:
            if owner != OBJECT_KEY and name in self.classes[owner]["attrs"]:
                return owner, self.classes[owner]["attrs"][name]
        return None, None

    def initializer_problem(self, function, key):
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
                    owner, item = self.find_member(key, child.attr) if isinstance(child, ast.Attribute) else (None, None)
                    if (not isinstance(child, ast.Attribute) or not isinstance(child.value, ast.Name) or child.value.id != receiver or
                            child.attr.startswith("__") or (owner is not None and (self.classes[owner]["modes"].get(child.attr) == "property" or item is None and child.attr not in self.classes[owner]["plainAttrs"]))):
                        return "unsupported-constructor-write"
        return ""



def classify_aes_method(node, state, name, env, inputs):
    """Update the caller-owned snapshot and classify its role/authentication evidence.

    Publication, ordering evidence, and receiver invalidation remain in the caller.
    """
    stage = state["stage"]
    auth = "unknown"
    role = "configuration"
    if stage == "high":
        role = name.removesuffix("_into")
        state["direction"] = role
        inputs.aes_input(state,"nonce",aes_arg(node,"nonce",0),env)
        aad, aad_status = aes_arg(node,"associated_data",2)
        if aad_status != "unknown":
            state["fields"]["aadSupplied"] = aad_status == "supplied" and not (
                isinstance(aad,ast.Constant) and aad.value is None)
        # The into variants write caller-owned buffers; inventory the
        # operation but do not infer authentication or output ordering
        # from their additional buffer argument.
        if name in ("encrypt", "decrypt") and aes_arg_usable(aes_arg(node,"data",1)):
            auth = "appended-tag" if name == "encrypt" else "verify-attempt"
    elif name in ("encrypt","decrypt","encrypt_and_digest","decrypt_and_verify"):
        role = "encrypt" if name.startswith("encrypt") else "decrypt"
        state["direction"] = role
        if name == "encrypt_and_digest" and aes_arg_usable(aes_arg(node,"plaintext",0)):
            auth = "separate-tag-output"
        elif name == "decrypt_and_verify":
            tag = aes_arg(node,"received_mac_tag",1)
            if aes_arg_usable(tag) and aes_arg_usable(aes_arg(node,"ciphertext",0)):
                auth = "verify-attempt"
            state["fields"]["tagArgument"] = tag[1]
            inputs.aes_argument_site(state,"tag",tag)
    elif name in ("authenticate_additional_data",) or (stage == "py" and name == "update"):
        role = "aad"
        state["fields"]["aadSupplied"] = True
    elif name in ("update","update_into"):
        role = "update"
    elif name == "digest":
        role, auth = "tag-generate", "separate-tag-output"
        state["direction"] = "encrypt"
    elif name == "verify" or name == "finalize_with_tag":
        role = "tag-verify"
        state["direction"] = "decrypt"
        tag = aes_arg(node,"tag" if name == "finalize_with_tag" else "received_mac_tag",0)
        state["fields"]["tagArgument"] = tag[1]
        inputs.aes_argument_site(state,"tag",tag)
        if stage == "stream":
            state["fields"].pop("tagBytes", None)
            _,_,tag_size = inputs.aes_material(tag[0],env)
            if tag_size is not None:
                state["fields"]["tagBytes"] = tag_size
        if aes_arg_usable(tag):
            auth = "verify-attempt"
    elif name == "finalize":
        role = "finalize"
        if state["direction"] == "decrypt" and state["fields"].get("tagArgument") == "supplied":
            auth = "verify-attempt"
    return role, auth


class InvocationFrame:
    """One entered invocation's cleanup of four borrowed, project-shared stacks.

    Construct only after the caller pushes all four entries, in its existing
    evaluation order. The body may return early or raise; no stack entry
    may survive this frame. No runtime target function is invoked here.
    """
    def __init__(self, stack, rooted_calls, context_traces, frames):
        self.stack = stack
        self.rooted_calls = rooted_calls
        self.context_traces = context_traces
        self.frames = frames

    def analyze(self, block, statements, inner):
        try:
            return block(statements, inner, True)
        finally:
            self.stack.pop()
            self.rooted_calls.pop()
            self.context_traces.pop()
            self.frames.pop()


def analyze_flow(tree, text, filename="", project=None):
    lines = re.split(r"\r\n|\r|\n", text)
    syntax_text = "\n".join(lines)
    if syntax_text.startswith("\ufeff"):
        syntax_text = syntax_text[1:]
    runtime = project.runtime if project else dict(calls=[], unresolved=set(), stack=[], skipped={},
                                                  invocations=0, steps=0, limitReached=False)
    calls, unresolved = runtime["calls"], runtime["unresolved"]
    definitions, defaults, call_values = {}, {}, {}
    expression_snapshots = {}
    await_snapshots = {}
    method_modes = {}
    method_classes = {}
    method_cells = set()
    classes = runtime.setdefault("classes", {})
    stack = runtime["stack"]
    skipped = runtime["skipped"]
    global_scope = {}
    namespace_escaped_roots = set()

    def mutated_roots():
        return (runtime.get("mutatedRoots", set()) | namespace_escaped_roots
                | (project.namespace_roots_for(filename) if project else set()))
    aes_states = runtime.setdefault("aesStates", {})
    aes_lengths = runtime.setdefault("aesMaterialLengths", {})
    aes_branches = runtime.setdefault("aesBranches", [])
    iterator_facts = runtime.setdefault("iteratorFacts", {})
    iterator_snapshots = {}
    iterator_limit = 32

    diagnostics = FlowDiagnostics(runtime, skipped, filename)
    skip = diagnostics.skip

    sites = SourceSites(lines, filename)
    evidence = sites.evidence



    receivers = ReceiverState(runtime, classes, iterator_facts)
    invalidate_receivers = receivers.invalidate_receivers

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
    # Explicit adjacent statements in a module/function body are a bounded
    # source-consumer lane. Do not traverse branch, loop, class or handler
    # boundaries or infer that a later consumer ran.
    immediate_next = {}
    for scope in (tree, *parents):
        if isinstance(scope, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef)):
            for before, after in zip(scope.body, scope.body[1:]):
                immediate_next[before] = after
    dictionary_assignments = {}
    jwt_reads = {}
    digest_subscript_names = set()
    for item in ast.walk(tree):
        if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load):
            jwt_reads[item.id] = jwt_reads.get(item.id, 0) + 1
            parent = parents.get(item)
            if (isinstance(parent, ast.Subscript) and parent.value is item and
                    isinstance(parent.ctx, ast.Load) and isinstance(parent.slice, ast.Constant) and
                    type(parent.slice.value) is str):
                digest_subscript_names.add(item.id)
        if isinstance(item, ast.Assign) and len(item.targets) == 1 and isinstance(item.targets[0], ast.Name):
            dictionary_assignments[item.targets[0].id] = item

    dictionary_snapshots = {}
    digest_dictionary_snapshots = {}
    digest_dictionary_values = {}
    dictionary_values = runtime.setdefault("kdfDictionaries", {})
    dictionary_dependencies = runtime.setdefault("kdfDictionaryDependencies", {})
    invalid_dictionaries = runtime.setdefault("kdfInvalidDictionaries", set())
    unsafe_factories = runtime.setdefault("kdfUnsafeFactories", set())
    dictionary_factories = runtime.setdefault("kdfDictionaryFactories", {})

    lexical = LexicalAuthority(parents, digest_subscript_names, integer_writes, project, runtime)
    digest_lexical_owner = lexical.digest_lexical_owner

    digest_dictionary_allowed = lexical.digest_dictionary_allowed

    literal_sequence_allowed = lexical.literal_sequence_allowed

    def digest_selector_subscript(node, env):
        if (project and project.invalidated or not isinstance(node, ast.Subscript) or not isinstance(node.ctx, ast.Load)
                or not isinstance(node.slice, ast.Constant) or type(node.slice.value) is not str):
            return None
        if isinstance(node.value, ast.Name):
            binding = env.get(node.value.id)
        elif isinstance(node.value, ast.Dict):
            binding = resolve(node.value, env)
        else:
            return None
        if not binding or binding["kind"] != "digest-dictionary":
            return None
        observed = digest_dictionary_values.get(binding["value"], {}).get(node.slice.value)
        if not observed or not live_iterator_member(observed):
            return None
        if observed["kind"] != "literal" and not (observed["kind"] == "symbol" and closed_callable_symbol(observed["value"])):
            return None
        return value(observed["kind"], observed["value"], binding["trace"] + observed["trace"] +
                     [evidence(node, "digest-dictionary-subscript")])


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
            # Dict displays evaluate and overwrite in source order. The
            # cached snapshot records that overwrite, unlike call keywords.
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

    closed_stdlib_namespace = lexical.closed_stdlib_namespace

    compute_stdlib_namespace_authority = lexical.compute_stdlib_namespace_authority

    def simple_partial(node, binding, env):
        # A zero-bound-argument partial over a supported digest constructor
        # is a callable alias only when no use can inspect or mutate it.
        if (identity(binding) != ("symbol", "functools.partial") or
                "functools" in mutated_roots() or not closed_stdlib_namespace("functools") or len(node.args) != 1 or
                node.keywords or isinstance(node.args[0], ast.Starred)):
            return None
        wrapped = resolve(node.args[0], env)
        if not (wrapped and wrapped["kind"] == "symbol" and
                wrapped["value"] in {"hashlib."+m for m in MODULE_ATTRIBUTES["hashlib"]
                                     if m not in ("new", "file_digest", "scrypt", "pbkdf2_hmac")}):
            return None
        parent = parents.get(node)
        if isinstance(parent, ast.Call) and parent.func is node:
            return value("symbol", wrapped["value"], wrapped["trace"] + [evidence(node, "assignment")])
        if (not isinstance(parent, ast.Assign) or len(parent.targets) != 1
                or not isinstance(parent.targets[0], ast.Name) or
                (project and len(project.sources) != 1)):
            return None
        name = parent.targets[0].id
        owner = digest_lexical_owner(node)
        if len(parents) > 12000 or integer_writes.get(name) != 1:
            return None
        for ref in parents:
            if isinstance(ref, ast.Name) and ref.id in ("globals", "locals", "vars", "eval", "exec", "__dict__"):
                return None
            if isinstance(ref, ast.Name) and ref.id == name and ref is not parent.targets[0]:
                use = parents.get(ref)
                if (not isinstance(ref.ctx, ast.Load) or not isinstance(use, ast.Call) or
                        use.func is not ref or digest_lexical_owner(ref) is not owner):
                    return None
            if isinstance(ref, ast.arg) and ref.arg == name:
                return None
            if isinstance(ref, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and ref.name == name:
                return None
        return value("symbol", wrapped["value"], wrapped["trace"] + [evidence(node, "assignment")])

    escapes = ImportedFunctionEscapes(tree, parents, runtime, unsafe_factories)

    def resolve(node, env, depth=0):
        if depth > 20:
            return None
        if isinstance(node, (ast.List, ast.Tuple)):
            captured = iterator_snapshots.get((id(env), id(node)))
            if captured and captured[0] is env:
                return value("provider-iterator", captured[1], [evidence(node, "iterator-display")])
            return None
        if isinstance(node, ast.Dict):
            digest_capture = digest_dictionary_snapshots.get((id(env), id(node)))
            if digest_capture and digest_capture[0] is env:
                return value("digest-dictionary", digest_capture[1], [evidence(node, "digest-dictionary-literal")])
            captured = dictionary_snapshots.get((id(env), id(node)))
            if captured and captured[0] is env and captured[1] is not None:
                return value("kdf-dictionary", captured[2], [evidence(node, "kdf-dictionary-value")])
            return None
        if isinstance(node, ast.Subscript):
            if isinstance(node.ctx,ast.Load) and isinstance(node.value,(ast.Name,ast.List,ast.Tuple)):
                binding=resolve(node.value,env,depth+1)
                fact=iterator_facts.get(binding["value"]) if binding and binding["kind"]=="provider-iterator" else None
                literals=fact.get("literalValues") if fact else None
                index=static_sequence_index(node.slice)
                if literals and index is not None and -len(literals)<=index<len(literals):
                    result=literals[index]
                    return value("literal",result["value"],binding["trace"]+result["trace"]+[evidence(node,"literal")])
            if (isinstance(node.ctx, ast.Load) and isinstance(node.value, ast.Tuple)
                    and 0 < len(node.value.elts) <= 32
                    and all(isinstance(v, ast.Constant) and type(v.value) is str and len(v.value) <= 128
                            for v in node.value.elts)):
                index = node.slice
                sign = 1
                if isinstance(index, ast.UnaryOp) and isinstance(index.op, (ast.UAdd, ast.USub)):
                    sign = -1 if isinstance(index.op, ast.USub) else 1
                    index = index.operand
                if isinstance(index, ast.Constant) and type(index.value) is int:
                    i = sign * index.value
                    if -len(node.value.elts) <= i < len(node.value.elts):
                        selected = node.value.elts[i]
                        return value("literal", selected.value, [evidence(selected, "literal"), evidence(node, "literal")])
            parent = parents.get(node)
            if isinstance(parent, ast.Call) and parent.func is node:
                item = digest_selector_subscript(node, env)
                if item and item["kind"] == "symbol":
                    return item
            return None
        if isinstance(node, ast.Call):
            return call_values.get((id(env), id(node)))
        if isinstance(node, ast.Await):
            observed=await_snapshots.get((id(env),id(node)))
            return observed[1] if observed and observed[0] is env else None
        if isinstance(node, (ast.IfExp, ast.BoolOp, ast.NamedExpr)):
            captured = expression_snapshots.get((id(env), id(node)))
            return captured[1] if captured and captured[0] is env else None
        if isinstance(node, ast.Name):
            found = env.get(node.id)
            if project and found and found["kind"] == "function" and found["value"][0] != filename:
                # This test is purely lexical over an immutable parsed tree;
                # re-walking the entire file on every imported function lookup
                # exhausted the shared project budget before unrelated direct
                # calls could be inspected. Charge one full bounded pass, then
                # apply the same escape test to each actual binding (including
                # a later rebinding of the same local name).
                if not escapes.charge_lookup(node, found):
                    return None
            if found and found["kind"] == "kdf-dictionary" and not safe_kdf_name(node.id, env):
                invalid_dictionaries.add(found["value"])
                return None
            return None if found and found["kind"] == "integer" and node.id in unstable_integer_names else found
        if isinstance(node, ast.Attribute):
            base = resolve(node.value, env, depth + 1)
            if base and base["kind"] == "provider-instance":
                return provider_member(base, node, runtime, aes_states, skip)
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
            return resolved_binary(node, left, right, evidence)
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

    hierarchy_invalid = receivers.hierarchy_invalid

    find_member = receivers.find_member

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
        # A property is a data descriptor, hence it takes precedence over
        # instance fields. Only a one-return, non-calling getter which returns
        # a direct module-owned digest constructor is admitted. No execution.
        if owner is not None and classes[owner]["modes"].get(name) == "property":
            if base["kind"] != "instance" or proxy or owner[0] != filename:
                return None
            getter = definitions.get(item["value"][1]) if item else None
            if getter is None:
                return None
            expr=getter.body[0].value
            base_expr=expr
            while isinstance(base_expr,ast.Attribute):base_expr=base_expr.value
            # A getter returning another descriptor could recursively invoke
            # an arbitrary global instance. Restrict to direct symbol roots.
            root_binding=global_scope.get(base_expr.id) if isinstance(base_expr,ast.Name) else None
            if not root_binding or root_binding["kind"]!="symbol":
                return None
            result = resolve(expr, global_scope)
            if (not result or result["kind"] != "symbol" or
                    not closed_callable_symbol(result["value"]) or
                    result["value"].split(".")[0] in mutated_roots()):
                return None
            if not class_record(node, spec, name, "property", "resolved", defined_by=owner):
                return None
            return value(result["kind"], result["value"], base["trace"] + result["trace"]
                         + [evidence(getter, "method-definition"), evidence(node, "method-binding")])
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
        dc = (len(node.decorator_list) == 1 and
              identity(resolve(node.decorator_list[0], env)) == ("symbol", "dataclasses.dataclass") and
              "dataclasses" not in mutated_roots() and closed_stdlib_namespace("dataclasses") and not node.bases and not node.keywords)
        if dc:
            # Narrow generated initializer: plain object annotations only,
            # no base classes, post-init hooks, descriptors or field factories.
            fields = {}
            optional = False
            for stmt in node.body:
                if isinstance(stmt, ast.Pass) or (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str)):
                    continue
                if (not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name) or
                        stmt.target.id.startswith("__") or stmt.target.id in fields or
                        identity(resolve(stmt.annotation, env)) != ("symbol", "builtins.object")):
                    reject("unsupported-dataclass-field")
                    break
                default = None
                if stmt.value is not None:
                    optional = True
                    default = resolve(stmt.value, env)
                    if (not default or default["kind"] != "symbol" or
                            not closed_callable_symbol(default["value"])):
                        reject("unsupported-dataclass-default")
                        break
                elif optional:
                    reject("invalid-dataclass-field-order")
                    break
                fields[stmt.target.id] = (stmt.value is not None, default)
            if len(fields) > 32:
                reject("dataclass-field-limit")
            spec["dataclassFields"] = fields
        elif node.decorator_list or node.keywords:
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
                    positional = statement.args.posonlyargs + statement.args.args
                    direct = (isinstance(statement, ast.FunctionDef) and len(positional) == 1
                              and not statement.args.defaults and not statement.args.kwonlyargs
                              and not statement.args.vararg and not statement.args.kwarg
                              and len(statement.body) == 1 and isinstance(statement.body[0], ast.Return)
                              and isinstance(statement.body[0].value, (ast.Name, ast.Attribute)))
                    target = statement.body[0].value if direct else None
                    while isinstance(target, ast.Attribute):
                        target = target.value
                    if direct and isinstance(target, ast.Name) and target.id != positional[0].arg:
                        mode = "property"
                    else:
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
        dc_fields = spec.get("dataclassFields")
        if dc_fields is not None:
            names = list(dc_fields)
            named = [kw.arg for kw in node.keywords]
            if (len(arguments) > len(names) or len(set(named)) != len(named)
                    or any(n not in dc_fields or n in names[:len(arguments)] for n in named)):
                return unknown("invalid-dataclass-arguments")
            fields = dict(zip(names, arguments))
            fields.update(zip(named, keywords))
            if any(n not in fields and not dc_fields[n][0] for n in names):
                return unknown("missing-dataclass-field")
            fields.update((n, dc_fields[n][1]) for n in names if n not in fields)
        elif not init and (node.args or node.keywords):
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
        runtime["instances"][instance["value"]] = fields if dc_fields is not None else {}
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
                            defined_by=key if dc_fields is not None else init_owner or OBJECT_KEY):
            return None
        return instance

    initializer_problem = receivers.initializer_problem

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
        if (project and project.invalidated) or "builtins" in mutated_roots():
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


    coordinate = sites.coordinate

    jwt_active = "jwt" in text or project is not None
    jwt_state_owner = JWTLexicalState(runtime, parents, dictionary_assignments, jwt_reads, integer_writes)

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


    def box_settings(node, env, callee, receiver, operation):
        source, key = runtime["boxKeys"][receiver]
        encrypt = operation == "encryption"
        nonce_id = None
        if callee.startswith("nacl.public.SealedBox."):
            nonce = "provider-managed"
        else:
            arg = nacl_argument(node, "nonce", 1)
            dynamic = any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords)
            supplies = int(len(node.args) > 1) + sum(k.arg == "nonce" for k in node.keywords)
            if dynamic or supplies > 1:
                nonce = "unknown"
            elif arg is None or (isinstance(arg, ast.Constant) and arg.value is None):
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






    aes_inputs = AesInputs(sites, material, parents, aes_lengths)
    aes_material = aes_inputs.aes_material


    aes_argument_site = aes_inputs.aes_argument_site

    aes_input = aes_inputs.aes_input

    def aes_bound_state(callee, state, node, binding):
        identity = object()
        aes_states[identity] = state
        return value("provider-instance", (callee, identity), binding["trace"] + [evidence(node, "aes-binding")])


    def aes_reuse_scope(node):
        # Compare exact-start observations only in one source/caller scope.
        # Immutable constructor values may still cross a bounded helper return.
        lexical = parents.get(node)
        while lexical is not None and not isinstance(lexical, (ast.Module,ast.FunctionDef,ast.AsyncFunctionDef)):
            lexical = parents.get(lexical)
        return filename, getattr(lexical,"lineno",0), tuple((part.get("path",""),part["line"],part["functionLine"])
                                                           for part in stack)

    def aes_exact_start(state, node):
        mode = state["mode"]
        inputs = state["identities"]
        if mode == "GCM":
            # Keep the prior GCM modeled comparison and scope stable.
            return mode,inputs.get("key"),inputs.get("nonce") or inputs.get("iv")
        if mode not in ("CBC","CTR") or not state.get("exact_context") or not state.get("exact_start"):
            return mode,None,None
        if state["fields"].get("keyBytes") not in (16,24,32):
            return mode,None,None
        return (mode,state["provider"],aes_reuse_scope(node)),inputs.get("key"),state["exact_start"]


    def aes_emit(node, state, role, binding, conditional, operation=None, auth="unknown", identity=None,
                 reuse_candidate=False):
        mode = state["mode"]
        fields = dict(state["fields"])
        if mode == "ECB":
            fields.update(ivSource="not-applicable",nonceSource="not-applicable",counterSource="not-applicable")
        if mode in ("CBC", "ECB", "CTR"):
            auth = "not-applicable"
        for item in ("keySource","ivSource","nonceSource","counterSource"):
            fields.setdefault(item, "unknown")
        reasons = []
        if mode in ("CBC","CTR","ECB"):
            reasons.append("mode-review")
        if fields["keySource"] == "literal":
            reasons.append("literal-key")
        if mode in ("CBC","CTR","GCM") and any(fields[k] in ("literal","deterministic","non-crypto-random","provider-managed") for k in ("ivSource","nonceSource","counterSource")):
            reasons.append("input-handling")
        if reuse_candidate and role in ("encrypt","update") and state["direction"] == "encrypt":
            scope, key, start = aes_exact_start(state,node)
            # Compare exact modeled starts; no length/range overlap inference.
            # Streaming updates of a single context are not new initializations.
            seen = runtime.setdefault("aesReuse", {})
            counted = runtime.setdefault("aesStreamCounted", set())
            streaming = state["stage"] in ("stream","py")
            if key is not None and start is not None and (not streaming or identity not in counted):
                if streaming:
                    counted.add(identity)
                site = filename, node.lineno, node.col_offset
                branch = dict(aes_branches)
                previous = seen.setdefault((scope,key,start), [])
                if any(site != old and not any(branch.get(k, side) != side for k, side in path.items())
                       for old, path in previous):
                    reasons.append("possible-reuse")
                if len(previous) < 16:
                    if (site, branch) not in previous:
                        previous.append((site, branch))
                else:
                    skip("aes-reuse-budget")
        if mode == "GCM" and role in ("decrypt","update") and state["direction"] == "decrypt" and auth == "unknown":
            reasons.append("authentication-review")
        callee = binding["value"][0] if binding["kind"] == "provider-method" else binding["value"]
        format = ("appended" if state["stage"] == "high" else "unknown" if state["stage"] == "generation" else "separate") if mode == "GCM" else (
            "not-applicable" if mode in ("CBC","ECB","CTR") else "unknown")
        item = dict(version="aes-static-1",provider=state["provider"],mode=mode,role=role,direction=state["direction"],
                    authentication=auth,tagFormat=format,reasons=reasons,**fields)
        if role == "update" and state["direction"] in ("encrypt","decrypt"):
            operation = "encryption" if state["direction"] == "encrypt" else "decryption"
        trace = value("evidence",None,binding["trace"]+[evidence(node,"call")])["trace"]
        arguments = [state["argument_sites"][aspect] for aspect in ("key","iv","nonce","counter","tag")
                     if aspect in state["argument_sites"]]
        if arguments:
            # Keep the original source/import when room permits and the call
            # site, without allowing a long helper chain to consume argument sites.
            room = 8 - len(arguments)
            if len(trace) > room:
                trace = trace[:1] + trace[-(room - 1):]
            trace = trace[:-1] + arguments + trace[-1:]
        row = dict(path=filename, algorithm="AES-GCM" if mode == "GCM" else "AES API",
                          resolvedCallee=callee, matchedText=callee, start=coordinate(node),end=coordinate(node,True),
                          evidence=trace,
                          conditional=conditional,callChains=[list(stack)] if stack else [],
                          operation=operation or {"encrypt":"encryption","decrypt":"decryption","tag-verify":"verification"}.get(role,"aead-configuration"),
                          algorithmStatus="known-family",keySizeStatus="unverified",aes=item)
        calls.append(row)
        return row

    aes_order = AesOrder(parents, sites, skip)
    aes_order_record = aes_order.aes_order_record



    aes_order_finish = aes_order.aes_order_finish

    def aes_call(node, env, binding, conditional):
        """Return whether the call belongs to this bounded AES lane and its internal value."""
        if not binding or binding["kind"] not in ("symbol","provider-method"):
            return False, None
        identity = None
        if binding["kind"] == "provider-method":
            callee, identity = binding["value"]
            previous = aes_states.get(identity)
            if previous is None:
                return False, None
            if identity in runtime.get("invalidProviders", ()) or callee.split(".")[0] in mutated_roots():
                skip("control-flow-aes-state")
                return True, None
            state = dict(previous,fields=dict(previous["fields"]),identities=dict(previous["identities"]),
                         argument_sites=dict(previous["argument_sites"]))
            name = callee.rsplit(".",1)[1]
            stage = state["stage"]
            if stage == "cipher":
                state.update(stage="stream",direction="encrypt" if name == "encryptor" else "decrypt",
                             exact_context=state.get("exact_context",False) and aes_call_shape(node,()))
                aes_emit(node,state,"context",binding,conditional,
                         auth="tag-supplied" if state["fields"].get("tagArgument") == "supplied" else "unknown")
                return True,aes_bound_state(AES_CIPHER + ".CipherContext",state,node,binding)
            role, auth = classify_aes_method(node, state, name, env, aes_inputs)
            row = aes_emit(node,state,role,binding,conditional,auth=auth,identity=identity,
                           reuse_candidate=aes_payload_shape(node,stage,name))
            if name not in ("encrypt_into", "decrypt_into"):
                aes_order_record(node,state,name,role,identity,auth,row)
            return True,None
        callee = binding["value"]
        if callee not in (AES_HIGH,AES_HIGH+".generate_key",AES_ALGORITHM,AES_CIPHER+".Cipher") and not (
                callee in tuple(p+".new" for p in AES_PY) or callee in tuple(AES_CIPHER+".modes."+m for m in AES_MODES)):
            return False,None
        if callee.split(".")[0] in mutated_roots():
            skip("control-flow-aes-state")
            return True,None
        if callee == AES_HIGH+".generate_key":
            state = aes_info("cryptography","GCM","generation")
            state["fields"]["keySource"] = "generated"
            size = resolve(aes_arg(node,"bit_length",0)[0],env)
            bits = size["value"] if size and size["kind"] == "integer" and size["value"] in (128,192,256) else None
            token = object()
            if bits:
                state["fields"]["keyBytes"] = aes_lengths[token] = bits//8
            aes_emit(node,state,"configuration",binding,conditional,"symmetric-key-generation")
            return True,value("nacl-material",("generated",token),binding["trace"]+[evidence(node,"aes-key-generator")])
        if callee == AES_ALGORITHM or callee == AES_HIGH:
            state = aes_info("cryptography","GCM" if callee==AES_HIGH else "unknown","high" if callee==AES_HIGH else "algorithm")
            aes_input(state,"key",aes_arg(node,"key",0),env)
            if callee == AES_HIGH:
                aes_emit(node,state,"configuration",binding,conditional)
            else:
                state["exact_context"] = aes_call_shape(node,("key",))
            return True,aes_bound_state(callee,state,node,binding)
        if ".modes." in callee:
            mode = callee.rsplit(".",1)[1]
            state = aes_info("cryptography",mode,"mode")
            if mode in ("CBC","GCM"):
                aes_input(state,"iv",aes_arg(node,"initialization_vector",0),env)
                if mode == "CBC" and aes_call_shape(node,("initialization_vector",)) and state["fields"].get("ivBytes") == 16:
                    state["exact_start"] = state["identities"]["iv"]
            elif mode == "CTR":
                counter = aes_arg(node,"nonce",0)
                aes_input(state,"counter",counter,env)
                state["fields"]["counterKind"] = "full-block"
                if aes_call_shape(node,("nonce",)) and aes_material(counter[0],env)[2] == 16:
                    state["exact_start"] = state["identities"]["counter"]
            if mode == "GCM":
                tag, supplied = aes_arg(node,"tag",1)
                if isinstance(tag,ast.Constant) and tag.value is None:
                    supplied = "omitted"
                state["fields"]["tagArgument"] = supplied
                aes_argument_site(state,"tag",(tag,supplied))
                _,_,size = aes_material(tag,env)
                if size is not None:
                    state["fields"]["tagBytes"] = size
            return True,aes_bound_state(callee,state,node,binding)
        if callee == AES_CIPHER+".Cipher":
            alg = resolve(aes_arg(node,"algorithm",0)[0],env)
            if not alg or alg["kind"] != "provider-instance" or alg["value"][0] != AES_ALGORITHM:
                return True,None
            if alg["value"][1] in runtime.get("invalidProviders", ()):
                skip("control-flow-aes-state")
                return True,None
            alg_state = aes_states[alg["value"][1]]
            bound_mode = resolve(aes_arg(node,"mode",1)[0],env)
            mode_state = aes_states.get(bound_mode["value"][1]) if bound_mode and bound_mode["kind"]=="provider-instance" and bound_mode["value"][1] not in runtime.get("invalidProviders", ()) else None
            if not mode_state or mode_state["stage"] != "mode":
                mode_state = aes_info("cryptography","unknown","mode")
            state = aes_info("cryptography",mode_state["mode"],"cipher")
            state["fields"].update(alg_state["fields"] | mode_state["fields"])
            state["identities"].update(alg_state["identities"] | mode_state["identities"])
            state["argument_sites"].update(alg_state["argument_sites"] | mode_state["argument_sites"])
            state["exact_context"] = bool(alg_state.get("exact_context") and aes_call_shape(node,("algorithm","mode","backend")))
            state["exact_start"] = mode_state.get("exact_start")
            aes_emit(node,state,"configuration",binding,conditional,
                     auth="tag-supplied" if state["fields"].get("tagArgument") == "supplied" else "unknown")
            return True,aes_bound_state(callee,state,node,binding)
        provider = callee.rsplit(".",1)[0]
        chosen = resolve(aes_arg(node,"mode",1)[0],env)
        prefix = provider + ".MODE_"
        name = chosen["value"][len(prefix):] if chosen and chosen["kind"] == "symbol" and chosen["value"].startswith(prefix) else None
        mode = name if name in AES_MODES else "unsupported" if name in ("EAX","CCM","SIV","OCB","OFB","CFB","OPENPGP","KW","KWP") else "unknown"
        state = aes_info("pycryptodome", mode, "py")
        aes_input(state,"key",aes_arg(node,"key",0),env)
        if mode == "CBC":
            iv = aes_arg(node,("iv","IV"),2)
            aes_input(state,"iv",iv,env,aes_managed_omission(node,{"key","mode","iv","IV","use_aesni"}))
            if aes_call_shape(node,("key","mode","iv"),("IV","use_aesni")) and state["fields"].get("ivBytes") == 16:
                state["exact_context"] = True
                state["exact_start"] = state["identities"]["iv"]
        elif mode == "GCM":
            aes_input(state,"nonce",aes_arg(node,"nonce",2),env,
                      aes_managed_omission(node,{"key","mode","nonce","mac_len","use_aesni"}))
            tag = resolve(aes_arg(node,"mac_len")[0],env)
            if tag and tag["kind"] == "integer" and 4 <= tag["value"] <= 16:
                state["fields"]["tagBytes"] = tag["value"]
        elif mode == "CTR":
            counter = aes_arg(node,"counter")
            if counter[1] != "omitted":
                aes_argument_site(state,"counter",counter)
                state["fields"].update(counterKind="custom" if counter[1] == "supplied" else "unknown",
                                       counterArgument=counter[1],counterSource="unknown")
            else:
                state["fields"]["counterKind"] = "nonce-prefix-and-counter"
                aes_input(state,"nonce",aes_arg(node,"nonce"),env,
                          aes_managed_omission(node,{"key","mode","nonce","initial_value","use_aesni"}))
                initial = aes_arg(node,"initial_value")
                aes_input(state,"counter",initial,env)
                width = state["fields"].get("nonceBytes")
                index = resolve(initial[0],env)
                # A known nonce prefix plus an explicitly known integer (or
                # the API's default zero) gives one start, not a CTR range.
                start = 0 if initial[1] == "omitted" else index["value"] if index and index["kind"] == "integer" else None
                if (aes_call_shape(node,("key","mode"),("nonce","initial_value","use_aesni")) and
                        state["identities"].get("nonce") is not None and width is not None and
                        0 <= width < 16 and start is not None and 0 <= start < 1 << (8*(16-width))):
                    state["exact_context"] = True
                    state["exact_start"] = (state["identities"]["nonce"],start)
                    state["fields"]["counterSource"] = "deterministic"
        aes_emit(node,state,"configuration",binding,conditional)
        return True,aes_bound_state(provider,state,node,binding)

    def inspect_call(node, env, conditional):
        binding = resolve(node.func, env)
        if not binding or binding["kind"] not in ("symbol", "provider-method"):
            return
        if binding["kind"] == "provider-method":
            callee, identity = binding["value"]
            if identity in runtime.get("invalidProviders", ()):
                note_lost_iterator_binding(binding)
                return
            operations = PROVIDER_METHODS
        else:
            callee = binding["value"]
            operations = CRYPTO_APIS
        if not (callee.startswith("hashlib.") or callee in ("hmac.new", "hmac.digest") or callee in operations or callee in CRYPTO_HASH_CONSTRUCTORS):
            return
        if callee.split(".")[0] in mutated_roots():
            unresolved.add((filename, node.lineno, node.col_offset))
            note_lost_iterator_binding(binding)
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
                bindings = jwt_state_owner.call_state(node, env)
                work = [512]
                api["jwt"] = jwt_configuration(node, operation == "token-encoding", lambda expr: jwt_state_owner.literal(expr, bindings, work=work))
                if work[0] < 0:
                    runtime["limitReached"] = True
            if operation == "key-derivation":
                kdf_api, kdf_trace = classify_kdf_options(node, env, algorithm, pycrypto,
                                                         kdf_dictionary, kdf_resolve, evidence)
                api.update(kdf_api)
            if algorithm == "RSA key generation" and not any(isinstance(arg, ast.Starred) for arg in node.args) and not any(kw.arg is None for kw in node.keywords):
                size_name, index = ("bits", 0) if pycrypto else ("key_size", 1)
                sizes = [kw.value for kw in node.keywords if kw.arg == size_name] + node.args[index:index + 1]
                if len(sizes) == 1 and isinstance(sizes[0], ast.Constant) and type(sizes[0].value) is int and 512 <= sizes[0].value <= 65536:
                    bits = sizes[0].value
                    api.update(keySizeBits=bits, keySizeStatus="literal-configuration")
                    if bits in (512, 1024, 2048, 3072, 4096):
                        algorithm = "RSA-" + str(bits)
                    argument = value("evidence", None, [evidence(sizes[0], "key-size-literal")])
        elif callee == "hashlib.file_digest":
            # Standard API exposes an explicit stream digest selector.
            # File object and digest are positional-only; no file is opened.
            if len(node.args)!=2 or any(isinstance(arg,ast.Starred) for arg in node.args) or node.keywords:
                unresolved.add((filename,node.lineno,node.col_offset))
                return
            selected=node.args[1]
            argument=resolve(selected,env) or digest_selector_subscript(selected,env)
        elif callee in ("hashlib.new", "hmac.new", "hmac.digest"):
            # Dynamic * and ** may provide or conflict with the algorithm,
            # including when a literal explicit keyword is also present. Do
            # not infer a provider default or choose either duplicate value.
            is_mac = callee in ("hmac.new", "hmac.digest")
            one_shot = callee == "hmac.digest"
            selected_name = "digest" if one_shot else "digestmod" if is_mac else "name"
            positions = ("key", "msg", selected_name) if is_mac else ("name", "data")
            keywords = [kw.arg for kw in node.keywords]
            if (len(node.args) > len(positions) or any(isinstance(arg, ast.Starred) for arg in node.args)
                    or None in keywords or len(set(keywords)) != len(keywords)
                    or set(positions[:len(node.args)]).intersection(keywords)
                    or (is_mac and (set(keywords).difference(positions) or not node.args and "key" not in keywords))
                    or (one_shot and set(positions) != set(positions[:len(node.args)]) | set(keywords))):
                unresolved.add((filename, node.lineno, node.col_offset))
                return
            selected_index = positions.index(selected_name)
            selected = node.args[selected_index] if len(node.args) > selected_index else next(
                (kw.value for kw in node.keywords if kw.arg == selected_name), None)
            argument = (resolve(selected, env) or digest_selector_subscript(selected, env)) if selected is not None else None
        elif callee in CRYPTO_HASH_CONSTRUCTORS:
            algorithm = CRYPTO_HASH_CONSTRUCTORS[callee]
        else:
            algorithm = {"hashlib.md5": "MD5", "hashlib.sha1": "SHA-1",
                         "hashlib.sha224": "SHA-224", "hashlib.sha256": "SHA-256", "hashlib.sha384": "SHA-384", "hashlib.sha512": "SHA-512",
                         "hashlib.sha3_224": "SHA3-224"}.get(callee)
        if not api and argument and (argument["kind"] == "literal" or
                callee in ("hmac.new", "hmac.digest", "hashlib.file_digest") and argument["kind"] == "symbol" and argument["value"].startswith("hashlib.")):
            label = argument["value"].removeprefix("hashlib.") if argument["kind"] == "symbol" else argument["value"]
            algorithm = HASHES.get(label.replace("_", "").replace("-", "").lower())
        if callee in ("hmac.new", "hmac.digest"):
            algorithm = {"MD5": "HMAC-MD5", "SHA-1": "HMAC-SHA1", "SHA-256": "HMAC-SHA256", "SHA-512":"HMAC-SHA512"}.get(algorithm)
        if not algorithm:
            unresolved.add((filename, node.lineno, node.col_offset))
            return
        # Preserve the construction marker when several fields share long constant traces.
        dictionary_steps = [step for step in kdf_trace if step["kind"] in ("kdf-dictionary-constant", "kdf-factory-return")]
        if dictionary_steps:
            kdf_trace = [step for step in kdf_trace if step["kind"] not in ("kdf-dictionary-constant", "kdf-factory-return")] + list({step["kind"]: step for step in dictionary_steps}.values())
        context = [step for trace in runtime.get("contextTraces", []) for step in trace]
        # Source-only direct consumption of a known primitive result. We do
        # not infer semantic purpose from variable names, and reject dynamic
        # arguments or opaque outer consumers. The trace is intersected across
        # all modeled paths to this site.
        consumer = consumer_evidence(node, env, callee, parents, immediate_next, resolve, mutated_roots, evidence)
        trace = binding["trace"] + context + (argument["trace"] if argument else []) + kdf_trace + consumer + [evidence(node, "call")]
        trace = value("evidence", None, trace)["trace"]
        # For fixed digest constructors, display text may be re-used only
        # from the actual callable token, never from nested argument calls or
        # literal data with the same algorithm spelling. Keep the full AST
        # call span and its start independent of this projection constraint.
        matched_text, display_span = call_display(
            node, callee, api,
            selected if callee in ("hashlib.new", "hashlib.file_digest", "hmac.new", "hmac.digest") else None,
            syntax_text, coordinate)
        calls.append({
            "path": filename,
            "algorithm": algorithm, "resolvedCallee": callee,
            "start": coordinate(node), "end": coordinate(node, True),
            "matchedText": matched_text,
            **({"displaySpan": display_span} if display_span is not None else {}),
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

        if (project and project.invalidated) or importer.split(".")[0] in mutated_roots():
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

        if (project and project.invalidated) or "builtins" in mutated_roots():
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
        if target["kind"] == "symbol" and target_name.split(".")[0] in mutated_roots():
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
    baseline_scan = [False]
    nested_lexical_scope = [False]
    nested_digest_declarations = set()
    nested_allowed_cache = {}
    escaping_nested_cache = {}
    closure_consumer_cache = {}
    closure_values = {}
    closure_authority_cache = [None]

    def escaping_nested_captures(node):
        # A deliberately small returned-closure lane. One straight-line
        # factory returns exactly one local definition. Capture cells are
        # read at that final return, not at definition time. No sibling
        # closure, nonlocal/global writes, mutable captured object, or
        # uncontrolled consumer is admitted.
        if node in escaping_nested_cache:
            return escaping_nested_cache[node]
        escaping_nested_cache[node] = None
        outer = parents.get(node)
        if (not isinstance(node, ast.FunctionDef) or not isinstance(outer, ast.FunctionDef)
                or not isinstance(parents.get(outer), ast.Module) or node not in outer.body
                or outer.decorator_list or node.decorator_list or getattr(outer,"type_params",())
                or getattr(node,"type_params",()) or node.returns is not None
                or node.args.defaults or any(x is not None for x in node.args.kw_defaults)
                or node.args.vararg or node.args.kwarg or outer.args.vararg or outer.args.kwarg):
            return None
        if (not outer.body or not isinstance(outer.body[-1],ast.Return) or
                not isinstance(outer.body[-1].value,ast.Name) or outer.body[-1].value.id != node.name
                or sum(isinstance(item,ast.FunctionDef) for item in outer.body) != 1 or len(outer.body)>64):
            return None
        helper_params = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        if any(arg.annotation is not None for arg in helper_params):
            return None
        outer_params = outer.args.posonlyargs + outer.args.args + outer.args.kwonlyargs
        outer_local = {arg.arg for arg in outer_params}
        if node.name in outer_local:
            return None
        outer_local.add(node.name)
        def simple(expr):
            while isinstance(expr,ast.Attribute):
                expr=expr.value
            return isinstance(expr,(ast.Name,ast.Constant))
        for expr in outer.args.defaults + outer.args.kw_defaults:
            if expr is not None and not simple(expr):
                return None
        for statement in outer.body[:-1]:
            if statement is node or isinstance(statement,ast.Pass) or (
                    isinstance(statement,ast.Expr) and isinstance(statement.value,ast.Constant)
                    and type(statement.value.value) is str):
                continue
            if isinstance(statement,ast.Assign):
                targets, expr=statement.targets,statement.value
            elif isinstance(statement,ast.AnnAssign) and statement.value is not None:
                targets, expr=[statement.target],statement.value
            else:
                return None
            if (not simple(expr) or any(not isinstance(target,ast.Name) or target.id==node.name for target in targets)):
                return None
            # Never alias or otherwise consume the child function in factory.
            if any(isinstance(child,ast.Name) and child.id==node.name for child in ast.walk(expr)):
                return None
            outer_local.update(target.id for target in targets)
        helper_local=set().union(*(names_written(statement) for statement in node.body)) if node.body else set()
        helper_local.update(arg.arg for arg in helper_params)
        captures=set()
        count=0
        for statement in node.body:
            for item in ast.walk(statement):
                count+=1
                if count>1024:
                    return None
                if (isinstance(item,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda,ast.ListComp,
                                    ast.SetComp,ast.DictComp,ast.GeneratorExp,ast.Yield,ast.YieldFrom,ast.Await,
                                    ast.Global,ast.Nonlocal))
                        or isinstance(item,(ast.Attribute,ast.Subscript)) and isinstance(item.ctx,(ast.Store,ast.Del))
                        or isinstance(item,ast.ImportFrom) and any(a.name=="*" for a in item.names)
                        or isinstance(item,ast.Name) and item.id in ("globals","locals","vars","exec","eval","__import__")):
                    return None
                if isinstance(item,ast.Name) and isinstance(item.ctx,ast.Load) and item.id in outer_local and item.id not in helper_local:
                    captures.add(item.id)
        if node.name in captures:
            return None
        escaping_nested_cache[node]=frozenset(captures)
        return escaping_nested_cache[node]


    await_authority_cache = [None]

    def returned_closure_authority(await_mode=False):
        cache=await_authority_cache if await_mode else closure_authority_cache
        if cache[0] is not None:
            return cache[0]
        cache[0]=False
        if len(parents)>12000:
            return False
        hazards={"globals","locals","vars","exec","eval","__import__","import_module","modules",
                 "__dict__","__globals__","__builtins__","__getattribute__","__setattr__","__delattr__"}
        aliases={};approved=set();factories=set()
        for item in tree.body:
            if (await_mode and isinstance(item,ast.AsyncFunctionDef) and not item.decorator_list
                    or not await_mode and isinstance(item,ast.FunctionDef) and any(escaping_nested_captures(child) is not None
                    for child in item.body if isinstance(child,ast.FunctionDef))):
                name=item.name
                if integer_writes.get(name,0):
                    continue
                collision=False
                for ref in parents:
                    if ref is item:
                        continue
                    if (isinstance(ref,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.ExceptHandler,
                                       ast.MatchAs,ast.MatchStar)) and ref.name==name
                            or isinstance(ref,ast.arg) and ref.arg==name
                            or isinstance(ref,ast.MatchMapping) and ref.rest==name
                            or isinstance(ref,(ast.Import,ast.ImportFrom)) and any(
                                (a.asname or (a.name.split(".")[0] if isinstance(ref,ast.Import) else a.name))==name for a in ref.names)):
                        collision=True
                        break
                    if isinstance(ref,ast.Name) and ref.id==name:
                        use=parents.get(ref)
                        if not isinstance(ref.ctx,ast.Load) or not isinstance(use,ast.Call) or use.func is not ref:
                            collision=True
                            break
                if not collision:
                    factories.add(name)
        consumers=set();immediate_calls=set()
        for item in parents:
            if (isinstance(item,ast.Call) and isinstance(item.func,ast.Name) and item.func.id in factories
                    and not await_mode and returned_closure_consumer(item,False)):
                use=parents.get(item)
                if isinstance(use,ast.Assign):
                    consumers.add(use.targets[0].id)
                elif isinstance(use,ast.Call):
                    immediate_calls.add(use)
        for item in parents:
            if not isinstance(item,(ast.Import,ast.ImportFrom)):
                continue
            for alias in item.names:
                if alias.name in hazards or alias.name=="*":
                    return False
                module=alias.name if isinstance(item,ast.Import) else item.module
                if not external_provider(module,project) or getattr(item,"level",0):
                    continue
                name=alias.asname or (alias.name.split(".")[0] if isinstance(item,ast.Import) else alias.name)
                target=(module if alias.asname else module.split(".")[0]) if isinstance(item,ast.Import) else module+"."+alias.name
                if target.split(".")[0] not in provider_roots:
                    continue
                if parents.get(item) is not tree or name in aliases:
                    return False
                aliases[name]=target
                approved.add(id(alias))
        for item in parents:
            if isinstance(item,(ast.Import,ast.ImportFrom)):
                if any(id(a) not in approved and (a.asname or (a.name.split(".")[0] if isinstance(item,ast.Import) else a.name)) in aliases
                       for a in item.names):
                    return False
            elif isinstance(item,ast.arg) and item.arg in aliases:
                return False
            elif isinstance(item,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.ExceptHandler,
                                  ast.MatchAs,ast.MatchStar)) and item.name in aliases:
                return False
            elif isinstance(item,(ast.Global,ast.Nonlocal)) and set(item.names).intersection(aliases):
                return False
            elif isinstance(item,ast.MatchMapping) and item.rest in aliases:
                return False
            if (isinstance(item,ast.Attribute) and item.attr in hazards or
                    isinstance(item,ast.Constant) and type(item.value) is str and item.value in hazards):
                return False
            if not isinstance(item,ast.Name):
                continue
            if item.id in hazards:
                return False
            if item.id not in aliases:
                continue
            if not isinstance(item.ctx,ast.Load):
                return False
            expr=item;path=aliases[item.id];use=parents.get(expr)
            while isinstance(use,ast.Attribute) and use.value is expr and isinstance(use.ctx,ast.Load):
                path+="."+use.attr;expr=use;use=parents.get(expr)
            if isinstance(use,ast.Call) and use.func is expr and closed_callable_symbol(path):
                continue
            if not closed_callable_symbol(path):
                return False
            if await_mode:
                if isinstance(use,(ast.Return,ast.Yield)) and isinstance(digest_lexical_owner(use),ast.AsyncFunctionDef) and digest_lexical_owner(use).name in factories:
                    if isinstance(use,ast.Return) or (len(digest_lexical_owner(use).body)==1 and isinstance(parents.get(use),ast.Expr)):
                        continue
                call=use if isinstance(use,ast.Call) else parents.get(use) if isinstance(use,ast.keyword) else None
                if (isinstance(call,ast.Call) and isinstance(call.func,ast.Name) and call.func.id in factories
                        and isinstance(parents.get(call),ast.Await) and parents[call].value is call):
                    continue
                return False
            # Direct callable capture or direct injection into an admitted
            # factory is the only permitted provider-value transfer.
            if isinstance(use,(ast.Assign,ast.AnnAssign)) and use.value is expr:
                owner=digest_lexical_owner(use)
                if isinstance(owner,ast.FunctionDef) and owner.name in factories:
                    continue
            call=use if isinstance(use,ast.Call) else parents.get(use) if isinstance(use,ast.keyword) else None
            if isinstance(call,ast.Call) and (call in immediate_calls or
                    isinstance(call.func,ast.Name) and call.func.id in factories | consumers):
                continue
            return False
        cache[0]=True
        return True

    def returned_closure_consumer(node, require_authority=True):
        if require_authority and not returned_closure_authority():
            return False
        if node in closure_consumer_cache:
            return closure_consumer_cache[node]
        closure_consumer_cache[node]=False
        parent=parents.get(node)
        if isinstance(parent,ast.Call) and parent.func is node:
            closure_consumer_cache[node]=True
            return True
        if (not isinstance(parent,ast.Assign) or parent.value is not node or len(parent.targets)!=1
                or not isinstance(parent.targets[0],ast.Name)):
            return False
        target=parent.targets[0];name=target.id;owner=digest_lexical_owner(parent)
        if (not isinstance(owner,(ast.Module,ast.FunctionDef,ast.AsyncFunctionDef)) or integer_writes.get(name)!=1
                or project and (project.invalidated or isinstance(owner,ast.Module) and len(project.sources)!=1)):
            return False
        direct=0
        for count,item in enumerate(parents,1):
            if count>12000:
                return False
            if isinstance(item,ast.Name):
                if item.id in ("globals","locals","vars","exec","eval","__import__"):
                    return False
                if item.id!=name or item is target:
                    continue
                use=parents.get(item)
                if (not isinstance(item.ctx,ast.Load) or not isinstance(use,ast.Call) or use.func is not item
                        or digest_lexical_owner(item) is not owner):
                    return False
                direct+=1
            elif isinstance(item,ast.arg) and item.arg==name:
                return False
            elif isinstance(item,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.ExceptHandler,
                                  ast.MatchAs,ast.MatchStar)) and item.name==name:
                return False
            elif isinstance(item,(ast.Global,ast.Nonlocal)) and name in item.names:
                return False
            elif isinstance(item,ast.MatchMapping) and item.rest==name:
                return False
            elif isinstance(item,(ast.Import,ast.ImportFrom)) and any(
                    a.name=="*" or (a.asname or a.name.split(".")[0])==name for a in item.names):
                return False
        closure_consumer_cache[node]=bool(direct)
        return closure_consumer_cache[node]

    direct_nested_capture_names = {}

    def direct_nested_allowed(node):
        # A nested declaration is reusable only as a directly called local
        # helper with no escape. Narrow lexical capture is read at each
        # direct call in the owning scope, not declaration time.
        if node in nested_allowed_cache:
            return nested_allowed_cache[node]
        nested_allowed_cache[node] = False
        outer = parents.get(node)
        if (not isinstance(node, ast.FunctionDef) or not isinstance(outer, ast.FunctionDef)
                or node not in outer.body or not isinstance(parents.get(outer), (ast.Module, ast.ClassDef))
                or outer.decorator_list or node.decorator_list or getattr(outer, "type_params", ())
                or getattr(node, "type_params", ()) or node.returns is not None
                or node.args.defaults or any(item is not None for item in node.args.kw_defaults)
                or node.args.vararg or node.args.kwarg):
            return False
        helper_params = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        outer_params = outer.args.posonlyargs + outer.args.args + outer.args.kwonlyargs
        outer_params += [arg for arg in (outer.args.vararg, outer.args.kwarg) if arg]
        if any(arg.annotation is not None for arg in helper_params) or any(arg.arg == node.name for arg in outer_params):
            return False
        if sum(isinstance(item, ast.FunctionDef) for item in outer.body) > 8:
            return False
        outer_nodes = []
        for count, item in enumerate(ast.walk(outer), 1):
            if count > 1024:
                return False
            outer_nodes.append(item)
        if any(isinstance(item, (ast.Global, ast.Nonlocal)) or
               isinstance(item, (ast.Attribute, ast.Subscript)) and isinstance(item.ctx, (ast.Store, ast.Del))
               or isinstance(item, ast.ImportFrom) and any(a.name == "*" for a in item.names)
               or isinstance(item, ast.Name) and item.id in ("globals", "locals", "vars", "exec", "eval", "__import__")
               for item in outer_nodes):
            return False
        # No independent rebinding of this function name in the outer scope.
        if any(node.name in names_written(statement) for statement in outer.body if statement is not node):
            return False
        outer_local = set().union(*(names_written(statement) for statement in outer.body))
        outer_local.update(arg.arg for arg in outer_params)
        helper_local = set().union(*(names_written(statement) for statement in node.body))
        helper_local.update(arg.arg for arg in helper_params)
        if any(isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda,
                                 ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Yield, ast.YieldFrom, ast.Await))
               for statement in node.body for item in ast.walk(statement)):
            return False
        captures = {item.id for statement in node.body for item in ast.walk(statement)
                    if isinstance(item, ast.Name) and isinstance(item.ctx, ast.Load)
                    and item.id not in helper_local and item.id in outer_local}
        # A formal parameter can represent caller-dependent provider
        # alternatives, and the older gate intentionally withholds these
        # captures. Only local lexical cells are in this bounded extension.
        if node.name in captures or len(captures) > 16 or captures.intersection(arg.arg for arg in outer_params):
            return False
        direct_calls = 0
        for item in outer_nodes:
            if not isinstance(item, ast.Name) or item.id != node.name:
                continue
            parent = parents.get(item)
            if not isinstance(item.ctx, ast.Load) or not isinstance(parent, ast.Call) or parent.func is not item:
                return False
            scope = parent
            while scope is not None and not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                                                                 ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                scope = parents.get(scope)
            if scope is not outer:
                return False
            direct_calls += 1
        if not direct_calls:
            return False
        direct_nested_capture_names[node] = frozenset(captures)
        nested_allowed_cache[node] = True
        return True

    def invoke(node, binding, env, arguments=None, keywords=None, call_file=None, call_column=None, closure_state=None):
        if body_inventory[0]:
            return None
        if binding and binding["kind"] == "object-init":
            kind, key = binding["value"]
            expected = 0 if kind == "instance" else 1
            if len(node.args) != expected or node.keywords or any(isinstance(arg, ast.Starred) for arg in node.args):
                invalidate_receivers([value(kind, key, [])])
                skip("invalid-object-initializer-arguments")
            return None
        if not binding or binding["kind"] not in ("function", "class", "bound-method", "closure"):
            return None
        if binding["kind"] == "closure":
            owner,line,token=binding["value"]
            if owner!=filename or token not in closure_values or token in runtime.get("invalidClosures",()):
                skip("control-flow-binding-join")
                return None
            closure_state=closure_values[token]
            binding=value("function",(owner,line),binding["trace"])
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
        await_owner=parents.get(node)
        direct_await=(isinstance(function,ast.AsyncFunctionDef) and call_file==filename and
                      parents.get(function) is tree and not (project and len(project.sources)>1) and
                      returned_closure_authority(True) and
                      isinstance(await_owner,ast.Await) and await_owner.value is node and
                      isinstance(digest_lexical_owner(await_owner),ast.AsyncFunctionDef) and
                      not function.decorator_list and not any(isinstance(child,ast.Await)
                          for statement in function.body for child in ast.walk(statement)))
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
        if ((function.decorator_list and method_modes.get(line) not in ("static", "class")) or
                isinstance(function, ast.AsyncFunctionDef) and not direct_await or
                function.args.vararg or function.args.kwarg or
                any(isinstance(child, (ast.Global, ast.Nonlocal, ast.Yield, ast.YieldFrom,
                                       ast.AsyncFunctionDef, ast.ClassDef)) or
                    (isinstance(child, ast.FunctionDef) and not direct_nested_allowed(child)
                     and escaping_nested_captures(child) is None) or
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
        bound = bind_invocation_arguments(function, node, arguments, keywords, defaults, skip)
        if bound is None:
            return None
        positional, supplied, captured, parameters = bound
        local = set().union(*(names_written(statement) for statement in function.body)) if function.body else set()
        local.update(arg.arg for arg in parameters)
        inner = {name: item for name, item in global_scope.items() if name not in local}
        if direct_nested_allowed(function):
            # This checker accepts only direct lexical calls, not aliases.
            # Read late-bound cells in the caller's current path environment.
            # Unknown captures mask the corresponding module global.
            for name in direct_nested_capture_names.get(function, ()):
                inner.pop(name, None)
                item = env.get(name)
                if (item and (item["kind"] in ("literal", "integer", "byte-literal") or
                              item["kind"] == "symbol" and closed_callable_symbol(item["value"]))
                        and live_iterator_member(item)):
                    inner[name] = value(item["kind"], item["value"], item["trace"] + [evidence(function, "assignment")])
        if closure_state is not None:
            for name,capture in closure_state.items():
                # Unknown captured values shadow same-named module globals.
                inner.pop(name,None)
                if capture:
                    inner[name]=value(capture["kind"],capture["value"],
                                      binding["trace"]+capture["trace"]+[evidence(function,"returned-closure-capture")])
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
        # A consumed returned closure is an explicitly modeled call even
        # when its payload argument is unknown. Distinguish captured-provider
        # alternatives from unrelated data-value uncertainty.
        rooted_calls.append(True if closure_state is not None and not baseline_scan[0] else
                            rooted_calls[-1] if rooted_calls else not unbound_parameter)
        stack.append(edge)
        context_traces = runtime.setdefault("contextTraces", [])
        context_traces.append(binding["trace"])
        frames = runtime.setdefault("methodFrames", [])
        nested_direct = direct_await or closure_state is not None or direct_nested_allowed(function) or bool(frames and frames[-1].get("nested_direct"))
        owns_nested = any(direct_nested_allowed(child) or escaping_nested_captures(child) is not None
                          for child in function.body if isinstance(child, ast.FunctionDef))
        nested_authority = nested_direct or owns_nested or bool(frames and frames[-1].get("nested_authority"))
        frames.append(dict(anchor=method_classes.get(line) if line in method_cells and "__class__" not in local else None,
                           first=positional[0].arg if positional else None, env=inner, constructor=bool(constructor),
                           callable_parameters={arg.arg for arg in parameters}, nested_direct=nested_direct,
                           owns_nested_direct=owns_nested, nested_authority=nested_authority))
        frame = InvocationFrame(stack, rooted_calls, context_traces, frames)
        falls_through, exits = frame.analyze(block, function.body, inner)
        # Implicit None, an unsupported exit, or possible nontermination cannot
        # supply a trusted reusable return-value summary.
        returned = exits.get("return")
        result = returned if not falls_through and set(exits) == {"return"} else None
        if returned and not result:
            note_join(binding_scope(returned))
        if result:
            if result["kind"] == "closure-template":
                helper=definitions.get(result["value"][1])
                captures=escaping_nested_captures(helper) if helper is not None else None
                if captures is None or call_file!=filename or not returned_closure_consumer(node):
                    return None
                final={}
                for name in captures:
                    item=inner.get(name)
                    if (not item or item["kind"] not in ("symbol","literal","integer","byte-literal")
                            or item["kind"]=="symbol" and not closed_callable_symbol(item["value"])
                            or not live_iterator_member(item)):
                        final[name]=None
                    else:
                        final[name]=item
                token=object()
                closure_values[token]=final
                return value("closure",(filename,helper.lineno,token),binding["trace"]+result["trace"]+
                             [evidence(node,"returned-closure",call_file)])
            if result["kind"] == "kdf-dictionary":
                if not safe_kdf_factory(function, env):
                    return None
                dictionary_factories.setdefault(result["value"], set()).add((filename, function.lineno))
                return value(result["kind"], result["value"], binding["trace"] + result["trace"] + [evidence(node, "kdf-factory-return", call_file)])
            returned_value=value(result["kind"],result["value"],binding["trace"]+result["trace"]+
                                 [evidence(node,"direct-await-return" if direct_await else "return-call",call_file)])
            # Direct lexical await of a known same-file factory with no
            # further await/yield can expose an immutable returned scalar or
            # callable identity. Stored coroutines, gather, scheduling,
            # mutable returned state and indirect await remain unresolved.
            if direct_await and (returned_value["kind"] in ("literal","integer","byte-literal")
                    or returned_value["kind"]=="symbol" and closed_callable_symbol(returned_value["value"])):
                await_snapshots[(id(env),id(await_owner))]=(env,returned_value)
            return returned_value
        return None

    def invalidate_target(target, env):
        if isinstance(target, ast.Name):
            env.pop(target.id, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for item in target.elts:
                invalidate_target(item, env)
        elif isinstance(target, ast.Starred):
            invalidate_target(target.value, env)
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

    def joined_expression_value(first, other):
        # A conditional expression may export an unchanged immutable scalar
        # or direct symbol only. Never unify distinct receiver instances,
        # returned containers, or unmodeled callable state.
        if (first and other and first["kind"] in ("symbol", "literal", "integer", "byte-literal")
                and identity(first) == identity(other) and live_iterator_member(first)):
            return value(first["kind"], first["value"], first["trace"] + other["trace"])
        note_join(max(binding_scope(first), binding_scope(other)))
        return None

    def expression_result(node, env, result):
        # Keep the environment alive; id recycling must not supply another
        # invocation's branch value.
        if result and (result["kind"] not in ("symbol", "literal", "integer", "byte-literal") or
                       not live_iterator_member(result)):
            result = None
        expression_snapshots[(id(env), id(node))] = (env, result)


    def expression_branch(node, env, conditional):
        runtime["steps"] += 1
        if runtime["steps"] > 20000:
            runtime["limitReached"] = True
            expression_result(node, env, None)
            return
        if isinstance(node, ast.IfExp):
            expression(node.test, env, conditional)
            truth = constant_truth(node.test)
            if truth is not None:
                chosen = node.body if truth else node.orelse
                expression(chosen, env, conditional)
                expression_result(node, env, resolve(chosen, env))
                return
            branch_token = object()
            arms = []
            for side, chosen in ((True, node.body), (False, node.orelse)):
                local = dict(env)
                aes_branches.append((branch_token, side))
                try:
                    expression(chosen, local, True)
                    arms.append((local, resolve(chosen, local)))
                finally:
                    aes_branches.pop()
            join_continuing(env, [local for local, _ in arms])
            if lexical_condition(node.test):
                result = joined_expression_value(arms[0][1], arms[1][1])
            else:
                note_join(max(binding_scope(arms[0][1]), binding_scope(arms[1][1])))
                result = None
            expression_result(node, env, result)
            return
        # Boolean operators return operands, not coerced booleans. Keep one
        # joined stopped state and one still-evaluating state; no path product.
        if len(node.values) > 64:
            runtime["limitReached"] = True
            skip("control-flow-expression-budget")
            expression_result(node, env, None)
            for name in names_written(node):
                env.pop(name, None)
            return
        current = env
        stopped = None
        result = None
        uncertain = False
        tokens = 0
        try:
            for index, operand in enumerate(node.values):
                runtime["steps"] += 1
                if runtime["steps"] > 20000:
                    runtime["limitReached"] = True
                    expression_result(node, env, None)
                    return
                expression(operand, current, conditional or uncertain)
                observed = resolve(operand, current)
                truth = constant_truth(operand)
                last = index + 1 == len(node.values)
                stops = truth is False if isinstance(node.op, ast.And) else truth is True
                if last or stops:
                    if stopped is None:
                        stopped, result = dict(current), observed
                    else:
                        join_continuing(stopped, [stopped, current])
                        result = joined_expression_value(result, observed)
                    break
                if truth is None:
                    direct_symbol = isinstance(operand, ast.Attribute) and observed and observed["kind"] == "symbol"
                    root = operand
                    while isinstance(root, ast.Attribute):
                        root = root.value
                    if not (lexical_condition(operand) or direct_symbol and isinstance(root, ast.Name) or
                            isinstance(operand, (ast.IfExp, ast.BoolOp)) and observed):
                        note_join(binding_scope(observed))
                        observed = None
                    if stopped is None:
                        stopped, result = dict(current), observed
                    else:
                        join_continuing(stopped, [stopped, current])
                        result = joined_expression_value(result, observed)
                    current = dict(current)
                    uncertain = True
                    aes_branches.append((object(), True))
                    tokens += 1
            if stopped is not None:
                env.clear()
                env.update(stopped)
            expression_result(node, env, result)
        finally:
            for _ in range(tokens):
                aes_branches.pop()

    def simple_scheduler(node, binding, env):
        kind = identity(binding)
        if (kind not in (("symbol", "asyncio.run"), ("symbol", "asyncio.gather"))
                or "asyncio" in mutated_roots() or not closed_stdlib_namespace("asyncio")
                or node.keywords or not (0 < len(node.args) <= 8)
                or project and len(project.sources)>1):
            return None
        parent = parents.get(node)
        gather = kind == ("symbol", "asyncio.gather")
        if gather:
            if not (isinstance(parent, ast.Await) and parent.value is node and
                    isinstance(digest_lexical_owner(parent), ast.AsyncFunctionDef)):
                return None
        elif len(node.args) != 1 or digest_lexical_owner(node) is not tree:
            return None
        if not returned_closure_authority(True):
            return None
        results = []
        for arg in node.args:
            if not isinstance(arg, ast.Call) or arg.args or arg.keywords:
                return None
            factory = resolve(arg.func, env)
            if (not factory or factory["kind"] != "function" or factory["value"][0] != filename):
                return None
            fn = definitions.get(factory["value"][1])
            if (not isinstance(fn, ast.AsyncFunctionDef) or fn.decorator_list or
                    fn.args.args or fn.args.posonlyargs or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg or
                    parents.get(fn) is not tree or len(fn.body) != 1 or not isinstance(fn.body[0], ast.Return)
                    or not isinstance(fn.body[0].value, (ast.Name, ast.Attribute))):
                return None
            item = resolve(fn.body[0].value, global_scope)
            if (not item or item["kind"] != "symbol" or not closed_callable_symbol(item["value"])
                    or item["value"].split(".")[0] in mutated_roots()):
                return None
            results.append(value(item["kind"], item["value"], item["trace"] +
                                 factory["trace"] + [evidence(node, "return-call")]))
        if not gather:
            return results[0]
        # Result order is argument order, not scheduling order. Expose only
        # direct unpacking at this await expression, never a mutable tuple alias.
        assignment = parents.get(parent)
        if (not isinstance(assignment, ast.Assign) or len(assignment.targets) != 1
                or not isinstance(assignment.targets[0], (ast.Tuple, ast.List))
                or len(assignment.targets[0].elts) != len(results)
                or any(not isinstance(t, ast.Name) for t in assignment.targets[0].elts)):
            return None
        token = object()
        scheduled_tuple_values[token] = results
        result = value("scheduled-tuple", token, [evidence(node,"return-call")])
        await_snapshots[(id(env),id(parent))] = (env,result)
        return result

    scheduled_tuple_values = {}

    def expression(node, env, conditional):
        if node is None:
            return
        if isinstance(node,ast.Await):
            await_snapshots.pop((id(env),id(node)),None)
            expression(node.value,env,conditional)
            return
        if isinstance(node, (ast.IfExp, ast.BoolOp)):
            expression_branch(node, env, conditional)
            return
        if isinstance(node, (ast.List, ast.Tuple)):
            capture_iterator_display(node, env, conditional)
            return
        if isinstance(node, ast.Dict):
            entries = {}
            digest_entries = {} if len(node.keys) <= 64 and digest_dictionary_allowed(node) else None
            unpacking_known = True
            dependencies = set()
            for key, item in zip(node.keys, node.values):
                expression(key, env, conditional)
                expression(item, env, conditional)
                if key is None:
                    if digest_entries is not None:
                        # An unknown spread may overwrite every prior key.
                        # Subsequent explicit values establish their own keys.
                        digest_entries.clear()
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
                    if digest_entries is not None:
                        if captured and captured["kind"] == "literal":
                            digest_entries[key.value] = captured
                        else:
                            # Reuse the same proven nonescaping, constant-key
                            # map lane for a direct immutable provider binding.
                            # Do not resolve calls/receivers/dynamic selectors.
                            member = resolve(item, env) if isinstance(item, (ast.Name, ast.Attribute)) else None
                            if member and member["kind"] == "symbol" and closed_callable_symbol(member["value"]) and live_iterator_member(member):
                                digest_entries[key.value] = member
                            else:
                                digest_entries.pop(key.value, None)
                elif digest_entries is not None:
                    digest_entries.clear()
            if digest_entries is not None:
                digest_identity = object()
                digest_dictionary_values[digest_identity] = digest_entries
                digest_dictionary_snapshots[(id(env), id(node))] = (env, digest_identity)
            valid_keys = all(key is None or isinstance(key, ast.Constant) and type(key.value) is str for key in node.keys)
            known = unpacking_known and valid_keys and len(node.keys) <= 64 and len(entries) <= 64
            identity_key = (filename, len(dictionary_values))
            if known:
                dictionary_values[identity_key] = entries
                dictionary_dependencies[identity_key] = dependencies | {identity_key}
            dictionary_snapshots[(id(env), id(node))] = (env, entries if known else None, identity_key)
            return
        if isinstance(node, ast.Attribute):
            expression(node.value, env, conditional)
            observed = resolve(node, env)
            if observed and observed["kind"] == "provider-method" and node.attr in ("nonce","iv","tag"):
                state = aes_states.get(observed["value"][1])
                if state:
                    aes_emit(node,state,"parameter-read",observed,conditional)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # The first iterable is evaluated at construction even for a
            # generator expression. Iteration variables do not leak. Do not
            # execute or resolve the body of an unsupported comprehension.
            # Potential outer writes remain invalidated conservatively.
            if node.generators:
                expression(node.generators[0].iter, env, conditional)
            for name in names_written(node):
                env.pop(name, None)
            return
        if isinstance(node, ast.Lambda):
            for name in names_written(node):
                env.pop(name, None)
            return
        if isinstance(node, ast.NamedExpr):
            expression(node.value, env, conditional)
            item = resolve(node.value, env)
            # Limit new assignment-expression propagation to immutable
            # scalars and closed callable provider identities. Mutable
            # receivers/containers still lose authority.
            if not (item and (item["kind"] in ("literal", "integer", "byte-literal") or
                             item["kind"] == "symbol" and closed_callable_symbol(item["value"]))
                    and live_iterator_member(item)):
                item = None
            assign(node.target, item, env, node)
            expression_result(node, env, item)
            return
        if isinstance(node, ast.Call):
            # Evaluate child calls first so argument/return summaries are available.
            expression(node.func, env, conditional)
            for arg in node.args:
                expression(arg, env, conditional)
            for kw in node.keywords:
                expression(kw.value, env, conditional)
            binding = resolve(node.func, env)
            # A direct callable parameter may denote different constructors in
            # different modeled callers. Keep the caller-specific value for
            # return propagation, but do not label the shared source occurrence
            # as one definite AEAD constructor when its alternatives disagree.
            frames = runtime.get("methodFrames", ())
            if frames and isinstance(node.func, ast.Name) and node.func.id in frames[-1].get("callable_parameters", ()):
                site = (filename, node.lineno, coordinate(node)["column"])
                candidate = binding["value"] if binding and binding["kind"] == "symbol" and binding["value"] in (AES_HIGH, _CHACHA_AEAD) else None
                runtime.setdefault("aeadCallableParameters", {}).setdefault(site, set()).add(candidate)
            track_nested = bool(frames and frames[-1].get("nested_direct") and
                                runtime.get("kdfRootedCalls") and runtime["kdfRootedCalls"][-1])
            before_direct = len(calls)
            handled, aes_result = aes_call(node, env, binding, conditional)
            if not handled:
                inspect_call(node, env, conditional)
            if baseline_scan[0] and frames and frames[-1].get("nested_direct"):
                # Modeling a direct call within an uncalled lexical body
                # does not establish root dispatch. Preserve the existing
                # declaration-inventory marker and avoid a pseudo callchain;
                # an independently rooted row, if present, keeps its own
                # provenance when flow_result deduplicates the source site.
                declared = definitions.get(stack[-1]["functionLine"], node) if stack else node
                for item in calls[before_direct:]:
                    item["conditional"] = True
                    item["callChains"] = []
                    if not any(step["kind"] == "declared-body-only" for step in item["evidence"]):
                        if "aes" not in item or len(item["evidence"]) < 8:
                            item["evidence"].append(evidence(declared, "declared-body-only"))
            if track_nested:
                start, end = coordinate(node), coordinate(node, True)
                site = (filename, start["line"], start["column"], end["line"], end["column"])
                alternatives = tuple(sorted((item["algorithm"], item["resolvedCallee"], item.get("operation") or "")
                                     for item in calls[before_direct:] if item["path"] == filename
                                     and item["start"] == start and item["end"] == end))
                key = "nestedLexicalAlternatives" if baseline_scan[0] else "nestedDirectAlternatives"
                runtime.setdefault(key, {}).setdefault(site, set()).add(alternatives)
            if handled:
                call_values[(id(env), id(node))] = aes_result
                return
            if aes_order.frames and aes_order.frames[-1]["outputs"]:
                frame = aes_order.frames[-1]
                if binding and binding["kind"] == "symbol" and binding["value"] in (
                        "builtins.bytes","builtins.bytearray","builtins.memoryview","builtins.len","builtins.str",
                        "builtins.tuple","builtins.list","builtins.dict","builtins.set","builtins.bool","builtins.repr"):
                    frame["transforms"].add(node)
                supplied = [resolve(arg.value if isinstance(arg,ast.Starred) else arg,env) for arg in node.args]
                supplied += [resolve(kw.value,env) for kw in node.keywords]
                if isinstance(node.func,ast.Attribute):
                    supplied.append(resolve(node.func.value,env))
                escaped = {item["value"][1] for item in supplied
                           if item and item["kind"] in ("provider-instance","provider-method") and item["value"][1] in aes_states}
                if escaped:
                    frame["escapes"].add(node)
                    frame["opaque"].setdefault(frame["current"],set()).update(escaped)
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("append", "extend", "insert"):
                index = 1 if node.func.attr == "insert" else 0
                if len(node.args) == index + 1 and not node.keywords and not any(
                        isinstance(arg, ast.Starred) for arg in node.args):
                    record_iterator_mutation(resolve(node.func.value, env), resolve(node.args[index], env))
            if binding and binding["kind"] == "symbol" and binding["value"] in ("builtins.setattr", "builtins.delattr"):
                required = 3 if binding["value"] == "builtins.setattr" else 2
                if len(node.args) == required and not node.keywords and not any(isinstance(arg, ast.Starred) for arg in node.args):
                    invalidate_target(ast.Attribute(value=node.args[0], attr="<dynamic>", ctx=ast.Store()), env)
            imported = dynamic_import(node, binding, env)
            dispatched = getattr_dispatch(node, binding, env)
            proxy = super_resolution(node, binding, env)
            nested_context = bool(nested_lexical_scope[0] or frames and frames[-1].get("nested_authority"))
            opaque_reasons = ("unsupported-function", "expanded-arguments", "recursive-call", "call-budget",
                              "unavailable-module", "invalid-arguments", "receiver-state-invalidated",
                              "invalid-object-initializer-arguments")
            before_opaque = sum(skipped.get(reason, 0) for reason in opaque_reasons) if nested_context else 0
            partial = simple_partial(node, binding, env)
            scheduled = simple_scheduler(node, binding, env)
            call_values[(id(env), id(node))] = imported if imported is not None else dispatched if dispatched is not None else proxy if proxy is not None else partial if partial is not None else scheduled if scheduled is not None else invoke(node, binding, env)
            opaque_summary = nested_context and sum(skipped.get(reason, 0) for reason in opaque_reasons) > before_opaque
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
            if binding and binding["kind"] == "symbol" and binding["value"].split(".")[0] not in mutated_roots():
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
                    token = object()
                    if target in BYTE_GENERATORS:
                        requested = resolve(aes_arg(node,("size","n","nbytes"),0)[0],env)
                        if requested and requested["kind"] == "integer" and 0 <= requested["value"] <= 4096:
                            aes_lengths[token] = requested["value"]
                    call_values[(id(env), id(node))] = value("nacl-material", (origin, token), binding["trace"])
                elif target == "nacl.public.PrivateKey":
                    source, _ = material(nacl_argument(node, "private_key"), env)
                    call_values[(id(env), id(node))] = value("nacl-material", (source, object()), binding["trace"])
            if (binding and binding["kind"] == "symbol" and binding["value"] == "bcrypt.gensalt"
                    and "bcrypt" not in mutated_roots()):
                rounds = password_parameters(node, env, "bcrypt.gensalt")["rounds"]
                call_values[(id(env), id(node))] = value("bcrypt-salt", rounds, binding["trace"] + [evidence(node, "salt-generation")])
            guard_type = resolve(node.args[1], env) if len(node.args) == 2 and not node.keywords else None
            pure_type_guard = (binding and binding["kind"] == "symbol" and
                               binding["value"] in ("builtins.isinstance", "builtins.issubclass") and guard_type and
                               guard_type["kind"] == "class" and classes[guard_type["value"]]["supported"])
            known_handler = binding and (binding["kind"] in ("provider-method", "function", "class", "bound-method", "object-init", "closure") or
                                         (binding["kind"] == "symbol" and binding["value"] in
                                          ("builtins.getattr", "builtins.setattr", "builtins.delattr", "builtins.super")))
            if not pure_type_guard and (not known_handler or opaque_summary):
                escaped = [resolve(arg, env) for arg in node.args] + [resolve(kw.value, env) for kw in node.keywords]
                if isinstance(node.func, ast.Attribute):
                    escaped.append(resolve(node.func.value, env))
                if binding and binding["kind"] in ("class", "instance"):
                    escaped.append(binding)
                invalidate_receivers(escaped)
                known_direct_provider = bool(binding and binding["kind"] == "symbol" and
                    (binding["value"] in CRYPTO_APIS or binding["value"] in CRYPTO_HASH_CONSTRUCTORS or
                     binding["value"] in PROVIDER_FACTORIES or binding["value"] in BYTE_GENERATORS or
                     binding["value"] in ("hmac.new", "hmac.digest") or
                     binding["value"].startswith("hashlib.") and binding["value"].split(".", 1)[1] in MODULE_ATTRIBUTES["hashlib"]))
                await_escape = any(item and any(step["kind"] == "direct-await-return" for step in item["trace"])
                                   for item in escaped)
                if not known_direct_provider:
                    # Namespace objects can expose mutable provider members
                    # to an opaque callee even outside a nested/await model.
                    # A callable value alone keeps the previous narrow
                    # escape policy. Unwrap only literal argument containers,
                    # never inspect the body/arguments of a nested call as
                    # though its provider namespace was returned.
                    observed_roots, legacy_roots = set(), set()
                    # Module member lookup is not a bound instance method:
                    # invoking an unsupported member does not pass its
                    # originating module as an argument to the callee.
                    pending = ([resolve(arg.value if isinstance(arg, ast.Starred) else arg, env)
                                for arg in node.args] + [resolve(kw.value, env) for kw in node.keywords])
                    legacy_pending = list(escaped) if nested_context or await_escape else []
                    containers = [a.value if isinstance(a, ast.Starred) else a for a in node.args] + [kw.value for kw in node.keywords]
                    inspected = 0
                    while containers and inspected < 512:
                        expr = containers.pop(); inspected += 1
                        if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                            containers.extend(v.value if isinstance(v, ast.Starred) else v for v in expr.elts)
                        elif isinstance(expr, ast.Dict):
                            containers.extend(k for k in expr.keys if k is not None)
                            containers.extend(expr.values)
                        elif isinstance(expr, (ast.Name, ast.Attribute)):
                            pending.append(resolve(expr, env))
                    if containers:
                        # Bounded local uncertainty, not a claim that every
                        # provider in the independent project was mutated.
                        observed_roots.update(provider_roots)
                        note_join(2)
                    seen_iterators = set()
                    project_modules = set()
                    while pending:
                        item = pending.pop()
                        if not item:
                            continue
                        if item["kind"] == "module":
                            project_modules.add(item["value"])
                        elif item["kind"] == "symbol" and binding_scope(item) == 2 and (
                                item["value"] in CRYPTOGRAPHY_MODULES or item["value"] in ("hashlib", "hmac")):
                            observed_roots.add(item["value"].split(".")[0])
                        elif item["kind"] == "provider-iterator" and item["value"] not in seen_iterators:
                            seen_iterators.add(item["value"])
                            if len(seen_iterators) > 32:
                                observed_roots.update(provider_roots)
                                break
                            pending.extend(iterator_facts[item["value"]]["items"])
                    # Preserve preexisting nested/await-specific callable
                    # escape policy independently of this new namespace lane.
                    seen_iterators.clear()
                    while legacy_pending:
                        item = legacy_pending.pop()
                        if not item:
                            continue
                        if item["kind"] == "symbol" and binding_scope(item) == 2:
                            legacy_roots.add(item["value"].split(".")[0])
                        elif item["kind"] == "provider-iterator" and item["value"] not in seen_iterators:
                            seen_iterators.add(item["value"])
                            if len(seen_iterators) > 32:
                                legacy_roots.update(provider_roots)
                                break
                            legacy_pending.extend(iterator_facts[item["value"]]["items"])
                    if project and project_modules:
                        for module_name in sorted(project_modules):
                            project.escape_namespace(module_name, filename)
                        skip("control-flow-unresolved-binding")
                    if observed_roots or legacy_roots:
                        namespace_escaped_roots.update(observed_roots)
                        if project and observed_roots:
                            project.namespace_root_escape(filename, observed_roots)
                        runtime.setdefault("mutatedRoots", set()).update(legacy_roots)
                        if project and legacy_roots.intersection(MODULE_ATTRIBUTES):
                            project.invalidate()
                        observed_roots.update(legacy_roots)
                        for name, item in list(env.items()):
                            if item["kind"] == "symbol" and item["value"].split(".")[0] in observed_roots:
                                env.pop(name, None)
                        for captured in defaults.values():
                            for name, item in captured.items():
                                if item and item["kind"] == "symbol" and item["value"].split(".")[0] in observed_roots:
                                    captured[name] = None
                        skip("control-flow-binding-join")
                runtime.setdefault("invalidInstances", set()).update(runtime.get("initializing", set()))
            return
        for child in ast.iter_child_nodes(node):
            expression(child, env, conditional)

    def assignment_target_expressions(target, env, conditional, depth=0):
        # Assignment evaluates RHS first, then target addressing expressions.
        # Do not treat a stored name as a read; subscript/receiver calls remain
        # real source operations. Nested destructuring is bounded.
        if depth>20:
            skip("control-flow-binding-join")
            return
        if isinstance(target,ast.Attribute):
            expression(target.value,env,conditional)
        elif isinstance(target,ast.Subscript):
            expression(target.value,env,conditional)
            expression(target.slice,env,conditional)
        elif isinstance(target,(ast.Tuple,ast.List)):
            for item in target.elts:assignment_target_expressions(item,env,conditional,depth+1)
        elif isinstance(target,ast.Starred):
            assignment_target_expressions(target.value,env,conditional,depth+1)

    def assign(target, binding, env, node):
        if (isinstance(target, (ast.Tuple, ast.List)) and binding and binding["kind"]=="scheduled-tuple"
                and len(target.elts)==len(scheduled_tuple_values[binding["value"]])):
            for dest, item in zip(target.elts,scheduled_tuple_values[binding["value"]]):
                assign(dest,item,env,node)
            return
        if isinstance(target,(ast.Tuple,ast.List)) and binding and binding["kind"]=="provider-iterator":
            fact=iterator_facts.get(binding["value"],{})
            slots=fact.get("flatSlots")
            if slots and len(slots)==len(target.elts) and all(isinstance(t,ast.Name) for t in target.elts):
                for dest,item in zip(target.elts,slots):
                    assign(dest,item,env,node)
                return
        if isinstance(target, (ast.Tuple, ast.List)) and binding_scope(binding) == 2:
            # Destructuring is not a proven provider binding; report the
            # source evidence that cannot be propagated to its targets.
            skip("control-flow-iterator-target")
        if isinstance(target, ast.Subscript):
            record_iterator_mutation(resolve(target.value, env), binding)
        if isinstance(target, ast.Attribute):
            receiver = resolve(target.value, env)
            if receiver and receiver["kind"] == "instance" and receiver["value"] in runtime.get("initializing", set()):
                runtime["instances"][receiver["value"]][target.attr] = value(binding["kind"], binding["value"], binding["trace"] + [evidence(node, "field-initialization")]) if binding else None
                return
        invalidate_target(target, env)
        if isinstance(target, ast.Name) and binding:
            env[target.id] = value(binding["kind"], binding["value"],
                                   binding["trace"] + [evidence(node, "assignment")])


    provider_roots = {callee.split(".")[0] for callee in CRYPTO_APIS} | {"hashlib", "hmac"}

    joins = BindingJoins(iterator_facts, provider_roots, skip)
    binding_scope = joins.binding_scope
    merge_exits = joins.merge_exits

    note_lost_iterator_binding = joins.note_lost_iterator_binding

    charged_iterator_step = lexical.charged_iterator_step

    def iterator_provider_hint(node, env):
        """Look for modeled provider values, never take a hint as a binding."""
        pending = [(node, env)]
        while pending:
            current, local = pending.pop()
            if not charged_iterator_step():
                return False
            if isinstance(current, (ast.Name, ast.Attribute, ast.Call, ast.List, ast.Tuple)):
                if binding_scope(resolve(current, local)) == 2:
                    return True
                if isinstance(current, (ast.List, ast.Tuple)):
                    pending.extend((item, local) for item in current.elts)
            elif isinstance(current, ast.Set):
                pending.extend((item, local) for item in current.elts)
            elif isinstance(current, ast.Dict):
                pending.extend(((key if key is not None else item), local) for key, item in zip(current.keys, current.values))
            elif isinstance(current, (ast.Starred, ast.NamedExpr)):
                pending.append((current.value, local))
            elif isinstance(current, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                yielded = current.key if isinstance(current, ast.DictComp) else current.elt
                root = yielded
                while isinstance(root, (ast.Attribute, ast.Subscript)):
                    root = root.value
                shadowed = set()
                reaching_iterator = None
                for generator in current.generators:
                    local_targets = names_written(generator.target)
                    if isinstance(root, ast.Name) and root.id in local_targets:
                        # An explicitly yielded loop variable can carry a
                        # provider from its iterable. Track the possibility
                        # without assuming the comprehension ran or applying
                        # its binding to any result.
                        reaching_iterator = (generator.iter, {
                            name: item for name, item in local.items() if name not in shadowed})
                    shadowed.update(local_targets)
                if reaching_iterator:
                    pending.append(reaching_iterator)
                pending.append((yielded, {name: item for name, item in local.items() if name not in shadowed}))
            elif isinstance(current, ast.IfExp):
                pending.extend(((current.body, local), (current.orelse, local)))
            elif isinstance(current, ast.BinOp) and isinstance(current.op, (ast.Add, ast.Mult)):
                pending.extend(((current.left, local), (current.right, local)))
            elif isinstance(current, ast.Subscript):
                pending.append((current.value, local))
        return False

    def capture_iterator_display(node, env, conditional):
        # Capture each actual display slot at its source evaluation point.
        # E.g. [alias, (alias := other)] cannot be resolved by looking up
        # both names after evaluating the display. No loop is run or unrolled.
        bounded = len(node.elts) <= iterator_limit
        plain = not any(isinstance(item, ast.Starred) for item in node.elts)
        slots = []
        scope = 0
        for element in node.elts:
            if not charged_iterator_step():
                return
            hint_before = (isinstance(element, (ast.Starred, ast.ListComp, ast.SetComp, ast.DictComp,
                                               ast.GeneratorExp, ast.IfExp, ast.NamedExpr, ast.BinOp, ast.Subscript))
                           and iterator_provider_hint(element, env))
            expression(element, env, conditional)
            if runtime["limitReached"]:
                return
            item = resolve(element, env)
            if hint_before or binding_scope(item) == 2:
                scope = 2
            elif not item and isinstance(element, (ast.Tuple, ast.List)):
                if iterator_provider_hint(element, env):
                    scope = 2
            if bounded:
                slots.append(item)
        direct_singleton = (plain and len(node.elts) == 1 and
                            isinstance(parents.get(node), ast.For) and parents[node].iter is node)
        parent = parents.get(node)
        assigned_list = (isinstance(node, ast.List) and isinstance(parent, (ast.Assign, ast.AnnAssign))
                         and parent.value is node)
        literals=slots if bounded and plain and literal_sequence_allowed(node) and all(
            item and item["kind"]=="literal" for item in slots) else None
        unpack_target=parent.targets[0] if isinstance(parent,ast.Assign) and parent.value is node and len(parent.targets)==1 else None
        flat_slots=(slots if isinstance(node,ast.Tuple) and bounded and plain and isinstance(unpack_target,(ast.Tuple,ast.List))
                    and len(unpack_target.elts)==len(slots) and all(isinstance(t,ast.Name) for t in unpack_target.elts)
                    and len({t.id for t in unpack_target.elts})==len(slots) and all(
                    item and item["kind"]=="symbol" and item["value"].startswith("hashlib.")
                    and item["value"].split(".",1)[1] in MODULE_ATTRIBUTES["hashlib"]
                    and item["value"] not in ("hashlib.pbkdf2_hmac","hashlib.scrypt","hashlib.new","hashlib.file_digest")
                    and live_iterator_member(item) for item in slots) else None)
        if not scope and not direct_singleton and not assigned_list and not literals:
            return
        common = slots[0] if bounded and plain and slots and (scope or direct_singleton) else None
        if common and len(slots) > 1:
            # Distinct receiver identities must not be merged just because
            # method names agree. Only the same modeled provider survives.
            if common["kind"] not in ("symbol", "provider-instance", "provider-method") or (
                    binding_scope(common) != 2 or any(identity(item) != identity(common) for item in slots[1:])):
                common = None
            else:
                common = value(common["kind"], common["value"],
                               [step for item in slots for step in item["trace"]])
        token = len(iterator_facts)
        iterator_facts[token] = dict(common=common, scope=scope, count=len(node.elts) if plain else None,
                                     mutable=isinstance(node, ast.List),
                                     items=[item for item in slots if binding_scope(item) == 2],
                                     literalValues=literals,flatSlots=flat_slots)
        # Keep env alive as other source summaries do; Python can recycle ids.
        iterator_snapshots[(id(env), id(node))] = (env, token)

    def record_iterator_mutation(container, item):
        if container and container["kind"] == "provider-iterator" and binding_scope(item) == 2:
            fact = iterator_facts[container["value"]]
            if fact["mutable"]:
                # Keep possible provider exposure after insertion. A named
                # mutable list never becomes a definite iteration binding.
                fact["scope"] = 2
                if len(fact["items"]) < iterator_limit:
                    fact["items"].append(item)

    def live_iterator_member(binding):
        if binding and binding["kind"] in ("provider-instance", "provider-method"):
            return binding["value"][1] not in runtime.get("invalidProviders", ())
        if binding and binding["kind"] == "symbol":
            return binding["value"].split(".")[0] not in mutated_roots()
        return binding is not None

    note_join = joins.note_join

    join_continuing = joins.join_continuing

    without_writes = joins.without_writes

    syntax = StaticSyntax()
    static_unknown = syntax.unknown

    static_literal = syntax.static_literal

    constant_truth = syntax.constant_truth

    match_pattern = syntax.match_pattern

    def match_plan(node, env):
        # Only simple subject expressions with no source-controlled evaluation
        # are preselected. Unmodeled patterns/guards use the legacy conservative
        # compound path; do not evaluate the subject twice.
        cursor = node.subject
        while isinstance(cursor, ast.Attribute):
            cursor = cursor.value
        if (not isinstance(cursor, (ast.Name, ast.Constant)) and
                static_literal(node.subject) is static_unknown):
            return None
        subject = static_literal(node.subject)
        binding = resolve(node.subject, env)
        if (isinstance(node.subject, ast.Attribute) and
                (not binding or binding["kind"] not in ("symbol", "literal", "integer", "byte-literal"))):
            return None
        if subject is static_unknown and binding:
            if binding["kind"] in ("literal", "integer"):
                subject = binding["value"]
            elif binding["kind"] == "byte-literal":
                subject = bytes.fromhex(binding["value"])
        if len(node.cases) > 32:
            return None
        for case in node.cases:
            decision = match_pattern(case.pattern, subject)
            if decision is None:
                return None
            matched, captures = decision
            if not matched:
                continue
            if case.guard is not None:
                truth = constant_truth(case.guard)
                if truth is None or captures:
                    return None
                if not truth:
                    continue
            return case, captures, binding
        return None, (), binding

    def literal_match(node, env, conditional, history, plan):
        case, captures, binding = plan
        expression(node.subject, env, conditional)
        if case is None:
            return True, {}
        for name in captures:
            env.pop(name, None)
            if binding and live_iterator_member(binding):
                env[name] = value(binding["kind"], binding["value"], binding["trace"] + [evidence(case.pattern, "match-capture")])
        if case.guard is not None:
            expression(case.guard, env, conditional)
        return block(case.body, env, conditional, history=history)

    # Closed built-in exception ancestry; never evaluate a source exception
    # class, custom metaclass, context manager, or exception-group split.
    exception_parents = {
        "BaseException": None, "Exception": "BaseException", "ArithmeticError": "Exception",
        "ZeroDivisionError": "ArithmeticError", "LookupError": "Exception",
        "IndexError": "LookupError", "KeyError": "LookupError", "ValueError": "Exception",
        "TypeError": "Exception", "RuntimeError": "Exception", "AttributeError": "Exception",
        "AssertionError": "Exception", "ImportError": "Exception", "ModuleNotFoundError": "ImportError",
        "OSError": "Exception", "FileNotFoundError": "OSError", "PermissionError": "OSError",
    }
    exception_shadowed = None

    def exception_subtype(actual, caught):
        while actual is not None:
            if actual == caught:
                return True
            actual = exception_parents.get(actual)
        return False

    def straight_finally_plan(node, env):
        # No custom handlers, context managers, calls, mutation, or dynamic
        # control. Each assignment/return expression is a name or literal,
        # or a static attribute chain. Widen any body-written names at the
        # finalizer if an earlier expression could raise.
        if node.handlers or node.orelse or not node.finalbody:
            return False
        written = set().union(*(names_written(stmt) for stmt in node.body + node.finalbody))
        def simple(expr):
            if expr is None:
                return True
            if isinstance(expr, ast.Attribute):
                root = expr
                while isinstance(root, ast.Attribute):
                    root = root.value
                if not isinstance(root, ast.Name) or root.id in written:
                    return False
                item = resolve(expr, env)
                # Unknown property reads/descriptors could execute arbitrary
                # behavior. Only closed source-bound provider methods in
                # attribute position are admitted by this narrow lane.
                return bool(item and item["kind"] == "symbol" and
                            closed_callable_symbol(item["value"]) and live_iterator_member(item))
            return isinstance(expr, (ast.Name, ast.Constant))
        def section(nodes):
            return len(nodes) <= 16 and all(
                isinstance(stmt, ast.Pass) or isinstance(stmt, ast.Return) and simple(stmt.value)
                or isinstance(stmt, ast.Assign) and all(isinstance(t, ast.Name) for t in stmt.targets) and simple(stmt.value)
                for stmt in nodes)
        return section(node.body) and section(node.finalbody)

    def straight_finally(node, env, conditional, history):
        entry = dict(env)
        body = dict(env)
        falls, exits = block(node.body, body, True, history=history)
        writes = set().union(*(names_written(stmt) for stmt in node.body))
        final = without_writes(entry, writes)
        # A finalizer can see partially initialized state after an implicit
        # exception. Do not take its return value from the normal body
        # environment. Its independent final writes can still be recovered.
        final_falls, final_exits = block(node.finalbody, final, True, history=history)
        if not final_falls:
            # A final return overrides pre-existing explicit/implicit exit.
            return False, final_exits
        if falls:
            # Preserve normal body values not touched by finalizer.
            final_writes = set().union(*(names_written(stmt) for stmt in node.finalbody))
            env.clear()
            env.update(body)
            for name in final_writes:
                env.pop(name, None)
                if name in final:
                    env[name] = final[name]
        merge_exits(exits, final_exits)
        return falls, exits

    def exception_plan(node):
        nonlocal exception_shadowed
        if node.finalbody or not node.handlers or len(node.handlers) > 16:
            return None
        if exception_shadowed is None:
            exception_shadowed = names_written(tree) | {item.arg for item in ast.walk(tree) if isinstance(item, ast.arg)}
            exception_shadowed.update(item.name for item in ast.walk(tree)
                                      if type(item).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple"))
            if any(isinstance(item, ast.ImportFrom) and any(alias.name == "*" for alias in item.names)
                   or isinstance(item, ast.Name) and item.id in ("globals", "locals", "vars", "exec", "eval", "__import__")
                   for item in ast.walk(tree)):
                exception_shadowed.update(exception_parents)
        if "builtins" in mutated_roots():
            return None
        def names(expr):
            items = expr.elts if isinstance(expr, ast.Tuple) else [expr]
            if not items or len(items) > 16:
                return None
            if any(not isinstance(item, ast.Name) or item.id not in exception_parents or item.id in exception_shadowed
                   for item in items):
                return None
            return tuple(item.id for item in items)
        planned = []
        caught = []
        for handler in node.handlers:
            types = ("BaseException",) if handler.type is None else names(handler.type)
            if types is None:
                return None
            # An earlier built-in supertype catches this entire handler.
            if not all(any(exception_subtype(actual, prior) for prior in caught) for actual in types):
                planned.append((handler, types))
            caught.extend(types)
        direct_raise = None
        if len(node.body) == 1 and isinstance(node.body[0], ast.Raise):
            statement = node.body[0]
            expr = statement.exc
            if (isinstance(expr, ast.Call) and not expr.keywords and len(expr.args) <= 4 and
                    all(isinstance(arg, ast.Constant) for arg in expr.args)):
                expr = expr.func
            # Exclude exceptions with specialized constructor/errno dispatch.
            simple = {"Exception", "ValueError", "TypeError", "RuntimeError", "AttributeError", "KeyError",
                      "IndexError", "AssertionError", "ZeroDivisionError", "LookupError", "ArithmeticError"}
            if (isinstance(expr, ast.Name) and expr.id in simple and expr.id not in exception_shadowed and
                    (statement.cause is None or isinstance(statement.cause, ast.Constant) and statement.cause.value is None)):
                direct_raise = expr.id
        return planned, direct_raise

    def try_except(node, env, conditional, history, plan):
        planned, direct_raise = plan
        entry = dict(env)
        body = dict(entry)
        body_falls, body_exits = block(node.body, body, True, history=history)
        escapes = dict(body_exits)
        continuing = []
        normal_continues = False
        if body_falls:
            else_falls, else_exits = block(node.orelse, body, True, history=history)
            merge_exits(escapes, else_exits)
            if else_falls:
                normal_continues = True
                continuing.append(body)
        # An implicit exception may follow any write in the protected body.
        # Its handler starts from a widened entry, never its normal suffix.
        handler_entry = without_writes(entry, set().union(*(names_written(stmt) for stmt in node.body)))
        if direct_raise is not None:
            selected = next(((handler, types) for handler, types in planned
                             if any(exception_subtype(direct_raise, caught) for caught in types)), None)
            planned = [selected] if selected else []
            if selected:
                escapes.pop("raise", None)
        uncertain_continuation = False
        for handler, _ in planned:
            local = dict(handler_entry)
            if handler.name:
                local.pop(handler.name, None)
            falls, handler_exits = block(handler.body, local, True, history=history)
            # The exception target is deleted when this handler exits.
            if handler.name:
                local.pop(handler.name, None)
                for kind in ("break", "continue"):
                    if kind in handler_exits:
                        handler_exits[kind].pop(handler.name, None)
            merge_exits(escapes, handler_exits)
            if falls:
                if normal_continues or direct_raise is not None:
                    continuing.append(local)
                else:
                    # Do not create a reachable suffix merely from a
                    # hypothetical implicit exception after a proven transfer.
                    uncertain_continuation = True
        if uncertain_continuation:
            skip("control-flow-unmodeled-exit")
            escapes["unknown"] = None
        if continuing:
            join_continuing(env, continuing)
        return bool(continuing), escapes

    reaches_back_edge = syntax.reaches_back_edge

    def loop(node, env, conditional, history):
        for_loop = isinstance(node, (ast.For, ast.AsyncFor))
        entry = dict(env)
        common_target = None
        iterator_scope = 0
        always, never, enters_at_least_once, once = False, False, False, False
        if for_loop:
            iterator = node.iter
            scope_hint = (not isinstance(iterator, (ast.List, ast.Tuple)) and
                          iterator_provider_hint(iterator, entry))
            expression(iterator, entry, conditional)
            iterable = resolve(iterator, entry)
            fact = iterator_facts[iterable["value"]] if iterable and iterable["kind"] == "provider-iterator" else None
            iterator_scope = max(2 if scope_hint else 0, fact["scope"] if fact else 0)
            if isinstance(node, ast.AsyncFor) and isinstance(iterator, ast.Call) and not iterator.args and not iterator.keywords:
                # Model only an explicitly consumed, local, plain one-yield
                # async generator. A value cannot be generalized from a
                # scheduled, stored, decorated or cross-module generator.
                factory = resolve(iterator.func, entry)
                fn = definitions.get(factory["value"][1]) if factory and factory["kind"]=="function" and factory["value"][0]==filename else None
                if (isinstance(fn,ast.AsyncFunctionDef) and not fn.decorator_list and parents.get(fn) is tree
                        and not (project and len(project.sources)>1)
                        and not (fn.args.args or fn.args.posonlyargs or fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg)
                        and len(fn.body)==1 and isinstance(fn.body[0],ast.Expr) and isinstance(fn.body[0].value,ast.Yield)
                        and isinstance(fn.body[0].value.value,(ast.Name,ast.Attribute))
                        and returned_closure_authority(True)):
                    item=resolve(fn.body[0].value.value,global_scope)
                    if item and item["kind"]=="symbol" and closed_callable_symbol(item["value"]) and live_iterator_member(item):
                        common_target=item
                        iterator_scope=2
                        once=True
            if isinstance(node, ast.For):
                # A named mutable list may have been changed or exposed. A
                # fresh display or tracked immutable tuple keeps its slots.
                reliable = fact and (isinstance(iterator, ast.List) or not fact["mutable"])
                if reliable and live_iterator_member(fact["common"]):
                    common_target = fact["common"]
                count = fact["count"] if reliable else None
                if isinstance(iterator, (ast.Tuple, ast.List, ast.Set)) and not any(
                        isinstance(item, ast.Starred) for item in iterator.elts):
                    count = len(iterator.elts)
                elif isinstance(iterator, ast.Dict) and all(key is not None for key in iterator.keys):
                    count = len(iterator.keys)
                if count is not None:
                    never = count == 0
                    enters_at_least_once = count > 0
                    once = count == 1
        else:
            truth = constant_truth(node.test)
            always, never = truth is True, truth is False
            expression(node.test, entry, conditional)

        if never:
            # The first iterator/test evaluation occurred, but no body writes
            # or assignment to the iteration target have occurred.
            env.clear()
            env.update(entry)
            return block(node.orelse, env, conditional, history=history)

        possibly_repeated = not once and reaches_back_edge(node.body)
        body_env = dict(entry)
        if possibly_repeated:
            body_writes = set().union(*(names_written(statement) for statement in node.body))
            if not for_loop:
                body_writes.update(names_written(node.test))
            # At most one abstract body pass. Loop-carried writes can alter
            # bindings before later iterations; do not assume first-entry
            # values after widening. Report loss of known provider evidence.
            if common_target and isinstance(node.target, ast.Name):
                # The same modeled target overwrites this slot each iteration.
                body_writes.discard(node.target.id)
            body_env = without_writes(entry, body_writes, "control-flow-loop-state")
        if for_loop:
            if common_target and isinstance(node.target, ast.Name):
                target_value = value(common_target["kind"], common_target["value"],
                                     common_target["trace"] + [evidence(node, "bounded-iterator-target")])
                assign(node.target, target_value, body_env, node)
            else:
                if iterator_scope == 2:
                    skip("control-flow-iterator-target")
                # Unknown iterator values shadow target bindings. Record lost
                # modeled providers without treating marker/literal strings as
                # providers. Name writes in the body are a separate concern.
                note_join(max((binding_scope(body_env.get(name)) for name in names_written(node.target)), default=0))
                invalidate_target(node.target, body_env)

        body_falls, body_exits = block(node.body, body_env, True, history=history)
        escapes = {kind: result for kind, result in body_exits.items() if kind not in ("break", "continue")}
        # Break bypasses the else, but the preceding body bindings are live.
        continuing = [body_exits["break"]] if "break" in body_exits else []
        back_edges = ([body_env] if body_falls else []) + ([body_exits["continue"]] if "continue" in body_exits else [])
        if not always:
            # The condition/iterator can finish without entering. Keep this
            # snapshot separate from exhaustion after a normal/continue edge.
            exhaustion = [] if enters_at_least_once else [entry]
            if back_edges:
                exhausted_after_body = {}
                join_continuing(exhausted_after_body, back_edges)
                if not for_loop:
                    # The re-test may invalidate or shadow the previous body's
                    # reaching definitions; do not export them unconditionally.
                    test_scope = max((binding_scope(exhausted_after_body.get(name))
                                      for name in names_written(node.test)), default=0)
                    expression(node.test, exhausted_after_body, True)
                    note_join(test_scope, "control-flow-loop-state")
                exhaustion.append(exhausted_after_body)
            if exhaustion:
                exhausted = {}
                join_continuing(exhausted, exhaustion)
                else_falls, else_exits = block(node.orelse, exhausted, True, history=history)
                merge_exits(escapes, else_exits)
                if else_falls:
                    continuing.append(exhausted)
        elif back_edges:
            escapes.setdefault("nonterminating", None)
        if continuing:
            join_continuing(env, continuing)
        return bool(continuing), escapes

    def block(statements, env, conditional=False, functions=None, history=None):
        frame = aes_order.enter()
        jwt_state = jwt_state_owner.enter_frame(env)
        try:
            result = run_block(statements,env,conditional,functions,history,frame,jwt_state)
        finally:
            jwt_state_owner.leave_frame()
            aes_order.leave()
        aes_order_finish(frame)
        return result

    def run_block(statements, env, conditional, functions, history, frame, jwt_state):
        # At each statement, env represents only paths that still reach it.
        # Keep one joined summary per abrupt exit kind, bounded independently
        # of the number of control-flow paths.
        exits = {}
        for node in statements:
            runtime["steps"] += 1
            if runtime["steps"] > 20000:
                runtime["limitReached"] = True
                exits["budget"] = None
                return False, exits
            frame["current"] = node
            frame["statements"].append(node)
            if jwt_active:
                jwt_state_owner.prepare(node, env, jwt_state[1], jwt_state[2], resolve)
            if isinstance(node, ast.Return):
                expression(node.value, env, conditional)
                result = resolve(node.value, env)
                if result:
                    result = value(result["kind"], result["value"], result["trace"] + [evidence(node, "return")])
                merge_exits(exits, {"return": result})
                return False, exits
            if isinstance(node, ast.Raise):
                expression(node.exc, env, conditional)
                expression(node.cause, env, conditional)
                exits["raise"] = None
                return False, exits
            if isinstance(node, (ast.Break, ast.Continue)):
                merge_exits(exits, {"break" if isinstance(node, ast.Break) else "continue": dict(env)})
                return False, exits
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
                    if node.value is not None:
                        assignment_target_expressions(target,env,conditional)
                    assign(target, binding, env, node)
            elif isinstance(node, ast.AugAssign):
                assignment_target_expressions(node.target,env,conditional)
                expression(node.value, env, conditional)
                target = resolve(node.target, env) if isinstance(node.target, ast.Name) else None
                if (isinstance(node.op, ast.Add) and target and target["kind"] == "provider-iterator" and
                        iterator_facts[target["value"]]["mutable"]):
                    # A tracked built-in list's += affects all aliases. Record
                    # only possible exposure; the contents are not resolved.
                    record_iterator_mutation(target, resolve(node.value, env))
                else:
                    invalidate_target(node.target, env)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    assignment_target_expressions(target, env, conditional)
                    invalidate_target(target, env)
            elif isinstance(node, ast.If):
                expression(node.test, env, conditional)
                left, right = dict(env), dict(env)
                truth = constant_truth(node.test)
                branch_token = object()
                def inspect_arm(nodes, branch_env, side, reachable):
                    if not reachable:
                        return False, {}
                    aes_branches.append((branch_token,side))
                    try:
                        return block(nodes,branch_env,True,history=history)
                    finally:
                        aes_branches.pop()
                left_falls,left_exits=inspect_arm(node.body,left,True,truth is not False)
                right_falls,right_exits=inspect_arm(node.orelse,right,False,truth is not True)
                merge_exits(exits, left_exits)
                merge_exits(exits, right_exits)
                continuing = [path for path, falls in ((left, left_falls), (right, right_falls)) if falls]
                if not continuing:
                    return False, exits
                join_continuing(env, continuing)
                conditional |= bool(left_exits or right_exits)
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
                elif not body_inventory[0] and direct_nested_allowed(node):
                    definitions[node.lineno] = node
                    defaults[node.lineno] = {}
                    env[node.name] = value("function", (filename, node.lineno), [evidence(node, "definition")])
                elif not body_inventory[0] and escaping_nested_captures(node) is not None:
                    definitions[node.lineno]=node
                    defaults[node.lineno]={}
                    env[node.name]=value("closure-template",(filename,node.lineno),[evidence(node,"definition")])
                    # Preserve direct lexical inventory if the returned
                    # closure is never consumed by a modeled call.
                    nested_digest_declarations.add(node)
                else:
                    nested_digest_declarations.add(node)
            elif isinstance(node, ast.ClassDef):
                env.pop(node.name, None)
                if functions is not None:
                    defined = define_class(node, env, functions)
                    if defined:
                        env[node.name] = defined
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                falls, loop_exits = loop(node, env, conditional, history)
                merge_exits(exits, loop_exits)
                if not falls:
                    return False, exits
                conditional |= bool(loop_exits)
            elif isinstance(node, ast.Match) and (plan := match_plan(node, env)) is not None:
                falls, match_exits = literal_match(node, env, conditional, history, plan)
                merge_exits(exits, match_exits)
                if not falls:
                    return False, exits
                conditional |= bool(match_exits)
            elif isinstance(node, ast.Try) and straight_finally_plan(node, env):
                falls, try_exits = straight_finally(node, env, conditional, history)
                merge_exits(exits, try_exits)
                if not falls:
                    return False, exits
                conditional |= bool(try_exits)
            elif isinstance(node, ast.Try) and (plan := exception_plan(node)) is not None:
                falls, try_exits = try_except(node, env, conditional, history, plan)
                merge_exits(exits, try_exits)
                if not falls:
                    return False, exits
                conditional |= bool(try_exits)
            elif isinstance(node, (ast.With, ast.AsyncWith, ast.Try, getattr(ast, "TryStar", ast.Try), ast.Match)):
                written = names_written(node)
                inner = without_writes(env, written)
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        expression(child, inner, True)
                sections = ([getattr(node, key, []) for key in ("body", "orelse", "finalbody")] +
                            [handler.body for handler in getattr(node, "handlers", [])] +
                            [case.body for case in getattr(node, "cases", [])])
                unresolved_exit = False
                for section in sections:
                    _, section_exits = block(section, dict(inner), True)
                    unresolved_exit |= bool(section_exits)
                for name in written:
                    env.pop(name, None)
                if unresolved_exit:
                    # Exception handling, resource cleanup, and pattern joins
                    # may alter transfers. Do not claim a trustworthy suffix.
                    skip("control-flow-unmodeled-exit")
                    exits["unknown"] = None
                    return False, exits
            elif isinstance(node, ast.Assert):
                # Assert expressions are absent under optimization. A
                # message executes only on failed assertion, never on the
                # normal continuation. Preserve both possible policies.
                enabled = dict(env)
                expression(node.test, enabled, True)
                truth = constant_truth(node.test)
                if truth is not True:
                    expression(node.msg, dict(enabled), True)
                if truth is not False:
                    join_continuing(env, [env, enabled])
                conditional |= truth is not True
            elif isinstance(node, ast.Expr):
                # Expression-level branches own their writes; a skipped
                # named-expression must not shadow a live binding.
                expression(node.value, env, conditional)
            else:
                for name in names_written(node):
                    env.pop(name, None)
                expression(node, env, conditional)
            if jwt_active:
                jwt_state_owner.finish(node, jwt_state[1])
            if history is not None:
                for name in names_written(node) | set(env):
                    history.setdefault(name, set()).add(identity(env.get(name)))
        return True, exits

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
            baseline_scan[0] = True
            nested_lexical_scope[0] = not inventory and any(direct_nested_allowed(child)
                                                          for child in function.body if isinstance(child, ast.FunctionDef))
            try:
                block(function.body, env, True)
            finally:
                body_inventory[0] = False
                baseline_scan[0] = False
                nested_lexical_scope[0] = False
            if inventory:
                for call in calls[before:]:
                    call["callChains"] = []
                    if "aes" not in call or len(call["evidence"]) < 8:
                        call["evidence"].append(evidence(function, "declared-body-only"))

    def nested_digest_inventory(stable):
        # Narrow lexical fallback for nested helper declarations encountered by
        # the analyzer, not a closure evaluator. Admit only direct, stable
        # top-level hashlib imports whose names are used exclusively as known
        # direct callees throughout this file. Do not model project-wide
        # authority, nested local imports, alias escape or dynamic namespace
        # access. The output is conditional declared-body inventory only.
        if (project and not project.declared_digest_authorized) or not nested_digest_declarations:
            return
        digest_members = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512", "sha3_224"}
        aliases = {}
        imports = set()
        for statement in tree.body:
            if not isinstance(statement, (ast.Import, ast.ImportFrom)):
                continue
            for alias in statement.names:
                if isinstance(statement, ast.Import) and alias.name == "hashlib":
                    name, target = alias.asname or "hashlib", "hashlib"
                elif (isinstance(statement, ast.ImportFrom) and statement.module == "hashlib" and
                      not statement.level and alias.name in digest_members):
                    name, target = alias.asname or alias.name, "hashlib." + alias.name
                else:
                    continue
                if name in aliases:
                    return
                binding = stable.get(name)
                if not binding or binding["kind"] != "symbol" or binding["value"] != target:
                    return
                aliases[name] = binding
                imports.add(id(alias))
        if not aliases:
            return
        if "hashlib" in mutated_roots():
            return
        namespace_hazards = {"exec", "eval", "globals", "locals", "vars", "__import__", "import_module", "modules",
                             "__builtins__", "__dict__", "__globals__", "__getattribute__", "__setattr__", "__delattr__"}
        # Avoid accepting latent writes or shadowing after declaration. Scan
        # the whole module once, with a fixed cap; the only allowed Name load
        # is an immediate known constructor call.
        for count, item in enumerate(ast.walk(tree), 1):
            if count > 12000:
                skip("nested-digest-inventory-budget")
                return
            if isinstance(item, (ast.Import, ast.ImportFrom)):
                if isinstance(item, ast.ImportFrom) and any(a.name == "*" for a in item.names):
                    return
                for alias in item.names:
                    if id(alias) in imports:
                        continue
                    if (alias.asname or alias.name.split(".")[0]) in aliases or alias.name in namespace_hazards:
                        return
                    if alias.name.split(".")[0] == "hashlib" or getattr(item, "module", None) == "hashlib":
                        return
            if isinstance(item, ast.arg) and item.arg in aliases:
                return
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)) and item.name in aliases:
                return
            if isinstance(item, (ast.Global, ast.Nonlocal)) and set(item.names).intersection(aliases):
                return
            if isinstance(item, (ast.MatchAs, ast.MatchStar)) and item.name in aliases:
                return
            if isinstance(item, ast.MatchMapping) and item.rest in aliases:
                return
            if (isinstance(item, ast.Attribute) and item.attr in namespace_hazards or
                    isinstance(item, ast.Constant) and isinstance(item.value, str) and item.value in namespace_hazards):
                return
            if type(item).__name__ in {"TypeVar", "ParamSpec", "TypeVarTuple"} and getattr(item, "name", None) in aliases:
                return
            if not isinstance(item, ast.Name):
                continue
            if item.id in namespace_hazards:
                return
            binding = aliases.get(item.id)
            if not binding:
                continue
            if not isinstance(item.ctx, ast.Load):
                return
            callee = item
            if binding["value"] == "hashlib":
                callee = parents.get(item)
                if not (isinstance(callee, ast.Attribute) and callee.value is item and
                        isinstance(callee.ctx, ast.Load) and callee.attr in digest_members):
                    return
            owner = parents.get(callee)
            if not isinstance(owner, ast.Call) or owner.func is not callee:
                return
        seen = {(c["start"]["line"], c["start"]["column"]) for c in calls if c["path"] == filename}
        for function in sorted(nested_digest_declarations, key=lambda f: (f.lineno, f.col_offset)):
            # Only simple final-return helper bodies. Do not inspect defaults,
            # decorators, nested classes, comprehensions or after a transfer.
            ancestor = parents.get(function)
            child = function
            while ancestor is not None and not isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                child, ancestor = ancestor, parents.get(ancestor)
            if not isinstance(ancestor, (ast.FunctionDef, ast.AsyncFunctionDef)) or child not in ancestor.body:
                continue
            if not function.body or not isinstance(function.body[-1], ast.Return):
                continue
            if any(isinstance(inner, (ast.Return, ast.Raise, ast.Break, ast.Continue, ast.Yield, ast.YieldFrom,
                                     ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                   for statement in function.body[:-1] for inner in ast.walk(statement)):
                continue
            returned = function.body[-1].value
            if returned is None:
                continue
            nodes = list(ast.walk(returned))
            if any(isinstance(inner, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.Yield, ast.YieldFrom)) for inner in nodes):
                continue
            for node in nodes:
                if not isinstance(node, ast.Call):
                    continue
                binding = resolve(node.func, aliases)
                if not binding or binding["kind"] != "symbol" or binding["value"] not in {"hashlib." + member for member in digest_members}:
                    continue
                start = coordinate(node)
                key = (start["line"], start["column"])
                if key in seen:
                    continue
                before = len(calls)
                inspect_call(node, aliases, True)
                for call in calls[before:]:
                    call["callChains"] = []
                    call["evidence"].append(evidence(function, "declared-body-only"))
                    seen.add(key)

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
                "sourceTree": tree, "sourceParents": parents,
                "hasDeclaredDigestCandidates": lambda: bool(nested_digest_declarations and any(
                    item["kind"] == "symbol" and item["value"].split(".")[0] == "hashlib" for item in stable.values())),
                "declaredDigestInventory": lambda: nested_digest_inventory(stable),
                "functionInfo": lambda line: (definitions[line], defaults.get(line, {})),
                "kdfNameSafe": lambda name: safe_kdf_name(name, stable)}

    baseline(functions, stable)
    nested_digest_inventory(stable)
    return flow_result(runtime)


def flow_result(runtime):
    unique = {}
    for call in runtime["calls"]:
        key = (call["path"], call["start"]["line"], call["start"]["column"], call["algorithm"], call["resolvedCallee"])
        if key not in unique:
            unique[key] = call
        else:
            markers={"consumer-mac-comparison","consumer-aead-key"}
            current=[x for x in call["evidence"] if x["kind"] in markers]
            unique[key]["evidence"]=[x for x in unique[key]["evidence"] if x["kind"] not in markers or x in current]
            if "aes" in call:
                prior = unique[key]["aes"]
                current = call["aes"]
                for field in ("direction","keySource","ivSource","nonceSource","counterSource","authentication","tagFormat",
                              "ivArgument","nonceArgument","counterArgument","tagArgument","counterKind"):
                    if prior.get(field) != current.get(field):
                        prior[field] = "unknown"
                order_kinds = ("aes-output-use","aes-tag-check")
                if "authenticationOrder" in prior or "authenticationOrder" in current:
                    prior_sites = [step for step in unique[key]["evidence"] if step["kind"] in order_kinds]
                    current_sites = [step for step in call["evidence"] if step["kind"] in order_kinds]
                    if prior.get("authenticationOrder") != current.get("authenticationOrder") or prior_sites != current_sites:
                        prior["authenticationOrder"] = "unknown"
                        unique[key]["evidence"] = [step for step in unique[key]["evidence"] if step["kind"] not in order_kinds]
                for field in ("aadSupplied","keyBytes","ivBytes","nonceBytes","tagBytes"):
                    if prior.get(field) != current.get(field):
                        prior.pop(field,None)
                prior["reasons"] = sorted(set(prior["reasons"] + current["reasons"]))
                unique[key]["conditional"] |= call["conditional"]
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
    ambiguous_aead = {site for site, alternatives in runtime.get("aeadCallableParameters", {}).items()
                      if len(alternatives) > 1}
    withheld_aead = set()
    nested_lexical = runtime.get("nestedLexicalAlternatives", {})
    nested_rooted = runtime.get("nestedDirectAlternatives", {})
    # Prefer the alternatives of explicitly modeled root calls; an uncalled
    # declaration's unknown arguments must not erase a rooted direct binding.
    ambiguous_nested = {site for site, alternatives in {**nested_lexical, **nested_rooted}.items()
                        if len(alternatives) > 1 or site in nested_rooted and alternatives == {()}}
    withheld_nested = set()
    for call in unique.values():
        site = (call["path"], call["start"]["line"], call["start"]["column"])
        span = (*site, call["end"]["line"], call["end"]["column"])
        if span in ambiguous_nested:
            if span not in withheld_nested:
                withheld_nested.add(span)
                reason = "control-flow-binding-join"
                runtime["skipped"][reason] = runtime["skipped"].get(reason, 0) + 1
                by_file = runtime.setdefault("controlFlowByFile", {}).setdefault(site[0], {})
                by_file[reason] = by_file.get(reason, 0) + 1
            continue
        if site in ambiguous_aead and call["resolvedCallee"] in (AES_HIGH, _CHACHA_AEAD):
            if site not in withheld_aead:
                withheld_aead.add(site)
                reason = "ambiguous-aead-callable-parameter"
                runtime["skipped"][reason] = runtime["skipped"].get(reason, 0) + 1
                by_file = runtime.setdefault("controlFlowByFile", {}).setdefault(site[0], {})
                by_file[reason] = by_file.get(reason, 0) + 1
            continue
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
        self.escaped_namespaces = set()
        self.escaped_provider_roots = {}
        self.declared_digest_authorized = False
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
                source = self.sources[filename]
                tree = ast.parse(source.encode("utf-8") if source.startswith("\ufeff") else source)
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
            # Validate *every* ancestor's virtual package topology even when
            # the immediate parent is currently being loaded (e.g. a relative
            # import from its initializer). Skipping a recursive load must
            # not skip validation of an ordinary or ambiguous higher parent.
            # Dynamic __path__ and external import hooks remain unsupported.
            ancestor = parent
            while ancestor:
                ancestor_files = self.index.get(ancestor, [])
                if len(ancestor_files) > 1:
                    self.issue(origin, "ambiguous-module", ancestor)
                    return None
                if len(ancestor_files) == 1 and not ancestor_files[0].endswith("/__init__.py"):
                    self.issue(origin, "non-package-parent", ancestor)
                    return None
                ancestor = ancestor.rpartition(".")[0]
            if not any(filename in self.loading for filename in parent_files) and not self.module(parent, origin):
                return None
        if candidates and not self.load(candidates[0]):
            return None
        return dict(kind="module", value=name, trace=[])

    def export(self, module, name):
        if self.invalidated or self.namespace_escaped(module) or self.namespace_escaped(module + "." + name):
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

    def namespace_escaped(self, module):
        return any(module == escaped or module.startswith(escaped + ".") for escaped in self.escaped_namespaces)

    def escape_namespace(self, module, origin):
        self.escaped_namespaces.add(module)
        self.issue(origin, "module-mutation", module)

    def namespace_root_escape(self, origin, roots):
        self.escaped_provider_roots.setdefault(origin, set()).update(roots)

    def namespace_roots_for(self, filename):
        if not self.escaped_provider_roots:
            return set()
        # Imported project callables share a source component; unrelated
        # admitted source files are not presumed to execute in one process.
        neighbours = {}
        for source, module in self.edges:
            for target in self.index.get(module, ()):
                neighbours.setdefault(source, set()).add(target)
                neighbours.setdefault(target, set()).add(source)
        seen, pending, result = set(), [filename], set()
        while pending:
            item = pending.pop()
            if item in seen:
                continue
            seen.add(item)
            result.update(self.escaped_provider_roots.get(item, ()))
            pending.extend(neighbours.get(item, ()) - seen if item in neighbours else ())
        return result

    def invalidate(self):
        self.invalidated = True
        self.issue("", "module-mutation")

    def declared_digest_authority(self):
        """Graph-wide lexical authority, not execution or framework dispatch.

        Inspect only already parsed admitted ASTs. Withhold on ambiguity,
        namespace escape, provider re-export access or mutation. Unrelated
        missing modules remain project issues; they do not authorize or
        disprove an explicit external provider import in a declaration.
        """
        if (self.invalidated or self.runtime["limitReached"] or not external_provider("hashlib", self)
                or "hashlib" in self.runtime.get("mutatedRoots", ()) or len(self.states) != len(self.sources)
                or any(state is None for state in self.states.values())
                or any(reason not in ("external-or-missing-module", "non-package-parent") and not (path and reason == "module-mutation")
                       for path, reason, _ in self.issues)):
            return False
        if sum(len(state["sourceParents"]) + 1 for state in self.states.values()) > 32000:
            return False
        modules = {name: self.states[paths[0]] for name, paths in self.index.items() if len(paths) == 1}
        exposed = {name: {alias for alias, item in state["exports"].items()
                          if item["kind"] == "symbol" and item["value"].split(".")[0] == "hashlib"}
                   for name, state in modules.items()}

        def exposure(module):
            names = set(exposed.get(module, ()))
            prefix = module + "."
            for child, exports in exposed.items():
                if exports and child.startswith(prefix):
                    names.add(child[len(prefix):].split(".", 1)[0])
            return names

        # Module namespace re-exports also expose the provider. Bound the
        # monotone closure; do not guess through unresolved/cyclic objects.
        for _ in range(16):
            added = False
            for module, state in modules.items():
                for alias, item in state["exports"].items():
                    if item["kind"] == "module" and alias not in exposed[module] and exposure(item["value"]):
                        exposed[module].add(alias)
                        added = True
            if not added:
                break
        else:
            return False

        hazards = {"exec", "eval", "globals", "locals", "vars", "__import__", "import_module", "modules",
                   "__builtins__", "__dict__", "__globals__", "__getattribute__", "__setattr__", "__delattr__"}
        members = MODULE_ATTRIBUTES["hashlib"]
        for filename, state in self.states.items():
            tree = state["sourceTree"]
            parents = state["sourceParents"]
            aliases, namespaces, approved = {}, {}, set()
            exports = state["exports"]
            nodes = parents.keys()
            for node in nodes:
                if not isinstance(node, (ast.Import, ast.ImportFrom)):
                    continue
                module = None
                if isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if node.level:
                        package = filename.split("/")[:-1]
                        if node.level > len(package):
                            return False
                        module = ".".join(package[:len(package) - node.level + 1] + ([module] if module else []))
                for alias in node.names:
                    if alias.name in hazards or alias.name == "*":
                        return False
                    name = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                    target = None
                    if isinstance(node, ast.Import) and alias.name == "hashlib":
                        target = "hashlib"
                    elif isinstance(node, ast.ImportFrom) and module == "hashlib":
                        if alias.name not in members:
                            return False
                        target = "hashlib." + alias.name
                    if target is not None:
                        binding = exports.get(name)
                        if (parents.get(node) is not tree or name in aliases or name in namespaces
                                or not binding or binding["kind"] != "symbol" or binding["value"] != target):
                            return False
                        aliases[name] = target
                        approved.add(id(alias))
                        continue
                    if isinstance(node, ast.ImportFrom):
                        if alias.name in exposed.get(module, ()):
                            return False
                        module_target = module + "." + alias.name
                    else:
                        module_target = alias.name if alias.asname else alias.name.split(".")[0]
                    forbidden = exposure(module_target)
                    if forbidden:
                        binding = exports.get(name)
                        if (parents.get(node) is not tree or name in aliases or name in namespaces
                                or not binding or binding["kind"] != "module" or binding["value"] != module_target):
                            return False
                        namespaces[name] = forbidden
                        approved.add(id(alias))
            if any(item["kind"] == "symbol" and item["value"].split(".")[0] == "hashlib" and alias not in aliases
                   for alias, item in exports.items()):
                return False
            protected = aliases.keys() | namespaces.keys()
            for node in nodes:
                if isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        if id(alias) in approved:
                            continue
                        local = alias.asname or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                        if local in protected:
                            return False
                elif isinstance(node, ast.arg) and node.arg in protected:
                    return False
                elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler,
                                       ast.MatchAs, ast.MatchStar)) and node.name in protected:
                    return False
                elif isinstance(node, (ast.Global, ast.Nonlocal)) and set(node.names).intersection(protected):
                    return False
                elif isinstance(node, ast.MatchMapping) and node.rest in protected:
                    return False
                elif type(node).__name__ in ("TypeVar", "ParamSpec", "TypeVarTuple") and node.name in protected:
                    return False
                if (isinstance(node, ast.Attribute) and node.attr in hazards or
                        isinstance(node, ast.Constant) and type(node.value) is str and node.value in hazards):
                    return False
                if not isinstance(node, ast.Name):
                    continue
                if node.id in hazards:
                    return False
                if node.id not in protected:
                    continue
                if not isinstance(node.ctx, ast.Load):
                    return False
                parent = parents.get(node)
                if node.id in namespaces:
                    if (not isinstance(parent, ast.Attribute) or parent.value is not node
                            or not isinstance(parent.ctx, ast.Load) or parent.attr in namespaces[node.id]):
                        return False
                    continue
                callee = node
                if aliases[node.id] == "hashlib":
                    callee = parent
                    if (not isinstance(callee, ast.Attribute) or callee.value is not node
                            or not isinstance(callee.ctx, ast.Load) or callee.attr not in members):
                        return False
                owner = parents.get(callee)
                if not isinstance(owner, ast.Call) or owner.func is not callee:
                    return False
        return True

    def analyze(self):
        for filename in sorted(self.sources):
            self.load(filename)
        for filename in sorted(self.states):
            state = self.states[filename]
            if state:
                state["baseline"]()
        if any(state and state["hasDeclaredDigestCandidates"]() for state in self.states.values()):
            self.declared_digest_authorized = self.declared_digest_authority()
            if self.declared_digest_authorized:
                for filename in sorted(self.states):
                    self.states[filename]["declaredDigestInventory"]()
        self.runtime["kdfProjectIncomplete"] = bool(self.issues) or self.invalidated
        result = flow_result(self.runtime)
        result["modules"] = len(self.states)
        result["imports"] = [dict(path=path, module=module) for path, module in sorted(self.edges)]
        result["issues"] = [dict(path=path, reason=reason, module=module) for path, reason, module in sorted(self.issues)]
        result["files"] = {filename: dict(calls=[call for call in result["calls"] if call["path"] == filename],
                                         unresolvedCalls=sum(site[0] == filename for site in self.runtime["unresolved"]),
                                         interproceduralCalls=self.runtime.get("invocationsByFile", {}).get(filename, 0),
                                         skippedCalls=self.runtime.get("controlFlowByFile", {}).get(filename, {}),
                                         limitReached=result["limitReached"],
                                         dynamicImports=[item for item in result["dynamicImports"] if item["path"] == filename],
                                         dynamicDispatch=[item for item in result["dynamicDispatch"] if item["path"] == filename],
                                         classDefinitions=[item for item in result["classDefinitions"] if item["path"] == filename],
                                         methodResolution=[item for item in result["methodResolution"] if item["path"] == filename],
                                         superResolution=[item for item in result["superResolution"] if item["path"] == filename])
                           for filename in sorted(self.sources)}
        return result

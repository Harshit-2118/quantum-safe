"""Bounded Python source-only inventory. No imports of scanned code or runtime claims.

This is intentionally separate from the existing semantic workers. An import or
fresh constructor supplies syntactic provenance, not proof of runtime identity.
Only exact documented operations are admitted. No values or source text leave
the worker; a configuration row records a possible assignment/call, not its
effective value. Relative imports, dynamic member resolution and opaque
receivers are deliberately unsupported.
"""
from __future__ import annotations

import ast
import json
import sys

HASH_NAMES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
    "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
}

MAX_BYTES = 512 * 1024
MAX_NODES = 50_000
MAX_FACTS = 4096
MAX_DEPTH = 90

# provider API -> (provider, family, operation, role)
CALLS = {}
def entries(owner, names, family, operation, role):
    for name in names.split():
        CALLS[owner + "." + name] = (owner, family, operation, role)

entries("django.utils.crypto", "get_random_string", "CSPRNG", "randomness", "generation")
entries("django.utils.crypto", "constant_time_compare", "constant-time-comparison", "comparison", "verification")
entries("django.utils.crypto", "salted_hmac", "HMAC", "mac", "mac")
entries("django.utils.crypto", "pbkdf2", "PBKDF2", "kdf", "derivation")
entries("django.core.signing", "dumps", "HMAC", "signing", "signing")
entries("django.core.signing", "loads", "HMAC", "verification", "verification")
entries("django.contrib.auth.hashers", "make_password", "password-hash", "password-hashing", "generation")
entries("django.contrib.auth.hashers", "check_password verify_password", "password-hash", "password-verification", "verification")
entries("secrets", "choice randbelow randbits token_bytes token_hex token_urlsafe", "CSPRNG", "randomness", "generation")
entries("os", "urandom", "CSPRNG", "randomness", "generation")
entries("secrets", "compare_digest", "constant-time-comparison", "comparison", "verification")
entries("hmac", "compare_digest", "constant-time-comparison", "comparison", "verification")
entries("hmac", "new digest", "HMAC", "mac", "mac")
entries("hashlib", "pbkdf2_hmac", "PBKDF2", "kdf", "derivation")
entries("hashlib", "scrypt", "scrypt", "kdf", "derivation")
entries("hashlib", "new file_digest", "unknown", "digest", "digest-configuration")
entries("cryptography.x509", "load_pem_x509_certificate load_pem_x509_certificates load_der_x509_certificate", "X.509", "certificate", "certificate-loading")
entries("cryptography.x509", "DNSName IPAddress", "X.509", "configuration", "configuration")
entries("mitmproxy.net.tls", "get_curve is_supported_version", "TLS", "tls-policy", "configuration")
entries("bcrypt", "gensalt", "bcrypt", "randomness", "generation")
entries("bcrypt", "hashpw", "bcrypt", "kdf", "derivation")
entries("bcrypt", "checkpw", "bcrypt", "password-verification", "verification")
for name in ("hash_secret","hash_secret_raw"):
    CALLS["argon2.low_level."+name]=("argon2","Argon2","kdf","derivation")
entries("argon2", "PasswordHasher", "Argon2", "configuration", "creation")
entries("argon2", "Parameters", "Argon2", "configuration", "configuration")
for name, family in {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224",
    "sha256": "SHA-256", "sha384": "SHA-384", "sha512": "SHA-512",
    "sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
}.items():
    entries("hashlib", name, family, "digest", "digest-configuration")

# Exact constructors return an object with a bounded, syntactic owner.
CONSTRUCTORS = {
    "ssl.SSLContext": "ssl.SSLContext", "ssl.create_default_context": "ssl.SSLContext",
    "OpenSSL.SSL.Context": "OpenSSL.SSL.Context", "OpenSSL.SSL.Connection": "OpenSSL.SSL.Connection",
    "requests.Session": "requests.Session", "requests.sessions.Session": "requests.Session",
    "urllib3.PoolManager": "urllib3.PoolManager", "urllib3.poolmanager.PoolManager": "urllib3.PoolManager",
    "urllib3.ProxyManager": "urllib3.PoolManager", "urllib3.poolmanager.ProxyManager": "urllib3.PoolManager",
    "mitmproxy.proxy.layers.quic.QuicTlsSettings": "mitmproxy.proxy.layers.quic.QuicTlsSettings",
    "argon2.PasswordHasher": "argon2.PasswordHasher",
}
entries("mitmproxy.proxy.layers.quic", "QuicTlsSettings", "TLS/QUIC", "tls-policy", "context-construction")

# A fresh documented receiver in an explicitly typed data carrier. Type
# annotation alone never establishes the field's value. Only direct local
# assignment of an exact admitted constructor supplies source provenance.
FIELD_CARRIERS = {
    "mitmproxy.tls.TlsData": {"ssl_conn":"OpenSSL.SSL.Connection"},
    "mitmproxy.proxy.layers.quic.QuicTlsData": {"settings":"mitmproxy.proxy.layers.quic.QuicTlsSettings"},
}
# Exact data siblings used by these event interfaces. Unknown attributes can
# expose bound methods, replacement descriptors or reflective namespace aliases.
# These selected sibling reads are not proof of an alias to the tracked field.
CARRIER_SIBLINGS = {
    "mitmproxy.tls.TlsData": {"conn","context","is_dtls"},
    "mitmproxy.proxy.layers.quic.QuicTlsData": {"conn","context"},
}
QUIC_SETTINGS = {
    "cipher_suites":"cipher-configuration", "alpn_protocols":"alpn-configuration",
    "certificate":"certificate-loading", "certificate_chain":"certificate-loading",
    "certificate_private_key":"key-loading", "verify_mode":"verification",
    "ca_path":"trust-configuration", "ca_file":"trust-configuration",
}

for api in ("ssl.SSLContext", "ssl.create_default_context", "OpenSSL.SSL.Context", "OpenSSL.SSL.Connection"):
    owner, method = api.rsplit(".", 1)
    entries(owner, method, "TLS", "tls-policy", "context-construction")

# Direct calls into imported pyOpenSSL's documented native interface. These
# identify configuration code, never successful setting or handshake state.
for name, role in {
    "SSL_CTX_set_min_proto_version":"minimum-version",
    "SSL_CTX_set_max_proto_version":"maximum-version",
    "SSL_CTX_set_post_handshake_auth":"verification-options",
    "SSL_CTX_set_tmp_dh":"key-exchange-configuration",
    "X509_VERIFY_PARAM_set_hostflags":"hostname-verification",
    "X509_VERIFY_PARAM_set1_host":"hostname-verification",
    "X509_VERIFY_PARAM_set1_ip":"hostname-verification",
}.items():
    CALLS["OpenSSL.SSL._lib."+name]=("OpenSSL.SSL","TLS","tls-policy",role)

METHODS = {
    "OpenSSL.SSL.Context": {
        "set_verify": "verification", "set_min_proto_version": "minimum-version",
        "set_max_proto_version": "maximum-version", "set_cipher_list": "cipher-configuration",
        "set_options": "options", "set_tmp_ecdh": "key-exchange-configuration",
        "load_verify_locations": "trust-configuration", "set_default_verify_paths": "trust-configuration",
        "use_certificate_file": "certificate-loading", "use_certificate_chain_file": "certificate-loading",
        "use_privatekey_file": "key-loading", "add_extra_chain_cert": "certificate-loading",
        "set_alpn_select_callback": "alpn-configuration", "set_alpn_protos": "alpn-configuration",
        "set_keylog_callback": "keylog-configuration",
    },
    "OpenSSL.SSL.Connection": {
        "set_alpn_protos": "alpn-configuration", "set_tlsext_host_name": "server-name-configuration",
        "set_connect_state": "client-configuration", "set_accept_state": "server-configuration",
        "use_privatekey": "key-loading",
    },
    "ssl.SSLContext": {
        "set_ciphers": "cipher-configuration", "load_verify_locations": "trust-configuration",
        "load_default_certs": "trust-configuration", "set_default_verify_paths": "trust-configuration",
        "load_cert_chain": "certificate-loading", "set_alpn_protocols": "alpn-configuration",
        "set_ecdh_curve": "key-exchange-configuration",
    },
}
PROPERTIES = {
    "ssl.SSLContext": {"verify_mode": "verification", "check_hostname": "hostname-verification",
                       "minimum_version": "minimum-version", "maximum_version": "maximum-version",
                       "options": "options", "verify_flags": "verification-options"},
    "requests.Session": {"verify": "verification", "cert": "certificate-loading"},
}
# Explicitly imported mitmproxy context factories, with terminology from
# their callable interface. Configuration arguments are source-only; the
# selected provider version and success of the factory are not established.
MITM_CONTEXT = {
    "mitmproxy.net.tls.create_client_proxy_context": {
        "method":"context-construction","min_version":"minimum-version","max_version":"maximum-version",
        "cipher_list":"cipher-configuration","ecdh_curve":"key-exchange-configuration",
        "chain_file":"trust-configuration","request_client_cert":"verification",
        "alpn_select_callback":"alpn-configuration","extra_chain_certs":"certificate-loading","dhparams":"key-exchange-configuration",
    },
    "mitmproxy.net.tls.create_proxy_server_context": {
        "method":"context-construction","min_version":"minimum-version","max_version":"maximum-version",
        "cipher_list":"cipher-configuration","ecdh_curve":"key-exchange-configuration",
        "verify":"verification","ca_path":"trust-configuration","ca_pemfile":"trust-configuration",
        "client_cert":"certificate-loading","legacy_server_connect":"options",
    },
}
# Configuration *lookups*, not configuration application: these conventional
# environment keys identify TLS trust/keylog configuration syntax only. Reading
# one does not establish that any client used it or what its value was.
ENV_TLS_KEYS = {
    "REQUESTS_CA_BUNDLE":"trust-configuration-read","CURL_CA_BUNDLE":"trust-configuration-read",
    "SSL_CERT_FILE":"trust-configuration-read","SSL_CERT_DIR":"trust-configuration-read",
    "SSLKEYLOGFILE":"keylog-configuration-read",
}
REQUEST_METHODS = {"request", "get", "post", "put", "patch", "delete", "head", "options", "send"}
POOL_OPTIONS = {"cert_reqs", "ca_certs", "ca_cert_dir", "ssl_context", "ssl_version", "ssl_minimum_version",
                "ssl_maximum_version", "assert_hostname", "cert_file", "key_file"}
# Imported namespace tuples: ("api", fully-qualified spelling, 0)
# Receiver tuples: ("object", constructor owner, distinct local node identity)
class Recovery:
    def __init__(self, source):
        self.source = source
        # ast uses LF/CRLF physical lines and UTF-8 byte offsets.
        self.lines = source.split("\n")
        self.starts = []
        n = 0
        for line in self.lines:
            self.starts.append(n)
            n += len(line) + 1
        self.facts = []
        self.reasons = set()
        self.depth = 0
        self.node_steps = 0
        self.factory_names = set()

    def offset(self, line, col):
        return self.starts[line - 1] + len(self.lines[line - 1].encode("utf-8")[:col].decode("utf-8"))
    def span(self, node):
        return self.offset(node.lineno, node.col_offset), self.offset(node.end_lineno, node.end_col_offset)
    def emit(self, node, anchor, provider, family, operation, role, origin, uncertainty):
        if len(self.facts) >= MAX_FACTS:
            self.reasons.add("fact-budget")
            return
        s,e = self.span(node)
        a,b = self.span(anchor)
        self.facts.append(dict(start=s,end=e,anchorStart=a,anchorEnd=b,provider=provider,
            family=family,operation=operation,role=role,evidenceTier="source-only",origin=origin,
            uncertainty=uncertainty,explanation="Syntactically identified provider API; execution, effective settings and deployed protection not established."))

    def known_hash(self, node, env):
        # Only exact closed literals or an established hashlib constructor.
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return HASH_NAMES.get(node.value.lower())
        sym=self.symbol(node,env)
        if sym and sym[0]=="api" and sym[1].startswith("hashlib."):
            return HASH_NAMES.get(sym[1].removeprefix("hashlib."))
        return None

    @staticmethod
    def unique_argument(node, index, key):
        if any(isinstance(a,ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
            return None
        values=([node.args[index]] if len(node.args)>index else [])+[k.value for k in node.keywords if k.arg==key]
        return values[0] if len(values)==1 else None

    @staticmethod
    def complete_argon_params(node):
        # Only a complete explicit constructor can support a returned-object
        # selector. A syntactically recognized partial call remains inventory,
        # but its successful return is not assumed.
        keys=[kw.arg for kw in node.keywords]
        return not node.args and len(keys)==7 and set(keys)=={"type","version","salt_len","hash_len","time_cost","memory_cost","parallelism"}

    def digest_family(self, api, node, env):
        if api in {"argon2.low_level.hash_secret","argon2.low_level.hash_secret_raw","argon2.Parameters"}:
            arg=self.unique_argument(node,0 if api=="argon2.Parameters" else 6,"type")
            typ=self.symbol(arg,env)
            if typ and (typ[0]=="api" and typ[1]=="argon2.low_level.Type.ID" or typ[0]=="argon-type" and typ[1]=="Argon2id"):
                return "Argon2id"
        if api in {"hashlib.new","hashlib.file_digest"}:
            arg=self.unique_argument(node,0 if api=="hashlib.new" else 1,"name" if api=="hashlib.new" else "digest")
            return self.known_hash(arg,env)
        if api in {"hmac.new","hmac.digest"}:
            arg=self.unique_argument(node,2,"digestmod" if api=="hmac.new" else "digest")
            family=self.known_hash(arg,env)
            if family:
                return "HMAC-"+family.replace("SHA-","SHA")
        return None

    def symbol(self, node, env):
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            owner = self.symbol(node.value, env)
            if owner and owner[0] == "api":
                return ("api", owner[1] + "." + node.attr, owner[2])
            if owner and owner[0] == "carrier":
                return env.get(("field",owner[2],node.attr))
            if owner and owner[0]=="class-receiver":
                route=self.class_receivers.get(owner[2],{}).get(node.attr)
                if route:return (route[0],route[1],owner[2])
                d=self.class_receiver_digests.get(owner[2],{}).get(node.attr)
                if d and (not d[1] or self.nonnull_class_guard(node)):
                    return ("api",d[0],0)
            if owner and owner[0]=="argon-params" and node.attr=="type":
                return ("argon-type",owner[1],owner[2])
            if owner and owner[0] == "object":
                return ("method", owner[1] + "." + node.attr, owner[2])
            if owner and owner[0]=="hash-object":
                return ("hash-method",owner[1]+"."+node.attr,owner[2])
        if isinstance(node, ast.Call):
            owner = self.symbol(node.func, env)
            if owner and owner[0] == "api" and owner[1] in CONSTRUCTORS and owner[1].split(".")[0] not in getattr(self,"blocked_dynamic_providers",set()):
                return ("object", CONSTRUCTORS[owner[1]], id(node))
            if owner and owner[0] == "factory":
                return ("object", owner[1], id(node))
            if owner and owner[0]=="callable-factory" and not node.args and not node.keywords:
                return ("api",owner[1],0)
            if owner and owner[0]=="identity-factory" and len(node.args)==1 and not node.keywords:
                return self.identity_argument(node.args[0],env)
            if owner and owner[0]=="module-loader" and not node.args and not node.keywords:
                return ("api",owner[1],id(node))
            if owner and owner[0]=="params-loader" and not node.args and not node.keywords:
                return ("argon-params",owner[1],id(node))
            if owner and owner[0]=="api" and owner[1]=="argon2.Parameters" and "argon2" not in self.blocked_dynamic_providers and self.complete_argon_params(node):
                return ("argon-params",self.digest_family(owner[1],node,env) or "Argon2",id(node))
            if owner and owner[0]=="api":
                spec=CALLS.get(owner[1])
                if spec and (owner[1]=="hmac.new" or owner[1].startswith("hashlib.") and spec[2]=="digest" and owner[1]!="hashlib.file_digest"):
                    family=self.digest_family(owner[1],node,env) or spec[1]
                    return ("hash-object",spec[0]+":"+family,id(node))

        return None

    def nonnull_class_guard(self,node):
        if not isinstance(node,ast.Attribute) or not isinstance(node.value,ast.Name):return False
        name,attr=node.value.id,node.attr
        cur=node
        while cur in self.parents:
            up=self.parents[cur]
            if isinstance(up,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda)):return False
            if isinstance(up,ast.If) and cur in up.body:
                t=up.test
                if isinstance(t,ast.Compare) and len(t.ops)==len(t.comparators)==1 and isinstance(t.ops[0],ast.IsNot) and isinstance(t.comparators[0],ast.Constant) and t.comparators[0].value is None and isinstance(t.left,ast.Attribute) and t.left.attr==attr and isinstance(t.left.value,ast.Name) and t.left.value.id==name:return True
            cur=up
        return False

    def emit_scrypt_defaults(self, call):
        """Index declarations feeding a resolved call, never their effective values."""
        if len(call.args)>1 or any(isinstance(a,ast.Starred) for a in call.args):return
        args={kw.arg:kw.value for kw in call.keywords}
        if (len(args)!=len(call.keywords) or not {"salt","n","r","p"}<=args.keys()
                or args.keys()-{"password","salt","n","r","p","maxmem","dklen"}
                or bool(call.args)==("password" in args)):return
        stmt=self.parents.get(call)
        if not isinstance(stmt,(ast.Assign,ast.Return,ast.AnnAssign)) or stmt.value is not call:return
        method=self.parents.get(stmt)
        opts=self.scrypt_defaults.get(id(method))
        if not opts or len(method.body)>128:return
        receiver=method.args.args[0].arg
        params={a.arg for a in [*method.args.args,*method.args.kwonlyargs]}-{receiver}
        # Only unbranched simple parameter fallbacks, no intervening rewrites.
        fallbacks={}
        for prior in method.body:
            if prior is stmt:break
            if isinstance(prior,ast.Expr) and isinstance(prior.value,(ast.Constant,ast.Call)):continue
            if not (isinstance(prior,ast.Assign) and len(prior.targets)==1 and isinstance(prior.targets[0],ast.Name)):return
            name=prior.targets[0].id
            expr=prior.value
            if name in fallbacks or name not in params or not (isinstance(expr,ast.BoolOp)
                    and isinstance(expr.op,ast.Or) and len(expr.values)==2
                    and isinstance(expr.values[0],ast.Name) and expr.values[0].id==name):return
            fallbacks[name]=expr.values[1]
        for key in ("n","r","p","maxmem","dklen"):
            v=args.get(key)
            if isinstance(v,ast.Name):v=fallbacks.get(v.id)
            if isinstance(v,ast.BoolOp) and isinstance(v.op,ast.Or) and len(v.values)==2 and isinstance(v.values[0],ast.Name) and v.values[0].id in params:
                v=v.values[1]
            if not isinstance(v,ast.Attribute) or not isinstance(v.value,ast.Name) or v.value.id!=receiver:continue
            decl=opts.get(v.attr)
            if not decl:continue
            assignment,target=decl
            ident=(id(assignment),"hashlib","scrypt")
            if ident not in self.class_config_emitted:
                self.class_config_emitted.add(ident)
                self.emit(assignment,target,"hashlib","scrypt","configuration","configuration","configuration","effective-setting-unresolved")

    def emit_class_option(self,value,env,provider,family):
        if not isinstance(value,ast.Attribute) or not isinstance(value.value,ast.Name):return
        owner=self.symbol(value.value,env)
        if not owner or owner[0]!="class-receiver":return
        decl=self.class_receiver_options.get(owner[2],{}).get(value.attr)
        if decl is None:return
        stmt,target=decl
        key=(id(stmt),provider,family)
        if key in self.class_config_emitted:return
        self.class_config_emitted.add(key)
        self.emit(stmt,target,provider,family,"configuration","configuration","configuration","effective-setting-unresolved")

    def forget(self, env, name):
        old=env.pop(name,None)
        if old and old[0]=="carrier":
            fields=[v for k,v in env.items() if isinstance(k,tuple) and k[:2]==("field",old[2])]
            for v in fields:self.invalidate(env,v)
    def invalidate(self, env, symbol):
        if symbol:
            if symbol[0] in {"class-receiver","module-loader","params-loader"}:
                for k,v in list(env.items()):
                    if v[0] in {"class-receiver","module-loader","params-loader"} and v[2]==symbol[2]:
                        self.forget(env,k)
                return
            if symbol[0]=="method":
                # A bound method from the newly tracked carrier can escape
                # its receiver even if the function object is aliased.
                if any(isinstance(k,tuple) and k[0]=="field" and v[2]==symbol[2] for k,v in env.items()):
                    symbol=("object",symbol[1].rsplit(".",1)[0],symbol[2])
            for k,v in list(env.items()):
                if v == symbol or (symbol[0] in {"object","hash-object","argon-params"} and v[2] == symbol[2]):
                    self.forget(env,k)
                elif symbol[0] == "api" and v[0] in {"api","callable-factory"} and (v[1]==symbol[1] or v[1].startswith(symbol[1]+".") or symbol[1].startswith(v[1]+".")):
                    env.pop(k,None)

    def invalidate_field_references(self,node,env):
        if node is None:return
        # Only scoped field values; avoid changing historical ordinary
        # receivers. The dynamic object/container may retain an alias.
        tracked={v[2] for k,v in env.items() if isinstance(k,tuple) and k[0]=="field"}
        if not tracked:return
        for ref in ast.walk(node):
            if isinstance(ref,(ast.Name,ast.Attribute)):
                sym=self.symbol(ref,env)
                if sym and sym[0] in {"object","method"} and sym[2] in tracked:
                    self.invalidate(env,sym)

    @staticmethod
    def is_new_retained(v):
        return v and (v[0] in {"argon-params","module-loader","params-loader","class-receiver"} or v[0]=="api" and v[2]!=0)

    def invalidate_new_refs(self,node,env):
        if node is None or not any(self.is_new_retained(v) for v in env.values()):return
        for part in ast.walk(node):
            if isinstance(part,(ast.Name,ast.Attribute)):
                v=self.symbol(part,env)
                if self.is_new_retained(v):self.invalidate(env,v)

    def expr(self,node,env):
        if node is None: return
        self.node_steps += 1
        if self.node_steps > MAX_NODES*3:
            self.reasons.add("walk-budget")
            return
        if isinstance(node,ast.Attribute):
            owner=self.symbol(node.value,env)
            if owner and owner[0]=="api" and owner[2]!=0 and node.attr.startswith("__"):
                self.invalidate(env,owner)
            if owner and owner[0]=="argon-params" and node.attr not in {"type","version","salt_len","hash_len","time_cost","memory_cost","parallelism"}:
                self.invalidate(env,owner)
            if owner and owner[0]=="class-receiver" and node.attr not in self.class_receiver_data.get(owner[2],set()) and node.attr not in self.class_receivers.get(owner[2],{}):
                self.invalidate(env,owner)
            if owner and owner[0]=="carrier" and node.attr not in FIELD_CARRIERS[owner[1]] and node.attr not in CARRIER_SIBLINGS[owner[1]]:
                # Unknown carrier attributes can expose reflective namespaces
                # and bound method aliases. Withdraw all receiver authority,
                # including local aliases of its tracked field.
                self.invalidate(env,owner)
        if isinstance(node, ast.Lambda):
            self.reasons.add("deferred-lambda")
            self.invalidate_field_references(node,env)
            self.invalidate_new_refs(node,env)
            return
        if isinstance(node,(ast.GeneratorExp,ast.ListComp,ast.SetComp,ast.DictComp)):
            local=env.copy()
            shadow=set()
            for g in node.generators:
                self.expr(g.iter,local)
                shadow.update(self.lexical_names([g.target]))
                self.bind(g.target,None,local)
                for cond in g.ifs:self.expr(cond,local)
            for key in ("elt","key","value"):
                self.expr(getattr(node,key,None),local)
            # A comprehension-local shadow does not change an outer binding.
            # But an explicit escape of an already tracked carrier field is
            # an uncertainty event even if the comprehension is deferred.
            # Restrict this propagation to new path-local field evidence.
            for k,v in list(env.items()):
                if isinstance(k,tuple) and k[0]=="field" and local.get(k)!=v:
                    root=next((a for a,b in env.items() if b[0]=="carrier" and b[2]==k[1]),None)
                    if root not in shadow:self.invalidate(env,v)
                elif self.is_new_retained(v) and k not in shadow and local.get(k)!=v:
                    self.invalidate(env,v)
            return
        if isinstance(node,ast.NamedExpr):
            self.expr(node.value,env);self.bind(node.target,None,env);return
        if isinstance(node,ast.Call):
            # Resolve before visiting children; opaque calls in arguments may
            # invalidate authority before the outer dispatch. Re-resolve after.
            self.expr(node.func,env)
            for arg in node.args:self.expr(arg,env)
            for kw in node.keywords:self.expr(kw.value,env)
            resolved=self.symbol(node.func,env)
            api=resolved[1] if resolved else ""
            known=False
            if resolved and resolved[0]=="api" and api in CALLS and CALLS[api][0] not in self.blocked_dynamic_providers:
                provider,family,op,role=CALLS[api]
                family=self.digest_family(api,node,env) or family
                self.emit(node,node.func,provider,family,op,role,"call","runtime-unverified" if family!="unknown" else "algorithm-unresolved")
                if api=="hashlib.scrypt":
                    self.emit_scrypt_defaults(node)
                if api=="argon2.Parameters" and self.complete_argon_params(node):
                    for kw in node.keywords:
                        if kw.arg in {"time_cost","memory_cost","parallelism"}:self.emit_class_option(kw.value,env,"argon2","Argon2")
                if api=="bcrypt.gensalt":
                    self.emit_class_option(self.unique_argument(node,0,"rounds"),env,"bcrypt","bcrypt")
                known=True
            if resolved and resolved[0]=="api" and api in {"os.environ.get","os.getenv"} and node.args:
                key=node.args[0]
                if isinstance(key,ast.Constant) and isinstance(key.value,str) and key.value in ENV_TLS_KEYS:
                    self.emit(node,node.func,"os","TLS","configuration",ENV_TLS_KEYS[key.value],"configuration","effective-setting-unresolved")
                    known=True
            if resolved and resolved[0]=="api" and api in MITM_CONTEXT:
                # The individual option syntax remains independently visible.
                # A complete keyword-only factory invocation is a distinct
                # context-construction site, not a duplicate of an option.
                keys=[kw.arg for kw in node.keywords]
                if not node.args and len(keys)==len(MITM_CONTEXT[api]) and set(keys)==set(MITM_CONTEXT[api]):
                    self.emit(node,node.func,"mitmproxy.net.tls","TLS","tls-policy","context-construction","call","effective-setting-unresolved")
                for kw in node.keywords:
                    if kw.arg in MITM_CONTEXT[api]:
                        self.emit(kw,kw,"mitmproxy.net.tls","TLS","tls-policy",MITM_CONTEXT[api][kw.arg],"configuration","effective-setting-unresolved")
                known=True
            if resolved and resolved[0]=="hash-method":
                owner,method=api.rsplit(".",1)
                provider,family=owner.split(":",1)
                if method in {"digest","hexdigest","update"}:
                    self.emit(node,node.func,provider,family,"mac" if provider=="hmac" else "digest",
                              "update" if method=="update" else "finalization","call",
                              "algorithm-unresolved" if family=="unknown" else "runtime-unverified")
                    known=True
            if resolved and resolved[0]=="method":
                owner,method=api.rsplit(".",1)
                if method in METHODS.get(owner,{}):
                    provider=owner.rsplit(".",1)[0]
                    self.emit(node,node.func,provider,"TLS","tls-policy",METHODS[owner][method],"configuration","effective-setting-unresolved")
                    known=True
                elif owner=="argon2.PasswordHasher" and method in {"hash","verify"}:
                    # Verification is not another key derivation; keep these
                    # API operations distinct even if an evaluation taxonomy
                    # groups them. Runtime algorithm selection is unestablished.
                    self.emit(node,node.func,"argon2","Argon2","kdf" if method=="hash" else "password-verification","derivation" if method=="hash" else "verification","call","runtime-unverified")
                    known=True
                elif owner=="OpenSSL.SSL.Connection" and method=="use_certificate":
                    self.emit(node,node.func,"OpenSSL.SSL","X.509","certificate","certificate-loading","configuration","effective-setting-unresolved")
                    known=True
                elif owner=="OpenSSL.SSL.Connection" and method=="set_app_data":
                    # Application metadata, not crypto settings or a replacement
                    # of the connection receiver. No crypto inventory fact.
                    known=True
            if resolved and resolved[0]=="api" and api=="OpenSSL.SSL._lib.SSL_get0_param":
                # Exact imported getter reads a connection verification parameter;
                # it does not substitute the source receiver.
                known=True
            # Only explicit options on known owners, not arbitrary same-named dictionaries.
            if resolved:
                owner,method=api.rsplit(".",1) if "." in api else ("","")
                options=set()
                if (resolved[0]=="api" and owner=="requests" or resolved[0]=="method" and owner=="requests.Session") and method in REQUEST_METHODS:
                    options={"verify","cert"};known=True
                elif resolved[0]=="api" and api in CONSTRUCTORS and CONSTRUCTORS[api]=="urllib3.PoolManager":
                    options=POOL_OPTIONS;known=True
                elif resolved[0]=="method" and owner=="urllib3.PoolManager" and method in {"request","connection_from_host","connection_from_url"}:
                    options=POOL_OPTIONS;known=True
                for kw in node.keywords:
                    if kw.arg in options:
                        # Keyword node covers spelling through value, not the surrounding call.
                        provider="requests" if options=={"verify","cert"} else "urllib3"
                        self.emit(kw,kw,provider,"TLS","tls-policy","verification" if kw.arg in {"verify","cert_reqs","assert_hostname"} else "configuration","configuration","effective-setting-unresolved")
                if resolved[0]=="api" and api in CONSTRUCTORS or resolved[0]=="factory" or resolved[0]=="callable-factory" and not node.args and not node.keywords or resolved[0]=="identity-factory" and len(node.args)==1 and not node.keywords and self.identity_argument(node.args[0],env) or resolved[0] in {"module-loader","params-loader"} and not node.args and not node.keywords: known=True
            # Passing a receiver/provider reference to an opaque function loses authority.
            if not known:
                for arg in [*node.args,*(kw.value for kw in node.keywords)]:
                    # Selection of a member of a known framework enum is
                    # a value, not a reference to its containing module.
                    enum=self.symbol(arg.value,env) if isinstance(arg,ast.Subscript) else None
                    if enum==("api","mitmproxy.net.tls.Version",0):
                        continue
                    for part in ast.walk(arg):
                        if isinstance(part,ast.Name):
                            sym=self.symbol(part,env)
                            parent=self.parents.get(part)
                            if sym and sym[0]=="carrier" and isinstance(parent,ast.Attribute) and parent.value is part:
                                # Accessing a sibling field isn't a lexical
                                # alias to the fresh object. Passing the whole
                                # carrier or its selected field remains an escape.
                                self.invalidate(env,self.symbol(parent,env))
                            else:self.invalidate(env,sym)
                # An unknown method can replace/mutate its receiver.
                if isinstance(node.func,ast.Attribute):
                    owner=self.symbol(node.func.value,env)
                    if owner and (owner[0] in {"object","hash-object","carrier","class-receiver","argon-params"} or owner[0]=="api" and owner[2]!=0):self.invalidate(env,owner)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child,ast.expr):self.expr(child,env)

    def bind(self,node,symbol,env,statement=None):
        if self.is_new_retained(symbol) and not isinstance(node,ast.Name):
            self.invalidate(env,symbol)
        if symbol and symbol[0] in {"object","method"} and not isinstance(node,ast.Name) and any(isinstance(k,tuple) and k[0]=="field" and v[2]==symbol[2] for k,v in env.items()):
            # Object stored outside its tracked local binding / carrier field.
            self.invalidate(env,symbol)
        if isinstance(node,ast.Name):
            self.forget(env,node.id)
            if symbol:env[node.id]=symbol
            else:self.forget(env,node.id)
        elif isinstance(node,ast.Attribute):
            owner=self.symbol(node.value,env)
            if owner and owner[0]=="carrier":
                if node.attr not in FIELD_CARRIERS[owner[1]] and node.attr not in CARRIER_SIBLINGS[owner[1]]:
                    self.invalidate(env,owner)
                    return
                key=("field",owner[2],node.attr)
                prior=env.get(key)
                if prior:self.invalidate(env,prior)
                value=statement.value if isinstance(statement,(ast.Assign,ast.AnnAssign)) else None
                ctor=self.symbol(value.func,env) if isinstance(value,ast.Call) else None
                if symbol and symbol[0]=="object" and FIELD_CARRIERS[owner[1]].get(node.attr)==symbol[1] and ctor and ctor[0]=="api" and CONSTRUCTORS.get(ctor[1])==symbol[1]:
                    env[key]=symbol
                elif symbol and symbol[0] in {"object","method"} and any(isinstance(k,tuple) and k[0]=="field" and v[2]==symbol[2] for k,v in env.items()):
                    # Storing a tracked field value into an unmodelled sibling
                    # may retain a writable alias.
                    self.invalidate(env,symbol)
            elif owner and owner[0]=="object" and owner[1]=="mitmproxy.proxy.layers.quic.QuicTlsSettings" and node.attr in QUIC_SETTINGS and isinstance(statement,(ast.Assign,ast.AnnAssign)) and statement.value is not None:
                self.emit(statement,node,"mitmproxy.proxy.layers.quic","TLS/QUIC","tls-policy",QUIC_SETTINGS[node.attr],"configuration","effective-setting-unresolved")
            elif owner and owner[0]=="object" and node.attr in PROPERTIES.get(owner[1],{}):
                self.emit(node,node,owner[1].rsplit(".",1)[0],"TLS","tls-policy",PROPERTIES[owner[1]][node.attr],"configuration","effective-setting-unresolved")
            else:self.invalidate(env,owner)
        else:
            for part in ast.walk(node):
                if isinstance(part,ast.Name) and isinstance(part.ctx,(ast.Store,ast.Del)):
                    self.forget(env,part.id)
            if isinstance(node,ast.Subscript):
                if isinstance(node.value,ast.Attribute):
                    owner=self.symbol(node.value.value,env)
                    if owner and owner[0]=="carrier" and node.value.attr not in FIELD_CARRIERS[owner[1]] and node.value.attr not in CARRIER_SIBLINGS[owner[1]]:self.invalidate(env,owner)
                self.invalidate(env,self.symbol(node.value,env))

    @staticmethod
    def lexical_names(nodes):
        names=set()
        stack=list(nodes)
        while stack:
            n=stack.pop()
            if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                names.add(n.name);continue
            if isinstance(n,ast.Lambda):continue
            if isinstance(n,ast.Name) and isinstance(n.ctx,(ast.Store,ast.Del)):names.add(n.id)
            if isinstance(n,(ast.Import,ast.ImportFrom)):
                names.update(a.asname or a.name.split(".")[0] for a in n.names)
            if isinstance(n,(ast.Global,ast.Nonlocal)):names.update(n.names)
            if isinstance(n,ast.ExceptHandler) and n.name:names.add(n.name)
            if isinstance(n,(ast.MatchAs,ast.MatchStar)) and n.name:names.add(n.name)
            if isinstance(n,ast.MatchMapping) and n.rest:names.add(n.rest)
            stack.extend(ast.iter_child_nodes(n))
        return names

    @staticmethod
    def pure_helper_body(n,arity,imports=False):
        """Only undecorated, unannotated uniquely shaped source helpers."""
        if not isinstance(n,ast.FunctionDef) or n.decorator_list or n.returns is not None:
            return None
        a=n.args
        positional=[*a.posonlyargs,*a.args]
        if len(positional)!=arity or a.defaults or a.kwonlyargs or a.vararg or a.kwarg or any(x.annotation for x in positional):
            return None
        body=n.body
        if body and isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and isinstance(body[0].value.value,str):
            body=body[1:]
        if not body or not isinstance(body[-1],ast.Return):
            return None
        if imports:
            if not all(isinstance(x,(ast.Import,ast.ImportFrom)) for x in body[:-1]):return None
        elif len(body)!=1:return None
        return body[-1]

    def safe_helper_consumers(self,n,arity,active=None):
        # Recursive *usage validation*, not execution or arbitrary call graph
        # interpretation. Only direct returns by similarly pure earlier/later
        # module-level helpers can forward authority; cycles and depth stop it.
        active=set() if active is None else active
        if len(active)>=8 or n in active or n.name not in self.factory_names:return False
        key=(n,arity)
        if not active and key in self.helper_usage_cache:return self.helper_usage_cache[key]
        refs=self.references.get(n.name,[])
        if len(refs)>256:return False
        self.helper_usage_steps+=len(refs)
        if self.helper_usage_steps>8192:
            self.reasons.add("helper-usage-budget");return False
        active.add(n)
        valid=True
        for ref in refs:
            call=self.parents.get(ref)
            if (not isinstance(ref.ctx,ast.Load) or not isinstance(call,ast.Call) or call.func is not ref or len(call.args)!=arity
                    or any(isinstance(a,ast.Starred) for a in call.args) or call.keywords):
                valid=False;break
            consumer=self.parents.get(call)
            if isinstance(consumer,ast.Call) and consumer.func is call:
                continue
            if arity==0 and isinstance(consumer,ast.Return) and consumer.value is call:
                forward=self.parents.get(consumer)
                if self.parents.get(forward) is self.tree and self.pure_helper_body(forward,0) is consumer and self.safe_helper_consumers(forward,0,active):
                    continue
                valid=False;break
            if isinstance(consumer,ast.Assign) and consumer.value is call and len(consumer.targets)==1:
                target=consumer.targets[0]
            elif isinstance(consumer,ast.AnnAssign) and consumer.value is call:
                target=consumer.target
            else:
                valid=False;break
            if not isinstance(target,ast.Name):
                valid=False;break
            aliases=self.references.get(target.id,[])
            self.helper_usage_steps+=len(aliases)
            if self.helper_usage_steps>8192:
                self.reasons.add("helper-usage-budget");valid=False;break
            if any(a is not target and (not isinstance(a.ctx,ast.Load) or not isinstance(self.parents.get(a),ast.Call) or self.parents[a].func is not a) for a in aliases):
                valid=False;break
        active.remove(n)
        # Do not cache proofs across active recursion paths; avoid accepting a
        # suffix which only passed in a shallower depth context.
        if not active:self.helper_usage_cache[key]=valid
        return valid

    def identity_argument(self,node,env):
        sym=self.symbol(node,env) if isinstance(node,(ast.Name,ast.Attribute)) else None
        if not sym or sym[0]!="api" or sym[1] not in CALLS:return None
        root=node
        while isinstance(root,ast.Attribute) and isinstance(root.ctx,ast.Load):root=root.value
        if not isinstance(root,ast.Name):return None
        # Provider lexical binding is supplied by the *current* environment.
        # Uses outside exact direct calls and proven identity transfers are
        # invalidation-only blockers, including later writes and escapes.
        if root not in self.identity_arg_proofs or not self.helper_provider_safe(sym[1]):return None
        return sym

    def helper_provider_safe(self,path):
        # Only reject same-provider paths which have an explicit mutation,
        # opaque escape or unproved alias in an admitted source. Scope-
        # insensitive import spellings are used solely to withdraw authority,
        # never to establish the origin of a callable.
        parts=path.split(".")
        return path not in self.unsafe_provider_ancestors and all(".".join(parts[:i]) not in self.unsafe_provider_paths for i in range(1,len(parts)+1))

    def index_helper_provider_escapes(self,tree):
        paths={}
        for n in ast.walk(tree):
            if not isinstance(n,(ast.Import,ast.ImportFrom)) or isinstance(n,ast.ImportFrom) and (n.level or not n.module):continue
            for a in n.names:
                if a.name=="*":continue
                name=a.asname or a.name.split(".")[0]
                path=(n.module+"."+a.name) if isinstance(n,ast.ImportFrom) else (a.name if a.asname else name)
                paths.setdefault(name,set()).add(path)
        self.unsafe_provider_paths=set()
        for name,providers in paths.items():
            refs=self.references.get(name,[])
            if len(refs)>256:
                self.unsafe_provider_paths.update(providers);continue
            for ref in refs:
                if not isinstance(ref.ctx,ast.Load):
                    self.unsafe_provider_paths.update(providers);break
                cur=ref
                reflective=False
                while isinstance(self.parents.get(cur),ast.Attribute) and self.parents[cur].value is cur and isinstance(self.parents[cur].ctx,ast.Load):
                    cur=self.parents[cur]
                    if cur.attr.startswith("__"):reflective=True;break
                if reflective:
                    self.unsafe_provider_paths.update(providers);break
                consumer=self.parents.get(cur)
                if isinstance(consumer,ast.Call) and consumer.func is cur:continue
                if ref in self.identity_arg_proofs:continue
                if isinstance(consumer,ast.Return) and consumer.value is cur:
                    owner=self.parents.get(consumer)
                    if self.parents.get(owner) is tree and self.pure_helper_body(owner,0,imports=True) is consumer and self.safe_helper_consumers(owner,0):continue
                self.unsafe_provider_paths.update(providers);break
        self.unsafe_provider_ancestors=set()
        for path in self.unsafe_provider_paths:
            parts=path.split(".")
            self.unsafe_provider_ancestors.update(".".join(parts[:i]) for i in range(1,len(parts)+1))

    def direct_callable_factory(self,n,result,env):
        """Finite source-only import/callable forwarding; no target execution."""
        if self.dynamic_namespace or not result or result[0]!="api" or result[1] not in CALLS or not self.helper_provider_safe(result[1]):
            return False
        ret=self.pure_helper_body(n,0,imports=True)
        if ret is None or not self.safe_helper_consumers(n,0):return False
        root=ret.value
        if isinstance(root,ast.Call) and isinstance(root.func,ast.Name) and not root.args and not root.keywords:
            if self.pure_helper_body(n,0) is not ret:return False
            callee=self.symbol(root.func,env)
            depth=self.callable_factory_depth.get(callee[2],0) if callee and callee[0]=="callable-factory" else 0
            if not 1<=depth<8:return False
            self.callable_factory_depth[id(n)]=depth+1
            return True
        while isinstance(root,ast.Attribute) and isinstance(root.ctx,ast.Load):
            if root.attr.startswith("__"):return False
            root=root.value
        if not isinstance(root,ast.Name):
            return False
        for ref in self.references.get(root.id,[]):
            if ref is root:continue
            if not isinstance(ref.ctx,ast.Load):return False
            cur=ref
            while isinstance(self.parents.get(cur),ast.Attribute) and self.parents[cur].value is cur and isinstance(self.parents[cur].ctx,ast.Load):
                cur=self.parents[cur]
                if cur.attr.startswith("__"):return False
            par=self.parents.get(cur)
            if not isinstance(par,ast.Call) or par.func is not cur:return False
        self.callable_factory_depth[id(n)]=1
        return True

    def body(self,nodes,env,stable,depth=0):
        if depth>MAX_DEPTH:self.reasons.add("scope-depth");return
        for n in nodes:
            if isinstance(n,(ast.Import,ast.ImportFrom)):
                for a in n.names:
                    if a.name=="*":env.clear();self.reasons.add("wildcard-import");continue
                    name=a.asname or a.name.split(".")[0]
                    if isinstance(n,ast.ImportFrom):
                        if n.level or not n.module:self.forget(env,name);continue
                        path=n.module+"."+a.name
                    else:path=a.name if a.asname else a.name.split(".")[0]
                    env[name]=("api",path,0)
            elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
                self.invalidate_field_references(n,env)
                self.invalidate_new_refs(n,env)
                self.forget(env,n.name)
                for expr in [*n.decorator_list,*n.args.defaults,*n.args.kw_defaults]:
                    self.expr(expr,env)
                child={k:v for k,v in stable.items() if v[0] in ("api","factory","callable-factory","identity-factory")}
                # Python statically treats a name assigned anywhere in a function as local.
                local=self.lexical_names(n.body)
                local.update(a.arg for a in [*n.args.posonlyargs,*n.args.args,*n.args.kwonlyargs])
                if n.args.vararg:local.add(n.args.vararg.arg)
                if n.args.kwarg:local.add(n.args.kwarg.arg)
                for k in local:child.pop(k,None)
                nested_stable=child.copy()
                if id(n) in self.class_receivers and n.args.args and n.args.args[0].arg not in self.lexical_names(n.body):
                    child[n.args.args[0].arg]=("class-receiver","declared-class",id(n))
                for arg in [*n.args.posonlyargs,*n.args.args,*n.args.kwonlyargs]:
                    ann=self.symbol(arg.annotation,env)
                    if self.dynamic_namespace or not ann or ann[0]!="api" or ann[1] not in FIELD_CARRIERS or self.symbol(arg.annotation,stable)!=ann:
                        continue
                    # A carrier parameter is eligible for path-local assignment
                    # only when the name is not rebound, aliased, or passed
                    # whole anywhere in this function. Sibling attribute reads
                    # do not convey ownership of an independently assigned field.
                    if any(isinstance(ref,(ast.Global,ast.Nonlocal)) and arg.arg in ref.names or
                        isinstance(ref,ast.Name) and ref.id==arg.arg and
                        (not isinstance(ref.ctx,ast.Load) or not isinstance(self.parents.get(ref),ast.Attribute) or self.parents[ref].value is not ref)
                        for ref in ast.walk(n)):
                        continue
                    child[arg.arg]=("carrier",ann[1],id(arg))
                # A closure's direct import may be visible in a nested body only
                # when no other statement references that binding except direct
                # calls/attributes. Do not infer it from scope-insensitive names.
                for stmt in n.body:
                    if not isinstance(stmt,(ast.Import,ast.ImportFrom)) or isinstance(stmt,ast.ImportFrom) and stmt.level:
                        continue
                    for alias in stmt.names:
                        name=alias.asname or alias.name.split(".")[0]
                        if alias.name=="*" or sum(name in self.lexical_names([x]) for x in n.body)!=1:
                            continue
                        # No escapes or mutation: only direct callable uses
                        # within nested definitions, not arbitrary closures.
                        rest=[x for x in n.body if x is not stmt]
                        if any(isinstance(x,(ast.Global,ast.Nonlocal)) and name in x.names for z in rest for x in ast.walk(z)):
                            continue
                        # A conservative prefix with immediately nested def
                        # and no other operations in the outer scope.
                        if any(not isinstance(x,(ast.Import,ast.ImportFrom,ast.FunctionDef,ast.AsyncFunctionDef,ast.Return,ast.Pass)) for x in rest):
                            continue
                        if any(isinstance(x,ast.Return) and any(isinstance(y,ast.Name) and y.id==name for y in ast.walk(x)) for x in rest):
                            continue
                        # Reject any provider reference that is not a callee
                        # (including passing it to opaque functions or writes).
                        parents={child:parent for z in rest for parent in ast.walk(z) for child in ast.iter_child_nodes(parent)}
                        valid=True
                        for ref,parent in parents.items():
                            if not isinstance(ref,ast.Name) or ref.id!=name:
                                continue
                            if not isinstance(ref.ctx,ast.Load):
                                valid=False;break
                            cur=ref
                            while isinstance(parents.get(cur),ast.Attribute) and parents[cur].value is cur and isinstance(parents[cur].ctx,ast.Load):
                                cur=parents[cur]
                            call=parents.get(cur)
                            if not isinstance(call,ast.Call) or call.func is not cur:
                                valid=False;break
                        if not valid:continue
                        path=(stmt.module+"."+alias.name) if isinstance(stmt,ast.ImportFrom) else (alias.name if alias.asname else name)
                        nested_stable[name]=("api",path,0)
                self.body(n.body,child,nested_stable,depth+1)
                if depth==0 and isinstance(n,ast.FunctionDef) and n.name in self.factory_names and not n.decorator_list and n.body and isinstance(n.body[-1],ast.Return):
                    # Only one return, no yields/awaits/alternate return path;
                    # the exact object must remain tracked after the whole body.
                    returns=[x for x in ast.walk(n) if isinstance(x,(ast.Return,ast.Yield,ast.YieldFrom,ast.Await))]
                    result=self.symbol(n.body[-1].value,child)
                    if len(returns)==1 and result and result[0]=="object":
                        sym=("factory",result[1],id(n))
                        stable[n.name]=sym;env[n.name]=sym
                    elif len(returns)==1 and self.direct_callable_factory(n,result,child):
                        sym=("callable-factory",result[1],id(n))
                        stable[n.name]=sym;env[n.name]=sym
                    elif n.name in self.identity_names:
                        sym=("identity-factory","identity",id(n))
                        stable[n.name]=sym;env[n.name]=sym
            elif isinstance(n,ast.ClassDef):
                self.forget(env,n.name)
                for b in [*n.bases,*n.decorator_list]:self.expr(b,env)
                self.body(n.body,env.copy(),stable,depth+1)
            elif isinstance(n,(ast.Assign,ast.AnnAssign)):
                value=n.value
                self.expr(value,env)
                symbol=self.symbol(value,env)
                if isinstance(value,(ast.List,ast.Tuple,ast.Set,ast.Dict,ast.GeneratorExp,ast.ListComp,ast.SetComp,ast.DictComp)):
                    self.invalidate_field_references(value,env)
                    self.invalidate_new_refs(value,env)
                # Exact imported digest constructor selected as a fallback
                # for a formal parameter. A plain alias, string, arbitrary
                # assignment or default expression does not express this
                # conditional configuration intent.
                if isinstance(n,ast.Assign) and len(n.targets)==1 and isinstance(n.targets[0],ast.Name) and symbol and symbol[0]=="api" and symbol[1].startswith("hashlib."):
                    family=HASH_NAMES.get(symbol[1].removeprefix("hashlib."))
                    branch=self.parents.get(n)
                    t=branch.test if isinstance(branch,ast.If) else None
                    name=n.targets[0].id
                    scope=branch
                    while scope is not None and not isinstance(scope,(ast.FunctionDef,ast.AsyncFunctionDef,ast.Lambda,ast.ClassDef)):
                        scope=self.parents.get(scope)
                    if family and isinstance(scope,(ast.FunctionDef,ast.AsyncFunctionDef)) and name in {a.arg for a in [*scope.args.posonlyargs,*scope.args.args,*scope.args.kwonlyargs]} and n in branch.body and isinstance(t,ast.Compare) and isinstance(t.left,ast.Name) and t.left.id==name and len(t.ops)==1 and isinstance(t.ops[0],ast.Is) and len(t.comparators)==1 and isinstance(t.comparators[0],ast.Constant) and t.comparators[0].value is None:
                        self.emit(n,n.targets[0],"hashlib",family,"configuration","configuration","configuration","effective-setting-unresolved")
                for target in n.targets if isinstance(n,ast.Assign) else [n.target]:self.bind(target,symbol,env,n)
            elif isinstance(n,ast.AugAssign):
                self.expr(n.value,env);self.bind(n.target,None,env)
            elif isinstance(n,ast.Delete):
                for target in n.targets:
                    if isinstance(target,ast.Name):self.forget(env,target.id)
                    elif isinstance(target,ast.Attribute):
                        owner=self.symbol(target.value,env)
                        if owner and owner[0]=="carrier":
                            self.invalidate(env,owner if target.attr not in FIELD_CARRIERS[owner[1]] and target.attr not in CARRIER_SIBLINGS[owner[1]] else env.get(("field",owner[2],target.attr)))
                        else:self.invalidate(env,owner)
                    else:
                        if isinstance(target,ast.Subscript) and isinstance(target.value,ast.Attribute):
                            owner=self.symbol(target.value.value,env)
                            if owner and owner[0]=="carrier" and target.value.attr not in FIELD_CARRIERS[owner[1]] and target.value.attr not in CARRIER_SIBLINGS[owner[1]]:self.invalidate(env,owner)
                        self.invalidate(env,self.symbol(getattr(target,"value",None),env))
            elif isinstance(n,ast.If):
                self.expr(n.test,env);a=env.copy();b=env.copy()
                self.body(n.body,a,stable,depth+1);self.body(n.orelse,b,stable,depth+1)
                env.clear();env.update({k:v for k,v in a.items() if b.get(k)==v})
            elif isinstance(n,(ast.For,ast.AsyncFor,ast.While)):
                self.expr(n.iter if isinstance(n,(ast.For,ast.AsyncFor)) else n.test,env)
                child=env.copy()
                # Loop-carried reassignment makes pre-loop authority uncertain.
                for k in self.lexical_names(n.body):child.pop(k,None)
                if isinstance(n,(ast.For,ast.AsyncFor)):self.bind(n.target,None,child)
                self.body(n.body,child,stable,depth+1)
                self.body(n.orelse,child,stable,depth+1)
                for k,v in list(env.items()):
                    if child.get(k)!=v or k in self.lexical_names(n.body):env.pop(k,None)
            elif isinstance(n,(ast.Try,ast.TryStar)):
                entry=env.copy();a=entry.copy();self.body(n.body,a,stable,depth+1)
                self.body(n.orelse,a,stable,depth+1)
                paths=[a]
                for h in n.handlers:
                    child={k:v for k,v in entry.items() if k not in self.lexical_names(n.body) and a.get(k)==v}
                    if h.name:self.forget(child,h.name)
                    self.body(h.body,child,stable,depth+1);paths.append(child)
                env.clear();env.update({k:v for k,v in a.items() if all(p.get(k)==v for p in paths)})
                self.body(n.finalbody,env,stable,depth+1)
            elif isinstance(n,(ast.With,ast.AsyncWith)):
                for item in n.items:
                    self.expr(item.context_expr,env)
                    if item.optional_vars:self.bind(item.optional_vars,None,env)
                self.body(n.body,env,stable,depth+1)
            elif isinstance(n,ast.Match):
                self.expr(n.subject,env)
                self.reasons.add("unsupported-match")
                for case in n.cases:
                    for k in self.lexical_names([case]):env.pop(k,None)
            elif isinstance(n,(ast.Global,ast.Nonlocal)):
                for k in n.names:self.forget(env,k)
            else:
                for child in ast.iter_child_nodes(n):
                    if isinstance(child,ast.expr):self.expr(child,env)

    # Known public source-level member reads/calls for the new literal-loader
    # routes. An opaque method/property can change a cached import object;
    # repeated import_module is not a fresh namespace authority.
    MODULE_READS={"argon2.low_level.Type.ID","argon2.low_level.Type.I","argon2.low_level.Type.D",
                  "argon2.low_level.ARGON2_VERSION","argon2.DEFAULT_RANDOM_SALT_LENGTH","argon2.DEFAULT_HASH_LENGTH",
                  "argon2.exceptions.VerificationError"}
    MODULE_NONCRYPTO_CALLS={"argon2.extract_parameters"}

    def module_use_safe(self,node,module,scope):
        parent=self.parents.get(node)
        refs=[node]
        if isinstance(parent,ast.Assign) and parent.value is node and len(parent.targets)==1 and isinstance(parent.targets[0],ast.Name):
            target=parent.targets[0]
            refs=[r for r in ast.walk(scope) if isinstance(r,ast.Name) and r.id==target.id and r is not target]
        elif isinstance(parent,ast.AnnAssign) and parent.value is node and isinstance(parent.target,ast.Name):
            target=parent.target
            refs=[r for r in ast.walk(scope) if isinstance(r,ast.Name) and r.id==target.id and r is not target]
        if len(refs)>256:return False
        for r in refs:
            if isinstance(r,ast.Name) and not isinstance(r.ctx,ast.Load):return False
            cur=r;path=module
            while isinstance(self.parents.get(cur),ast.Attribute) and self.parents[cur].value is cur and isinstance(self.parents[cur].ctx,ast.Load):
                cur=self.parents[cur]
                if cur.attr.startswith("__"):return False
                path+="."+cur.attr
            use=self.parents.get(cur)
            if isinstance(use,ast.Call) and use.func is cur and path in CALLS.keys()|self.MODULE_NONCRYPTO_CALLS:continue
            if path in self.MODULE_READS and not (isinstance(use,ast.Attribute) and use.value is cur):continue
            # No guessed provider/member return, alias/container retention,
            # opaque argument/callback or receiver/property mutation.
            return False
        return True

    def index_dynamic_provider_invalidations(self,tree):
        modules={"argon2","bcrypt"}
        imports={}
        for n in ast.walk(tree):
            if not isinstance(n,(ast.Import,ast.ImportFrom)) or isinstance(n,ast.ImportFrom) and (n.level or not n.module):continue
            for a in n.names:
                path=(n.module+"."+a.name) if isinstance(n,ast.ImportFrom) else (a.name if a.asname else a.name.split(".")[0])
                if path in {"importlib","importlib.import_module","sys","sys.modules","sys.path","sys.meta_path","sys.path_hooks"}:
                    imports.setdefault(a.asname or a.name.split(".")[0],set()).add(path)
        def paths(q):
            suffix=[]
            while isinstance(q,ast.Attribute):suffix.append(q.attr);q=q.value
            if not isinstance(q,ast.Name):return set()
            return {".".join([p,*reversed(suffix)]) for p in imports.get(q.id,())}
        def scope(q):
            q=self.parents.get(q)
            while q is not None and not isinstance(q,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Module)):
                q=self.parents.get(q)
            return q if q is not None else tree
        blocked=set()
        for n in ast.walk(tree):
            if isinstance(n,ast.Call) and "importlib.import_module" in paths(n.func):
                arg=self.unique_argument(n,0,"name")
                if isinstance(arg,ast.Constant) and isinstance(arg.value,str) and arg.value in modules:
                    p=self.parents.get(n)
                    owner=self.parents.get(p)
                    if isinstance(p,ast.Return) and p.value is n and isinstance(owner,ast.FunctionDef) and isinstance(self.parents.get(owner),ast.ClassDef) and self.pure_helper_body(owner,1) is p:
                        continue  # a pure class return is checked again at its actual usages
                    if not self.module_use_safe(n,arg.value,scope(n)):blocked.add(arg.value)
            if isinstance(n,(ast.Name,ast.Attribute)):
                selected=paths(n)&{"sys.modules","sys.path","sys.meta_path","sys.path_hooks"}
                if not selected:continue
                use=self.parents.get(n)
                if "sys.modules" in selected and isinstance(use,ast.Subscript) and use.value is n:
                    k=use.slice
                    if isinstance(k,ast.Constant) and isinstance(k.value,str):
                        if k.value in modules:
                            # A registry read can expose/mutate the object too.
                            # Conservative withdrawal is local to the exact key.
                            blocked.add(k.value)
                    else:blocked.update(modules)
                else:
                    # Registry method calls, writes, unknown aliases, path
                    # hooks and opaque registry exposure have unbounded keys.
                    blocked.update(modules)
        return blocked

    def literal_loaders(self,tree,stable,names):
        """Bounded source summary of literal module selections in simple classes.

        This is possible dispatch in the declared class, not proof of an
        instantiated receiver or of the loaded module. Only normal successful
        paths through a tiny expression/statement grammar are inspected.
        """
        missing=object()
        classes={}
        self.class_receiver_data={}
        self.class_receiver_options={}
        self.class_receiver_digests={}
        self.class_config_emitted=set()
        self.scrypt_defaults={}
        power_defaults=set()
        option_nodes={}
        digest_attrs={}
        global_attributes=set()
        dynamic_write=False
        if self.dynamic_namespace:return {}
        for q in ast.walk(tree):
            if isinstance(q,ast.Attribute):
                if q.attr=="__dict__" or q.attr.startswith("__") and isinstance(q.ctx,(ast.Store,ast.Del)):dynamic_write=True
                if isinstance(q.ctx,(ast.Store,ast.Del)):global_attributes.add(q.attr)
            if isinstance(q,ast.Call) and isinstance(q.func,ast.Attribute) and q.func.attr in {"__setattr__","__delattr__","__getattribute__","__getattr__"}:
                dynamic_write=True
            if isinstance(q,ast.Call) and (isinstance(q.func,ast.Name) and q.func.id in {"setattr","delattr"} or isinstance(q.func,ast.Attribute) and q.func.attr in {"setattr","delattr"} or self.symbol(q.func,stable) in {("api","builtins.setattr",0),("api","builtins.delattr",0)}):
                a=q.args[1] if len(q.args)>1 else None
                if not isinstance(a,ast.Constant) or not isinstance(a.value,str):dynamic_write=True
                else:global_attributes.add(a.value)
        if dynamic_write:return {}
        # Reject unsupported inheritance/constructors/reflective class use
        # rather than interpreting dynamic method dispatch.
        allclasses=[n for n in tree.body if isinstance(n,ast.ClassDef)]
        if len(allclasses)>64:return {}
        unsafe_classes=set()
        for n in allclasses:
            for ref in self.references.get(n.name,[]):
                p=self.parents.get(ref)
                if not (isinstance(ref.ctx,ast.Load) and p in allclasses and ref in p.bases):
                    unsafe_classes.add(n.name);break
        for n in allclasses:
            for m in n.body:
                if not isinstance(m,(ast.FunctionDef,ast.AsyncFunctionDef)) or not m.args.args:continue
                arg=m.args.args[0].arg
                for q in ast.walk(m):
                    if isinstance(q,(ast.Global,ast.Nonlocal)) and arg in q.names:unsafe_classes.add(n.name);break
                    if isinstance(q,ast.Name) and q.id==arg:
                        parent=self.parents.get(q)
                        if not isinstance(q.ctx,ast.Load) or not isinstance(parent,ast.Attribute) or parent.value is not q:
                            unsafe_classes.add(n.name);break
                        if parent.attr=="__class__":
                            grand=self.parents.get(parent)
                            if not isinstance(grand,ast.Attribute) or grand.value is not parent or grand.attr!="__name__" or not isinstance(grand.ctx,ast.Load):
                                unsafe_classes.add(n.name);break
        # Imported hashlib callables assigned as class literal configuration
        # remain lexical only. Scope-insensitive other uses may withdraw the
        # proof; do not grant through any non-call alias besides an exact
        # class-scope assignment from the imported callable.
        importpaths={}
        for q in ast.walk(tree):
            if isinstance(q,(ast.Import,ast.ImportFrom)) and not (isinstance(q,ast.ImportFrom) and (q.level or not q.module)):
                for a in q.names:
                    if a.name=="*":continue
                    k=a.asname or a.name.split(".")[0]
                    path=(q.module+"."+a.name) if isinstance(q,ast.ImportFrom) else (a.name if a.asname else k)
                    if path=="hashlib" or path.startswith("hashlib."):importpaths.setdefault(k,set()).add(path)
        hash_unsafe=set()
        for k,paths in importpaths.items():
            for ref in self.references.get(k,[]):
                if not isinstance(ref.ctx,ast.Load):hash_unsafe.update(paths);break
                cur=ref
                bad=False
                while isinstance(self.parents.get(cur),ast.Attribute) and self.parents[cur].value is cur and isinstance(self.parents[cur].ctx,ast.Load):
                    cur=self.parents[cur]
                    if cur.attr.startswith("__"):bad=True;break
                parent=self.parents.get(cur)
                if not bad and isinstance(parent,ast.Call) and parent.func is cur:continue
                owner=self.parents.get(parent)
                sym=self.symbol(cur,stable)
                if not bad and isinstance(parent,ast.Assign) and parent.value is cur and len(parent.targets)==1 and isinstance(parent.targets[0],ast.Name) and owner in allclasses and owner.name not in unsafe_classes and not owner.decorator_list and not owner.keywords and sym and sym[0]=="api" and sym[1].startswith("hashlib.") and sym[1].removeprefix("hashlib.") in HASH_NAMES:continue
                hash_unsafe.update(paths);break
        # Class attributes are evaluated at their declaration, not using a
        # later module import. Intersect the stable prefix with each class.
        imported_prefix=set()
        class_prefix={}
        for q in tree.body:
            if isinstance(q,(ast.Import,ast.ImportFrom)) and not (isinstance(q,ast.ImportFrom) and q.level):
                imported_prefix.update(a.asname or a.name.split(".")[0] for a in q.names if a.name!="*")
            elif isinstance(q,ast.ClassDef):class_prefix[q]=set(imported_prefix)
        for n in allclasses:
            if n.decorator_list or n.keywords or names.get(n.name)!=1 or n.name in unsafe_classes:
                continue
            if len(n.bases)>1 or n.bases and (not isinstance(n.bases[0],ast.Name) or n.bases[0].id not in classes):
                continue
            base=n.bases[0].id if n.bases else None
            attrs,methods=(dict(classes[base][0]),dict(classes[base][1])) if base else ({},{})
            options=dict(option_nodes[base]) if base else {}
            digests=dict(digest_attrs[base]) if base else {}
            local_counts={}
            for z in n.body:
                for k in self.lexical_names([z]):local_counts[k]=local_counts.get(k,0)+1
            for k in local_counts:
                attrs.pop(k,None);methods.pop(k,None);options.pop(k,None);digests.pop(k,None)
            if any(x in local_counts for x in {"__getattr__","__getattribute__","__setattr__","__delattr__","__new__","__init__","__init_subclass__"}):
                continue
            for item in n.body:
                if isinstance(item,(ast.Assign,ast.AnnAssign)):
                    ts=item.targets if isinstance(item,ast.Assign) else [item.target]
                    if len(ts)!=1 or not isinstance(ts[0],ast.Name) or local_counts.get(ts[0].id)!=1 or ts[0].id in global_attributes:continue
                    root=item.value
                    while isinstance(root,ast.Attribute) and isinstance(root.ctx,ast.Load):root=root.value
                    if isinstance(root,ast.Name) and root.id in class_prefix[n] and root.id not in local_counts:
                        sym=self.symbol(item.value,stable)
                        if sym and sym[0]=="api" and sym[1].startswith("hashlib.") and sym[1].removeprefix("hashlib.") in HASH_NAMES and not any(sym[1]==x or sym[1].startswith(x+".") or x.startswith(sym[1]+".") for x in hash_unsafe):
                            digests[ts[0].id]=sym[1]
                            continue
                    # Keep bounded powers as lexical defaults only. Never evaluate code.
                    expr=item.value
                    if (isinstance(expr,ast.BinOp) and isinstance(expr.op,ast.Pow)
                            and isinstance(expr.left,ast.Constant) and type(expr.left.value) is int and expr.left.value==2
                            and isinstance(expr.right,ast.Constant) and type(expr.right.value) is int and 0<=expr.right.value<=62):
                        power_defaults.add(item)
                        options[ts[0].id]=(item,ts[0])
                        continue
                    try:v=ast.literal_eval(item.value)
                    except (ValueError,TypeError,SyntaxError,RecursionError,MemoryError):continue
                    if v is None or isinstance(v,str) and len(v)<=100 or type(v) is int and abs(v)<=2**63 or type(v) is tuple and len(v)<=8 and all(isinstance(x,str) and len(x)<=100 for x in v):
                        attrs[ts[0].id]=v
                        if type(v) is int:options[ts[0].id]=(item,ts[0])
                        if v is None:digests[ts[0].id]=None
                elif isinstance(item,ast.FunctionDef) and local_counts.get(item.name)==1 and item.name not in global_attributes:
                    methods[item.name]=item
            classes[n.name]=(attrs,methods,n,base)
            option_nodes[n.name]=options
            digest_attrs[n.name]=digests
        if sum(len(x[1]) for x in classes.values())>512 or sum(len(x[0]) for x in classes.values())>1024:
            self.reasons.add("class-summary-budget");return {}
        # A bound method exposes its receiver even without spelling a bare
        # self alias. Escape of a class-held digest callable withholds that
        # selector, without degrading unrelated immutable class options.
        escaped_digest_keys={}
        for name,(attrs,methods,n,base) in classes.items():
            escaped=set(escaped_digest_keys.get(base,set()))
            if base in unsafe_classes:unsafe_classes.add(name)
            for m in n.body:
                if not isinstance(m,(ast.FunctionDef,ast.AsyncFunctionDef)) or not m.args.args:continue
                arg=m.args.args[0].arg
                for q in ast.walk(m):
                    if not isinstance(q,ast.Attribute) or not isinstance(q.value,ast.Name) or q.value.id!=arg:continue
                    parent=self.parents.get(q)
                    if isinstance(parent,ast.Call) and parent.func is q:continue
                    if q.attr in methods:
                        unsafe_classes.add(name)
                    if q.attr in digest_attrs[name] and digest_attrs[name][q.attr] is not None:
                        if isinstance(parent,ast.Compare) and parent.left is q and len(parent.ops)==len(parent.comparators)==1 and isinstance(parent.ops[0],(ast.Is,ast.IsNot)) and isinstance(parent.comparators[0],ast.Constant) and parent.comparators[0].value is None:continue
                        escaped.add(q.attr)
            escaped_digest_keys[name]=escaped
            for attr in escaped:digest_attrs[name].pop(attr,None)
        # Any actually declared unsupported subclass can alter inherited
        # dispatch; withdraw its recognized ancestors and their descendants.
        invalid=set()
        for n in allclasses:
            if n.name in classes:continue
            for base_node in n.bases:
                if isinstance(base_node,ast.Name) and base_node.id in classes:
                    parent=base_node.id
                    while parent and parent not in invalid:
                        invalid.add(parent);parent=classes[parent][3]
        for name in list(classes):
            parent=name
            while parent:
                if parent in invalid:unsafe_classes.add(name);break
                parent=classes[parent][3]

        def summary(method,attrs):
            a=method.args
            if {"isinstance","tuple","list"}&global_attributes or not all(self.helper_provider_safe("builtins."+k) for k in ("isinstance","tuple","list")):return missing
            if method.decorator_list or a.posonlyargs or len(a.args)!=1 or a.defaults or a.kwonlyargs or a.vararg or a.kwarg:return missing
            if sum(1 for _ in ast.walk(method))>256:return missing
            self_name=a.args[0].arg
            local=self.lexical_names(method.body)|{self_name}
            if self_name in self.lexical_names(method.body):return missing
            ev={}
            # Recognize only unshadowed builtins and literal importlib API.
            def value(q):
                if isinstance(q,ast.Constant) and (q.value is None or isinstance(q.value,str)):return q.value
                if isinstance(q,ast.Name):
                    if q.id in ev:return ev[q.id]
                    if q.id not in local and names.get(q.id,0)==0 and q.id in {"tuple","list"}:return tuple if q.id=="tuple" else list
                    return missing
                if isinstance(q,ast.Attribute) and isinstance(q.value,ast.Name) and q.value.id==self_name:return attrs.get(q.attr,missing)
                if isinstance(q,(ast.Tuple,ast.List)):
                    vs=[value(x) for x in q.elts]
                    if all(x is not missing for x in vs):return tuple(vs) if isinstance(q,ast.Tuple) else vs
                if isinstance(q,ast.Compare) and len(q.ops)==len(q.comparators)==1 and isinstance(q.ops[0],(ast.Is,ast.IsNot)):
                    v,w=value(q.left),value(q.comparators[0])
                    if v is not missing and w is None:return (v is None)==isinstance(q.ops[0],ast.Is)
                if isinstance(q,ast.Call) and not q.keywords:
                    if isinstance(q.func,ast.Name) and q.func.id=="isinstance" and q.func.id not in local and names.get(q.func.id,0)==0 and len(q.args)==2:
                        v,t=value(q.args[0]),value(q.args[1])
                        if v is not missing and isinstance(t,tuple) and all(x in (tuple,list) for x in t):return type(v) in t
                    if len(q.args)==1 and not isinstance(q.args[0],ast.Starred):
                        api=self.symbol(q.func,{k:v for k,v in stable.items() if k not in local})
                        mod=value(q.args[0])
                        if api==("api","importlib.import_module",0) and mod in ("bcrypt","argon2") and mod not in self.blocked_dynamic_providers and self.helper_provider_safe(api[1]) and self.helper_provider_safe(mod):
                            return ("module",mod)
                return missing
            steps=0
            def execute(body):
                nonlocal steps
                for stmt in body:
                    steps+=1
                    if steps>64:return ("invalid",missing)
                    if isinstance(stmt,ast.Return):return ("return",value(stmt.value))
                    if isinstance(stmt,ast.Raise):return ("raises",missing)
                    if isinstance(stmt,ast.Pass) or isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Constant) and isinstance(stmt.value.value,str):continue
                    if isinstance(stmt,ast.Assign) and len(stmt.targets)==1:
                        t=stmt.targets[0];v=value(stmt.value)
                        if v is missing:return ("invalid",missing)
                        if isinstance(t,ast.Name):ev[t.id]=v;continue
                        if isinstance(t,(ast.Tuple,ast.List)) and isinstance(v,(tuple,list)) and len(t.elts)==len(v) and all(isinstance(x,ast.Name) for x in t.elts):
                            ev.update((k.id,w) for k,w in zip(t.elts,v));continue
                    if isinstance(stmt,ast.If):
                        v=value(stmt.test)
                        if type(v) is not bool:return ("invalid",missing)
                        out=execute(stmt.body if v else stmt.orelse)
                        if out[0]!="continue":return out
                        continue
                    if isinstance(stmt,ast.Try) and not stmt.finalbody and all(len(h.body)==1 and isinstance(h.body[0],ast.Raise) for h in stmt.handlers):
                        out=execute(stmt.body)
                        if out[0]!="continue":return out
                        out=execute(stmt.orelse)
                        if out[0]!="continue":return out
                        continue
                    return ("invalid",missing)
                return ("continue",missing)
            state,v=execute(method.body)
            return v[1] if state=="return" and isinstance(v,tuple) and len(v)==2 and v[0]=="module" else missing

        computed={}
        for name,(attrs,methods,n,base) in classes.items():
            computed[name]={k:result for k,v in methods.items() if (result:=summary(v,attrs)) is not missing}
        # A direct single-return constructor with one known module-loader
        # assignment may retain a closed algorithm selector, not settings
        # values. No arbitrary calls, argument propagation or runtime execution.
        def params_summary(method,loaders,attrs):
            if method.decorator_list or method.returns or method.args.posonlyargs or len(method.args.args)!=1 or method.args.defaults or method.args.kwonlyargs or method.args.vararg or method.args.kwarg:return None
            if sum(1 for _ in ast.walk(method))>256:return None
            self_name=method.args.args[0].arg
            body=method.body
            if body and isinstance(body[0],ast.Expr) and isinstance(body[0].value,ast.Constant) and isinstance(body[0].value.value,str):body=body[1:]
            if len(body)!=2 or not isinstance(body[0],ast.Assign) or len(body[0].targets)!=1 or not isinstance(body[0].targets[0],ast.Name) or not isinstance(body[1],ast.Return):return None
            imp=body[0].value;ret=body[1].value
            if not isinstance(imp,ast.Call) or imp.args or imp.keywords or not isinstance(imp.func,ast.Attribute) or not isinstance(imp.func.value,ast.Name) or imp.func.value.id!=self_name or loaders.get(imp.func.attr)!="argon2":return None
            alias=body[0].targets[0].id
            if alias==self_name or not isinstance(ret,ast.Call) or not isinstance(ret.func,ast.Attribute) or ret.func.attr!="Parameters" or not isinstance(ret.func.value,ast.Name) or ret.func.value.id!=alias or not self.complete_argon_params(ret):return None
            env={alias:("api","argon2",0)}
            typ=self.unique_argument(ret,0,"type")
            if self.symbol(typ,env)!=("api","argon2.low_level.Type.ID",0):return None
            for kw in ret.keywords:
                q=kw.value
                if isinstance(q,ast.Constant):continue
                if isinstance(q,ast.Attribute):
                    root=q
                    while isinstance(root,ast.Attribute):root=root.value
                    if isinstance(root,ast.Name) and root.id==self_name and q.value is root and q.attr in attrs:continue
                    if isinstance(root,ast.Name) and root.id==alias and self.symbol(q,env) in {("api","argon2.low_level.Type.ID",0),("api","argon2.low_level.ARGON2_VERSION",0),("api","argon2.DEFAULT_RANDOM_SALT_LENGTH",0),("api","argon2.DEFAULT_HASH_LENGTH",0)}:continue
                return None
            return "Argon2id"
        routes={}
        for name,(attrs,methods,n,base) in classes.items():
            loaders=computed[name]
            routes[name]={k:("module-loader",v) for k,v in loaders.items()}
            routes[name].update({k:("params-loader",v) for k,m in methods.items() if (v:=params_summary(m,loaders,attrs)) is not None})
        # If an admitted descendant overrides a selector or loader differently,
        # the declared method body cannot be promoted even source-locally.
        receivers={}
        for name,(attrs,methods,n,base) in classes.items():
            if name in unsafe_classes:continue
            vals=dict(routes[name])
            opts=dict(option_nodes[name])
            # Exact declared hash attribute variants are allowed only when
            # every admitted descendant agrees, or selects None and an
            # explicit enclosing non-None guard narrows the local call.
            digest_variants={k:{v} for k,v in digest_attrs[name].items()}
            data=set(attrs)|set(digest_attrs[name])
            for other,(_,_,_,parent) in classes.items():
                while parent and parent!=name:parent=classes[parent][3]
                if parent==name:
                    vals={k:v for k,v in vals.items() if other not in unsafe_classes and routes[other].get(k)==v}
                    opts={k:v for k,v in opts.items() if other not in unsafe_classes and option_nodes[other].get(k)==v}
                    data&=set(classes[other][0])|set(digest_attrs[other])
                    for k in list(digest_variants):
                        if other in unsafe_classes or k not in digest_attrs[other]:digest_variants.pop(k)
                        else:digest_variants[k].add(digest_attrs[other][k])
            exact_digests={}
            for k,variants in digest_variants.items():
                known=variants-{None}
                if len(known)==1:exact_digests[k]=(next(iter(known)),None in variants)
            if not vals and not exact_digests and not opts:continue
            for method in n.body:
                if isinstance(method,ast.FunctionDef) and not method.decorator_list and method.args.args:
                    # A direct top-level method body only; no dynamic self
                    # binding, explicit globals/nonlocals, or self aliases.
                    self_arg=method.args.args[0].arg
                    if any(isinstance(q,(ast.Global,ast.Nonlocal)) and self_arg in q.names or isinstance(q,ast.Name) and q.id==self_arg and
                           (not isinstance(q.ctx,ast.Load) or not isinstance(self.parents.get(q),ast.Attribute) or self.parents[q].value is not q)
                           for q in ast.walk(method)):
                        continue
                    if opts and not any(isinstance(q,ast.NamedExpr) for q in ast.walk(method)):
                        self.scrypt_defaults[id(method)]=opts
                    if not vals and not exact_digests:continue
                    receivers[id(method)]=vals
                    self.class_receiver_data[id(method)]=data
                    self.class_receiver_options[id(method)]={k:v for k,v in opts.items() if v[0] not in power_defaults}
                    self.class_receiver_digests[id(method)]=exact_digests
        # Provider-wide guard across admitted method bodies. A mutated or
        # escaped module object may be the same cached import on a later load;
        # unknown call order cannot re-establish authority by reimport.
        for _,(_,_,n,_) in classes.items():
            for method in n.body:
                if not isinstance(method,ast.FunctionDef) or not method.args.args:continue
                vals=receivers.get(id(method),{})
                if not vals:continue
                self_name=method.args.args[0].arg
                for call in ast.walk(method):
                    if not (isinstance(call,ast.Call) and not call.args and not call.keywords and isinstance(call.func,ast.Attribute) and isinstance(call.func.value,ast.Name) and call.func.value.id==self_name):continue
                    route=vals.get(call.func.attr)
                    if route and route[0]=="module-loader" and not self.module_use_safe(call,route[1],method):
                        self.blocked_dynamic_providers.add(route[1])
        for key,vals in receivers.items():
            receivers[key]={k:v for k,v in vals.items() if not (v[0]=="module-loader" and v[1] in self.blocked_dynamic_providers or v[0]=="params-loader" and "argon2" in self.blocked_dynamic_providers)}
        return receivers

    def run(self,tree):
        # A module binding must be a single unconditional import to be
        # visible to deferred body analysis. Reject names modified via globals,
        # alias mutation of original module members, or wildcard import.
        names={}
        stable={}
        self.parents={child:node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        self.references={}
        self.dynamic_namespace=False
        for node in self.parents:
            if isinstance(node,ast.Name):
                self.references.setdefault(node.id,[]).append(node)
                if node.id in {"globals","locals","eval","exec","vars","__import__"}:
                    self.dynamic_namespace=True

        for n in tree.body:
            for k in self.lexical_names([n]):names[k]=names.get(k,0)+1
            if isinstance(n,(ast.Import,ast.ImportFrom)):
                for a in n.names:
                    name=a.asname or a.name.split(".")[0]
                    if a.name=="*" or isinstance(n,ast.ImportFrom) and n.level:continue
                    path=(n.module+"."+a.name) if isinstance(n,ast.ImportFrom) else (a.name if a.asname else name)
                    stable[name]=("api",path,0)
        stable={k:v for k,v in stable.items() if names.get(k)==1}
        self.factory_names={n.name for n in tree.body if isinstance(n,ast.FunctionDef) and names.get(n.name)==1}
        # Conservative alias ancestry for *invalidation only*. Never use
        # these scope-insensitive edges to grant provider authority.
        ancestry={k:{v[1]} for k,v in stable.items()}
        edges=[]
        for n in ast.walk(tree):
            if isinstance(n,(ast.Assign,ast.AnnAssign)):
                val=n.value
                if isinstance(val,ast.Name):
                    for t in n.targets if isinstance(n,ast.Assign) else [n.target]:
                        if isinstance(t,ast.Name):edges.append((t.id,val.id))
        exhausted=len(edges)>4096
        for _ in range(16):
            if exhausted:break
            changed=False
            for target,source in edges:
                previous=ancestry.get(target,set())
                merged=previous|ancestry.get(source,set())
                if len(merged)>64:
                    exhausted=True;break
                if merged!=previous:
                    ancestry[target]=merged;changed=True
            if not changed:break
        else:exhausted=True
        if exhausted:
            self.reasons.add("alias-invalidation-budget")
            stable.clear()
        for n in ast.walk(tree):
            if isinstance(n,(ast.Global,ast.Nonlocal)):
                for k in n.names:stable.pop(k,None);self.factory_names.discard(k)
            elif isinstance(n,(ast.Attribute,ast.Subscript)) and isinstance(n.ctx,(ast.Store,ast.Del)):
                root=n
                while isinstance(root,(ast.Attribute,ast.Subscript)):root=root.value
                if isinstance(root,ast.Name):
                    for path in ancestry.get(root.id,()):self.invalidate(stable,("api",path,0))
            elif isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in {"setattr","delattr"} and n.args and isinstance(n.args[0],ast.Name):
                for path in ancestry.get(n.args[0].id,()):self.invalidate(stable,("api",path,0))
            elif isinstance(n,ast.ImportFrom) and any(a.name=="*" for a in n.names):
                stable.clear()
        self.tree=tree
        self.helper_usage_cache={}
        self.helper_usage_steps=0
        self.callable_factory_depth={}
        self.identity_names=set()
        if not self.dynamic_namespace:
            for n in tree.body:
                ret=self.pure_helper_body(n,1)
                if ret is None or n.name not in self.factory_names:continue
                arg=[*n.args.posonlyargs,*n.args.args][0]
                if isinstance(ret.value,ast.Name) and ret.value.id==arg.arg and self.safe_helper_consumers(n,1):
                    self.identity_names.add(n.name)
        self.identity_arg_proofs=set()
        # A single exact transfer of a provider binding, and otherwise only
        # direct callable uses. In particular, an unrelated shadowed helper
        # with the same spelling in another scope cannot authorize an escape.
        for refs in self.references.values():
            if not 0<len(refs)<=256:continue
            transfer=None
            valid=True
            for ref in refs:
                if not isinstance(ref.ctx,ast.Load):valid=False;break
                cur=ref
                while isinstance(self.parents.get(cur),ast.Attribute) and self.parents[cur].value is cur and isinstance(self.parents[cur].ctx,ast.Load):
                    cur=self.parents[cur]
                    if cur.attr.startswith("__"):valid=False;break
                if not valid:break
                call=self.parents.get(cur)
                if isinstance(call,ast.Call) and call.func is cur:continue
                if transfer is not None or not (isinstance(call,ast.Call) and len(call.args)==1 and call.args[0] is cur and not call.keywords and isinstance(call.func,ast.Name) and call.func.id in self.identity_names):
                    valid=False;break
                transfer=ref
            if valid and transfer is not None:self.identity_arg_proofs.add(transfer)
        self.index_helper_provider_escapes(tree)
        self.blocked_dynamic_providers=self.index_dynamic_provider_invalidations(tree)
        self.class_receivers=self.literal_loaders(tree,stable,names)
        self.body(tree.body,{},stable)
        self.facts.sort(key=lambda x:(x["start"],x["end"],x["provider"],x["role"]))
        return {"status":"partial" if self.reasons else "parsed","reasons":sorted(self.reasons),"facts":self.facts}


def extract(source):
    if not isinstance(source,str) or len(source.encode("utf-8"))>MAX_BYTES:
        return {"status":"rejected","reasons":["input-budget"],"facts":[]}
    # Absolute offsets are exact in decoded source. Never normalize line breaks.
    if "\r" in source.replace("\r\n",""):
        return {"status":"partial","reasons":["unsupported-newline"],"facts":[]}
    try:
        tree=ast.parse(source[1:] if source.startswith("\ufeff") else source)
        stack=[(tree,0)];count=0
        while stack:
            node,depth=stack.pop();count+=1
            if count>MAX_NODES or depth>MAX_DEPTH:
                return {"status":"partial","reasons":["ast-budget"],"facts":[]}
            stack.extend((child,depth+1) for child in ast.iter_child_nodes(node))
        scanner=Recovery(source[1:] if source.startswith("\ufeff") else source)
        result=scanner.run(tree)
        if source.startswith("\ufeff"):
            for f in result["facts"]:
                for k in ("start","end","anchorStart","anchorEnd"):f[k]+=1
        return result
    except (SyntaxError,ValueError,UnicodeError,RecursionError,MemoryError):
        return {"status":"partial","reasons":["parser-or-resource-limit"],"facts":[]}


def main():
    try:
        raw=sys.stdin.buffer.read(MAX_BYTES*6+1025)
        if len(raw)>MAX_BYTES*6+1024:raise ValueError()
        request=json.loads(raw)
        if not isinstance(request,dict) or set(request)!={"source"}:raise ValueError()
        result=extract(request["source"])
    except (ValueError,UnicodeError,RecursionError,MemoryError):
        result={"status":"rejected","reasons":["invalid-request"],"facts":[]}
    print(json.dumps(result,separators=(",",":"),ensure_ascii=True))

if __name__=="__main__":
    main()

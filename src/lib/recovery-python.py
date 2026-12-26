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

    def digest_family(self, api, node, env):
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
                return ("api", owner[1] + "." + node.attr, 0)
            if owner and owner[0] == "carrier":
                return env.get(("field",owner[2],node.attr))
            if owner and owner[0] == "object":
                return ("method", owner[1] + "." + node.attr, owner[2])
            if owner and owner[0]=="hash-object":
                return ("hash-method",owner[1]+"."+node.attr,owner[2])
        if isinstance(node, ast.Call):
            owner = self.symbol(node.func, env)
            if owner and owner[0] == "api" and owner[1] in CONSTRUCTORS:
                return ("object", CONSTRUCTORS[owner[1]], id(node))
            if owner and owner[0] == "factory":
                return ("object", owner[1], id(node))
            if owner and owner[0]=="callable-factory" and not node.args and not node.keywords:
                return ("api",owner[1],0)
            if owner and owner[0]=="identity-factory" and len(node.args)==1 and not node.keywords:
                return self.identity_argument(node.args[0],env)
            if owner and owner[0]=="api":
                spec=CALLS.get(owner[1])
                if spec and (owner[1]=="hmac.new" or owner[1].startswith("hashlib.") and spec[2]=="digest" and owner[1]!="hashlib.file_digest"):
                    family=self.digest_family(owner[1],node,env) or spec[1]
                    return ("hash-object",spec[0]+":"+family,id(node))

        return None

    def forget(self, env, name):
        old=env.pop(name,None)
        if old and old[0]=="carrier":
            fields=[v for k,v in env.items() if isinstance(k,tuple) and k[:2]==("field",old[2])]
            for v in fields:self.invalidate(env,v)
    def invalidate(self, env, symbol):
        if symbol:
            if symbol[0]=="method":
                # A bound method from the newly tracked carrier can escape
                # its receiver even if the function object is aliased.
                if any(isinstance(k,tuple) and k[0]=="field" and v[2]==symbol[2] for k,v in env.items()):
                    symbol=("object",symbol[1].rsplit(".",1)[0],symbol[2])
            for k,v in list(env.items()):
                if v == symbol or (symbol[0] in {"object","hash-object"} and v[2] == symbol[2]):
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

    def expr(self,node,env):
        if node is None: return
        self.node_steps += 1
        if self.node_steps > MAX_NODES*3:
            self.reasons.add("walk-budget")
            return
        if isinstance(node,ast.Attribute):
            owner=self.symbol(node.value,env)
            if owner and owner[0]=="carrier" and node.attr not in FIELD_CARRIERS[owner[1]] and node.attr not in CARRIER_SIBLINGS[owner[1]]:
                # Unknown carrier attributes can expose reflective namespaces
                # and bound method aliases. Withdraw all receiver authority,
                # including local aliases of its tracked field.
                self.invalidate(env,owner)
        if isinstance(node, ast.Lambda):
            self.reasons.add("deferred-lambda")
            self.invalidate_field_references(node,env)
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
            if resolved and resolved[0]=="api" and api in CALLS:
                provider,family,op,role=CALLS[api]
                family=self.digest_family(api,node,env) or family
                self.emit(node,node.func,provider,family,op,role,"call","runtime-unverified" if family!="unknown" else "algorithm-unresolved")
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
                if resolved[0]=="api" and api in CONSTRUCTORS or resolved[0]=="factory" or resolved[0]=="callable-factory" and not node.args and not node.keywords or resolved[0]=="identity-factory" and len(node.args)==1 and not node.keywords and self.identity_argument(node.args[0],env): known=True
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
                    if owner and owner[0] in {"object","hash-object","carrier"}:self.invalidate(env,owner)
            return
        for child in ast.iter_child_nodes(node):
            if isinstance(child,ast.expr):self.expr(child,env)

    def bind(self,node,symbol,env,statement=None):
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

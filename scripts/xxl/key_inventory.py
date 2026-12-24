"""Bounded source-only key and managed-KMS inventory; never import target code.
Only explicit admitted source bytes are parsed. No filesystem/env/service reads.
Key identities are document-local AST positions, never values or value hashes.
"""
from __future__ import annotations
import ast
import hashlib
import json
import sys
from dataclasses import dataclass, replace
from pathlib import PurePosixPath
from typing import Any

MAX_FILES = 128
MAX_SOURCE = 256 * 1024
MAX_TOTAL = 2 * 1024 * 1024
MAX_NODES = 18000
MAX_VISITS = 100000
MAX_FACTS = 4096
MAX_DEPTH = 64

KMS = "python-boto3-kms"
CRYPTO = "python-cryptography"
STDLIB = "python-stdlib"
MQ = ("cryptography.hazmat.primitives.",)
MODULES = frozenset({
    "boto3", "boto3.session", "os", "pathlib",
    "cryptography.hazmat.primitives.asymmetric.rsa",
    "cryptography.hazmat.primitives.asymmetric.ec",
    "cryptography.hazmat.primitives.asymmetric.ed25519",
    "cryptography.hazmat.primitives.asymmetric.ed448",
    "cryptography.hazmat.primitives.asymmetric.x25519",
    "cryptography.hazmat.primitives.asymmetric.x448",
    "cryptography.hazmat.primitives.serialization",
    "cryptography.hazmat.primitives.keywrap",
    "cryptography.hazmat.primitives.ciphers.aead",
    "cryptography.hazmat.primitives.kdf.pbkdf2",
    "cryptography.hazmat.primitives.kdf.hkdf",
    "cryptography.hazmat.primitives.kdf.scrypt",
})
GEN = {
    "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key": "RSA",
    "cryptography.hazmat.primitives.asymmetric.ec.generate_private_key": "EC",
    **{f"cryptography.hazmat.primitives.asymmetric.{q}.{t}PrivateKey.generate": t
       for q,t in (("ed25519","Ed25519"),("ed448","Ed448"),("x25519","X25519"),("x448","X448"))},
}
IMP = {
    "cryptography.hazmat.primitives.serialization.load_pem_private_key":"private",
    "cryptography.hazmat.primitives.serialization.load_der_private_key":"private",
    "cryptography.hazmat.primitives.serialization.load_pem_public_key":"public",
    "cryptography.hazmat.primitives.serialization.load_der_public_key":"public",
    "cryptography.hazmat.primitives.serialization.load_ssh_public_key":"public",
}
# Exact public source signatures verified locally against cryptography
# 50.0.0. No target or provider crypto operation is executed.
WRAP = {f"cryptography.hazmat.primitives.keywrap.{name}": ("unwrap" if "unwrap" in name else "wrap")
        for name in ("aes_key_wrap","aes_key_unwrap","aes_key_wrap_with_padding","aes_key_unwrap_with_padding")}
AEAD = {"cryptography.hazmat.primitives.ciphers.aead.AESGCM":"AES-GCM",
        "cryptography.hazmat.primitives.ciphers.aead.ChaCha20Poly1305":"ChaCha20-Poly1305"}
DERIVE = {"cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC":"PBKDF2",
          "cryptography.hazmat.primitives.kdf.hkdf.HKDF":"HKDF API",
          "cryptography.hazmat.primitives.kdf.scrypt.Scrypt":"scrypt API"}
KMS_OPS = {
    "generate_data_key": ("key-generation", ("KeyId",)),
    "encrypt": ("encrypt", ("KeyId","Plaintext")),
    "decrypt": ("decrypt", ("CiphertextBlob",)),
    "sign": ("sign", ("KeyId","Message","SigningAlgorithm")),
    "verify": ("verify", ("KeyId","Message","Signature","SigningAlgorithm")),
    "create_key": ("create", ()),
    "enable_key": ("activate", ("KeyId",)),
    "disable_key": ("deactivate", ("KeyId",)),
    "rotate_key_on_demand": ("rotate", ("KeyId",)),
    "enable_key_rotation": ("rotation-policy", ("KeyId",)),
    "disable_key_rotation": ("rotation-policy-disable", ("KeyId",)),
    "schedule_key_deletion": ("delete-request", ("KeyId",)),
    "cancel_key_deletion": ("cancel-delete-request", ("KeyId",)),
    "update_alias": ("key-alias-selection", ("AliasName","TargetKeyId")),
    "create_alias": ("key-alias-selection", ("AliasName","TargetKeyId")),
    "get_public_key": ("public-key", ("KeyId",)),
    "describe_key": ("key-read", ("KeyId",)),
    "replicate_key": ("create", ("KeyId","ReplicaRegion")),
}
KMS_OPTIONAL = {
    "generate_data_key": ("KeySpec","NumberOfBytes","EncryptionContext","GrantTokens","Recipient","DryRun"),
    "encrypt": ("EncryptionContext","GrantTokens","EncryptionAlgorithm","DryRun"),
    "decrypt": ("KeyId","EncryptionContext","GrantTokens","EncryptionAlgorithm","Recipient","DryRun"),
    "sign": ("MessageType","GrantTokens","DryRun"),
    "verify": ("MessageType","GrantTokens","DryRun"),
    "create_key": ("Policy","Description","KeyUsage","CustomerMasterKeySpec","KeySpec","Origin","CustomKeyStoreId","BypassPolicyLockoutSafetyCheck","Tags","MultiRegion","XksKeyId"),
    "enable_key_rotation": ("RotationPeriodInDays",),
    "schedule_key_deletion": ("PendingWindowInDays",),
    "get_public_key": ("GrantTokens",),
    "describe_key": ("GrantTokens",),
    "replicate_key": ("Policy","BypassPolicyLockoutSafetyCheck","Description","Tags"),
}
def signature(args,kwargs,required=(),optional=()):
    names=tuple(required)+tuple(optional)
    if len(args)>len(names) or set(kwargs)-set(names) or set(kwargs)&set(names[:len(args)]):return False
    return set(required)<=set(kwargs)|set(names[:len(args)])
def signed_key_operation(family,role,attr,args,kwargs):
    common={"public_key":("private",()),"private_bytes":("private",("encoding","format","encryption_algorithm")),
            "public_bytes":("public",("encoding","format"))}
    if attr in common:
        expected,req=common[attr];return role==expected and signature(args,kwargs,req)
    apis={
      "RSA":{"sign":("private",("data","padding","algorithm")),"verify":("public",("signature","data","padding","algorithm")),
             "encrypt":("public",("plaintext","padding")),"decrypt":("private",("ciphertext","padding"))},
      "EC":{"sign":("private",("data","signature_algorithm")),"verify":("public",("signature","data","signature_algorithm")),
            "exchange":("private",("algorithm","peer_public_key"))},
      "Ed25519":{"sign":("private",("data",)),"verify":("public",("signature","data"))},
      "Ed448":{"sign":("private",("data",)),"verify":("public",("signature","data"))},
      "X25519":{"exchange":("private",("peer_public_key",))},"X448":{"exchange":("private",("peer_public_key",))},
    }
    known=apis.get(family,{}).get(attr)
    return bool(known and known[0]==role and signature(args,kwargs,known[1]))
KNOWN = set(KMS_OPS) | {q.rsplit(".",1)[-1] for q in WRAP} | {"client","Session","generate_private_key","load_pem_private_key","load_pem_public_key","generate_key","public_key","derive","sign","verify","encrypt","decrypt"}
ALLOWED_CONTEXTS={"conditional","test","application-or-unknown"}
@dataclass(frozen=True)
class Value:
    kind: str
    name: str = ""
    origin: str = "unknown"
    pos: tuple[int,int,int] | None = None
    role: str = "unknown"
    family: str = "unknown"
    props: tuple[tuple[str, "Value"], ...] = ()
    data: Any = None
    uncertain: bool = False
UNKNOWN = Value("unknown")
class Limit(ValueError): pass
def fields(obj,names):return type(obj) is dict and set(obj)==set(names)
def identifier_path(path):
    return type(path) is str and 0 < len(path) <= 1024 and not path.startswith("/") and all(x not in ("",".","..") for x in path.split("/")) and "\\" not in path
def qualified(node):
    if isinstance(node,ast.Name):return node.id
    if isinstance(node,ast.Attribute):
        base=qualified(node.value)
        return None if base is None else base+"."+node.attr
    return None
def raw_literal(node):
    # Inspect inert AST literal only; never serialize its value into evidence.
    return node.value if isinstance(node,ast.Constant) and isinstance(node.value,(str,bytes,int,bool,type(None))) else None

class Binders(ast.NodeVisitor):
    """Lexical binding census; nested definitions are not traversed."""
    def __init__(self):self.names={};self.dynamic=False
    def add(self,name):self.names[name]=self.names.get(name,0)+1
    def visit_Name(self,node):
        if isinstance(node.ctx,(ast.Store,ast.Del)):self.add(node.id)
    def visit_Import(self,node):
        for a in node.names:self.add(a.asname or a.name.split(".")[0])
    def visit_ImportFrom(self,node):
        for a in node.names:
            if a.name=="*":self.dynamic=True
            else:self.add(a.asname or a.name)
    def visit_FunctionDef(self,node):self.add(node.name)
    visit_AsyncFunctionDef=visit_FunctionDef
    def visit_ClassDef(self,node):self.add(node.name)
    def visit_Lambda(self,node):pass
    def visit_Global(self,node):self.dynamic=True
    visit_Nonlocal=visit_Global
    def visit_ExceptHandler(self,node):
        if node.name:self.add(node.name)
        self.generic_visit(node)
    def visit_MatchAs(self,node):
        if node.name:self.add(node.name)
        self.generic_visit(node)
    def visit_MatchStar(self,node):
        if node.name:self.add(node.name)
    def visit_MatchMapping(self,node):
        if node.rest:self.add(node.rest)
        self.generic_visit(node)
def census(body):
    c=Binders()
    for s in body:c.visit(s)
    return c

class Analyzer:
    def __init__(self,file,shadow,lifecycle_details=False):
        self.file=file
        self.ord=file["ordinal"];self.lines=file["source"].replace("\r\n","\n").replace("\r","\n").split("\n")
        self.shadow=shadow;self.lifecycle_details=lifecycle_details
        self.facts=[];self.partial=None;self.visits=0;self.depth=0
        self.mode="application-or-unknown";self.emit=True
        self.functions=[];self.active_calls=set();self.tainted=False;self.lexical=set()
    def mark(self,reason="partial-source"):
        if self.partial is None:self.partial=reason
    def site(self,node):
        line=node.lineno;off=node.col_offset
        if line<1 or line>len(self.lines):raise Limit("invalid span")
        raw=self.lines[line-1].encode("utf8")
        if not 0<=off<=len(raw):raise Limit("invalid span")
        col=len(raw[:off].decode("utf8").encode("utf-16-le"))//2+1
        return self.ord,line,col
    def val(self,node,origin="unknown",role="unknown",family="unknown",kind="source"):
        return Value(kind,origin=origin,pos=self.site(node),role=role,family=family)
    def idx(self,v,node,role=None):
        if v.pos is None:return self.val(node,role=role or "unknown")
        if role and v.role=="unknown":return replace(v,role=role)
        return v
    def fact(self,node,provider,family,operation,key=None,evidence=None,reason=None,configuration=False,detail=None):
        if not self.emit:return
        if len(self.facts)>=MAX_FACTS:raise Limit("fact budget")
        p=self.site(node);ev=evidence or ("conditional-call" if self.mode!="application-or-unknown" else "bound-call")
        row={"ordinal":p[0],"line":p[1],"column":p[2],"language":"python","family":family,"parameter":None,
             "provider":provider,"operation":operation,"evidence":ev,"reason":reason,
             "context":self.mode}
        if provider!="unknown":row["library"]=provider
        if key is not None and key.pos is not None:
            a,b,c=key.pos
            row["key"]={"ordinal":a,"line":b,"column":c,"role":key.role,"origin":key.origin}
        if configuration:row["configuration"]="source"
        if detail is not None:row["detail"]=detail
        self.facts.append(row)
    def enter(self):
        self.visits+=1;self.depth+=1
        if self.visits>MAX_VISITS or self.depth>MAX_DEPTH:raise Limit("visit budget")
    def exit(self):self.depth-=1
    def potential(self,node):
        return any(isinstance(n,ast.Call) and ((qualified(n.func) or "").split(".")[-1] in KNOWN) for n in ast.walk(node))
    def invalidate(self,env,authority=False):
        for k,v in list(env.items()):
            if v.kind in ("dict","record","kms","kms-session","aead","derive","file","key","handle") or authority and v.kind in ("module","function","class"):
                env[k]=UNKNOWN
        if authority:self.tainted=True
        self.mark("ambiguous-binding")
    def get(self,node,env):
        self.enter()
        try:return self._get(node,env)
        finally:self.exit()
    def _get(self,node,env):
        if node is None:return UNKNOWN
        if isinstance(node,ast.Name):return env.get(node.id,UNKNOWN)
        if isinstance(node,ast.Constant):
            return Value("literal",origin="literal-marker",pos=self.site(node),data=raw_literal(node))
        if isinstance(node,ast.Attribute):
            base=self.get(node.value,env)
            if base.kind=="module":
                name=base.name+"."+node.attr
                # A module reference is closed to explicitly imported API paths.
                if base.data and not any(name==q or q.startswith(name+".") or name.startswith(q+".") for q in base.data):
                    return UNKNOWN
                return replace(base,name=name)
            if base.kind in ("dict","record") and base.kind=="record":return dict(base.props).get(node.attr,UNKNOWN)
            return UNKNOWN
        if isinstance(node,ast.Subscript):
            v=self.get(node.value,env);key=raw_literal(node.slice)
            if v.kind=="module" and v.name=="os.environ":return self.val(node,"environment-reference")
            if v.kind=="dict" and isinstance(key,str):return dict(v.props).get(key,UNKNOWN)
            if v.kind=="tuple" and type(key) is int and 0<=key<len(v.props):return v.props[key][1]
            return self.val(node) if v.kind in ("dict","tuple") else UNKNOWN
        if isinstance(node,(ast.Tuple,ast.List)):
            vals=[self.get(e,env) for e in node.elts]
            return Value("tuple",props=tuple((str(i),v) for i,v in enumerate(vals))) if isinstance(node,ast.Tuple) and not any(isinstance(e,ast.Starred) for e in node.elts) else UNKNOWN
        if isinstance(node,ast.Dict):
            if any(k is None or not isinstance(raw_literal(k),str) for k in node.keys):
                if self.potential(node):self.mark("unsupported-form")
                return UNKNOWN
            d={}
            for k,v in zip(node.keys,node.values):d[raw_literal(k)]=self.get(v,env)
            return Value("dict",props=tuple(d.items()))
        if isinstance(node,ast.IfExp):
            t=self.get(node.test,env)
            if t.kind=="literal" and type(t.data) is bool:return self.get(node.body if t.data else node.orelse,env)
            old=self.mode;self.mode="conditional"
            try:a=self.get(node.body,dict(env));b=self.get(node.orelse,dict(env))
            finally:self.mode=old
            return a if a==b else self.val(node)
        if isinstance(node,ast.Call):return self.call(node,env)
        if isinstance(node,ast.NamedExpr):
            v=self.get(node.value,env);self.assign(node.target,v,env);return v
        bindings=census((node,)).names
        for k in bindings:env[k]=UNKNOWN
        sensitive={k for k,v in env.items() if v.kind in ("key","handle","kms","kms-session","aead","derive","dict","record","module")}
        calls=any(isinstance(x,ast.Call) for x in ast.walk(node))
        references={x.id for x in ast.walk(node) if isinstance(x,ast.Name)}
        if bindings:self.mark("ambiguous-binding")
        if calls and sensitive&references:self.invalidate(env,any(env[k].kind=="module" for k in sensitive&references))
        if self.potential(node):self.mark("unsupported-form")
        return UNKNOWN
    def imported(self,canonical,allowed):
        top=canonical.split(".")[0]
        if top in self.shadow or self.tainted:
            self.mark("ambiguous-binding")
            return UNKNOWN
        if any(canonical==q or q.startswith(canonical+".") or canonical.startswith(q+".") for q in MODULES):
            return Value("module",name=canonical,data=tuple(allowed))
        return UNKNOWN
    def call(self,node,env):
        # Resolve exact member receiver before evaluating arguments.
        fn=node.func;recv=self.get(fn.value,env) if isinstance(fn,ast.Attribute) else UNKNOWN
        target=self.get(fn,env) if isinstance(fn,ast.Name) or recv.kind=="module" else UNKNOWN
        name=target.name if target.kind=="module" else ""
        attr=fn.attr if isinstance(fn,ast.Attribute) else ""
        args=[self.get(a,env) for a in node.args];kwargs={}
        invalid=any(isinstance(a,ast.Starred) for a in node.args)
        for k in node.keywords:
            v=self.get(k.value,env)
            if k.arg is None or k.arg in kwargs:invalid=True
            else:kwargs[k.arg]=v
        if isinstance(fn,ast.Name) and fn.id in ("eval","exec","globals","locals") and fn.id not in env:
            self.invalidate(env,True);return UNKNOWN
        # Exact imported boto3 class/client authority; no inferred resource API.
        if name in ("boto3.Session","boto3.session.Session"):
            opts=("aws_access_key_id","aws_secret_access_key","aws_session_token","region_name","botocore_session","profile_name","aws_account_id")
            if invalid or not signature(args,kwargs,(),opts) or "botocore_session" in kwargs or len(args)>=5:
                self.mark("unsupported-form");return UNKNOWN
            return Value("kms-session")
        if name=="boto3.client" or recv.kind=="kms-session" and attr=="client":
            first=args[0] if args else kwargs.get("service_name",UNKNOWN)
            service=first.data if first.kind=="literal" else None
            collision=bool(args) and "service_name" in kwargs
            opts=("region_name","api_version","use_ssl","verify","endpoint_url","aws_access_key_id","aws_secret_access_key","aws_session_token","config","aws_account_id")
            shape=not invalid and signature(args,kwargs,("service_name",),opts)
            if service=="kms" and shape and not collision:
                # SDK method belongs to source authority, not proof of actual
                # cloud account/endpoint or installed service model version.
                uncertain="endpoint_url" in kwargs or len(args)>=6 or self.mode!="application-or-unknown"
                ev="conditional-call" if uncertain else "bound-call"
                self.fact(node,KMS,"KMS","client-construction",evidence=ev,reason="version-unverified")
                return Value("kms",pos=self.site(node),uncertain=uncertain)
            if not shape or service is None or collision:self.mark("unsupported-form")
            return UNKNOWN
        if recv.kind=="kms":
            return self.kms_call(node,recv,attr,args,kwargs,invalid)
        if name in GEN:
            family=GEN[name]
            req,optional=(("public_exponent","key_size"),("backend",)) if family=="RSA" else (("curve",),("backend",)) if family=="EC" else ((),())
            if invalid or not signature(args,kwargs,req,optional):
                self.fact(node,CRYPTO,family,"key-generation",evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            key=self.val(node,"generated","private",family,"key")
            self.fact(node,CRYPTO,family,"key-generation",key,reason="version-unverified")
            return key
        if name in IMP:
            req=("data","password") if IMP[name]=="private" else ("data",)
            optional=("backend","unsafe_skip_rsa_key_validation") if IMP[name]=="private" else ("backend",)
            if invalid or not signature(args,kwargs,req,optional):
                self.fact(node,CRYPTO,"key","private-key-import" if IMP[name]=="private" else "public-key-import",evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            src=args[0] if args else kwargs["data"]
            # Preserve provenance at input site when a bound file/environment
            # reference exists; the imported key identity is at the loader call.
            origin=src.origin if src.origin in ("file-reference","environment-reference","user-supplied","literal-marker") else "imported"
            key=self.val(node,origin,IMP[name],"key","key")
            self.fact(node,CRYPTO,"key","private-key-import" if IMP[name]=="private" else "public-key-import",key,reason="version-unverified")
            return key
        if name in WRAP:
            op=WRAP[name];slot="key_to_wrap" if op=="wrap" else "wrapped_key"
            arg=args[1] if len(args)>1 else kwargs.get(slot,UNKNOWN)
            wrapping=args[0] if args else kwargs.get("wrapping_key",UNKNOWN)
            # The exact API call shape is source evidence, not proof of
            # input contents, valid lengths, successful operation or runtime.
            bad=invalid or not signature(args,kwargs,("wrapping_key",slot),("backend",))
            # Exact provider call syntax may be bound with opaque source
            # arguments, but known non-bytes receiver values/managed KeyIds
            # cannot produce plaintext/ciphertext key provenance. File
            # read_bytes source references and byte literals remain admissible
            # without reading data, checking lengths, or invoking a provider.
            def plausible_bytes(v,ciphertext=False):
                if v.role in ("private","public"):return False
                if v.kind=="literal":return type(v.data)is bytes
                if v.kind=="source":return v.origin!="environment-reference"
                if v.kind=="unknown":return True
                if v.kind=="key":return not ciphertext
                return ciphertext and v.kind=="ciphertext"
            bad=bad or not plausible_bytes(wrapping) or not plausible_bytes(arg,ciphertext=op=="unwrap")
            if bad:
                self.fact(node,CRYPTO,"AES API",op,evidence="unknown",reason="unsupported-form")
                self.mark("unsupported-form");return UNKNOWN
            if op=="wrap":
                # The single key edge describes the wrapped target, not
                # the independent wrapping authority. The result is opaque
                # ciphertext and cannot become an AESGCM plaintext key.
                self.fact(node,CRYPTO,"AES API",op,self.idx(arg,node),reason="version-unverified")
                return self.val(node,"derived",kind="ciphertext")
            # Unwrap has no asserted input-key edge (wrapped bytes aren't
            # plaintext keys). Later source consumers can reference this
            # opaque returned origin without claiming runtime success.
            self.fact(node,CRYPTO,"AES API",op,reason="version-unverified")
            return self.val(node,"imported",family="key",kind="key")
        if name in DERIVE:
            required={"PBKDF2":("algorithm","length","salt","iterations"),"HKDF API":("algorithm","length","salt","info"),"scrypt API":("salt","length","n","r","p")}[DERIVE[name]]
            if invalid or not signature(args,kwargs,required,("backend",)):
                self.mark("unsupported-form");return UNKNOWN
            return Value("derive",name=DERIVE[name],pos=self.site(node))
        if recv.kind=="derive" and attr=="derive":
            if invalid or not signature(args,kwargs,("key_material",)):self.mark("unsupported-form");return UNKNOWN
            key=self.val(node,"derived","symmetric",recv.name,"key")
            self.fact(node,CRYPTO,recv.name,"key-derivation",key,reason="version-unverified")
            return key
        if name in AEAD:
            arg=args[0] if args else kwargs.get("key",UNKNOWN)
            if invalid or not signature(args,kwargs,("key",)) or arg.role in ("private","public") or arg.kind=="ciphertext":
                self.fact(node,CRYPTO,AEAD[name],"constructor",evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            key=self.idx(arg,node,"symmetric")
            self.fact(node,CRYPTO,AEAD[name],"constructor",key,reason="version-unverified")
            return Value("aead",name=AEAD[name],props=(("key",key),))
        if name in (f"{q}.generate_key" for q in AEAD):
            family=AEAD[name.rsplit(".",1)[0]]
            required=("bit_length",) if family=="AES-GCM" else ()
            if invalid or not signature(args,kwargs,required):
                self.fact(node,CRYPTO,family,"key-generation",evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            key=self.val(node,"generated","symmetric",family,"key")
            self.fact(node,CRYPTO,family,"key-generation",key,reason="version-unverified");return key
        if recv.kind=="aead" and attr in ("encrypt","decrypt"):
            if invalid or not signature(args,kwargs,("nonce","data","associated_data")):
                self.fact(node,CRYPTO,recv.name,attr,evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            self.fact(node,CRYPTO,recv.name,attr,dict(recv.props)["key"],reason="version-unverified");return UNKNOWN
        if recv.kind=="key" and recv.family not in ("KMS","unknown") and attr in ("public_key","sign","verify","encrypt","decrypt","private_bytes","public_bytes","exchange"):
            op={"public_key":"public-key","private_bytes":"key-export","public_bytes":"key-export","exchange":"key-agreement"}.get(attr,attr)
            if invalid or not signed_key_operation(recv.family,recv.role,attr,args,kwargs):
                self.fact(node,CRYPTO,recv.family,op,evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
            # Only source-side key metadata, never serialized private material.
            if attr=="public_key":
                key=self.val(node,"derived","public",recv.family,"key")
                self.fact(node,CRYPTO,recv.family,op,key,reason="version-unverified");return key
            self.fact(node,CRYPTO,recv.family,op,recv,reason="version-unverified");return UNKNOWN
        if name in ("os.getenv","os.environ.get"):
            return self.val(node,"environment-reference") if not invalid else UNKNOWN
        if name=="pathlib.Path":
            return Value("file",pos=self.site(node)) if not invalid else UNKNOWN
        if recv.kind=="file" and attr=="read_bytes" and not args and not kwargs and not invalid:
            return self.val(node,"file-reference")
        if recv.kind=="dict" and attr=="get":
            k=args[0].data if args and args[0].kind=="literal" else None
            return dict(recv.props).get(k,UNKNOWN) if isinstance(k,str) and len(args)==1 and not kwargs and not invalid else UNKNOWN
        if target.kind=="function" and self.mode=="application-or-unknown" and not invalid and not args and not kwargs:
            n=target.data
            if id(n) in self.active_calls:
                self.mark("limit");return UNKNOWN
            if isinstance(n,ast.FunctionDef) and len(n.body)==1 and isinstance(n.body[0],ast.Return) and not n.decorator_list and not n.args.args and not n.args.posonlyargs and not n.args.kwonlyargs and n.args.vararg is None and n.args.kwarg is None:
                self.active_calls.add(id(n));old=self.emit;self.emit=False
                try:v=self.get(n.body[0].value,dict(env))
                finally:self.emit=old;self.active_calls.remove(id(n))
                if v.kind in ("key","handle"):return replace(v,pos=self.site(node),uncertain=True)
                if v.kind=="kms":return replace(v,pos=self.site(node),uncertain=True)
                return v
        if target.kind=="class" and not invalid and len(args)==1 and not kwargs:
            # A single local non-inherited class constructor is a field map,
            # not arbitrary method execution or dependency injection.
            attr=target.name
            return Value("record",props=((attr,args[0]),))
        if recv.kind in ("dict","record","kms-session","aead","derive","key","handle") or any(v.kind in ("dict","record","kms","kms-session","module","aead","derive","key","handle","class","function") for v in args+list(kwargs.values())):
            self.invalidate(env,any(v.kind in ("module","class","function") for v in args+list(kwargs.values())))
        return UNKNOWN
    def kms_call(self,node,recv,attr,args,kwargs,invalid):
        if attr not in KMS_OPS:
            # A similar method or grant operation is not key lifecycle proof.
            self.mark("unsupported-form")
            return UNKNOWN
        op,required=KMS_OPS[attr]
        bad=invalid or bool(args) or not signature(args,kwargs,required,KMS_OPTIONAL.get(attr,()))
        if attr=="generate_data_key":
            if ("KeySpec" in kwargs)==("NumberOfBytes" in kwargs):bad=True
            spec=kwargs.get("KeySpec",UNKNOWN);size=kwargs.get("NumberOfBytes",UNKNOWN)
            if spec.kind=="literal" and spec.data not in ("AES_128","AES_256"):bad=True
            if size.kind=="literal" and (type(size.data) is not int or size.data<1 or size.data>1024):bad=True
        for k in ("KeyId","TargetKeyId"):
            if k in kwargs:
                v=kwargs[k]
                if v.kind=="key" or v.kind=="ciphertext" or v.kind=="literal" and not isinstance(v.data,str):bad=True
        # An explicit DryRun true or unresolved value can never supply
        # output key material or establish an actual requested crypto role.
        # Keep an uncertain source call, never a generated handle.
        dry=kwargs.get("DryRun")
        if dry is not None and not (dry.kind=="literal" and dry.data is False):
            self.fact(node,KMS,"KMS",op,evidence="unknown",reason="runtime-unverified")
            self.mark("unsupported-form")
            return UNKNOWN
        if bad:
            self.fact(node,KMS,"KMS",op,evidence="unknown",reason="unsupported-form");self.mark("unsupported-form");return UNKNOWN
        ev="conditional-call" if recv.uncertain or self.mode!="application-or-unknown" else "bound-call"
        reason="version-unverified"
        ref=kwargs.get("KeyId",kwargs.get("TargetKeyId",UNKNOWN))
        # The reference is a position, not a string-derived identity. Never
        # compare equal literal aliases/ARNs or emit the inspected value.
        argnode=next((k.value for k in node.keywords if k.arg in ("KeyId","TargetKeyId")),None)
        key=self.idx(ref,argnode) if argnode is not None else None
        def ref_hint():
            if ref.kind=="literal" and isinstance(ref.data,str):
                value=ref.data
                if value.startswith("alias/") or ":alias/" in value:return "key-alias-selection"
                if value.startswith("mrk-") or ":key/mrk-" in value:return "multi-region-key-reference"
            return "key-selection"
        if "KeyId" in kwargs or "TargetKeyId" in kwargs:
            self.fact(argnode,KMS,"KMS",ref_hint(),key,evidence="configured",reason="runtime-unverified",configuration=True)
        if attr in ("generate_data_key","create_key","replicate_key","get_public_key"):
            role="symmetric" if attr=="generate_data_key" else "public" if attr=="get_public_key" else "unknown"
            origin="generated" if attr=="generate_data_key" else "provider-managed"
            key=self.val(node,origin,role,"KMS","handle" if attr in ("create_key","replicate_key") else "key")
            self.fact(node,KMS,"KMS",op,key,evidence=ev,reason=reason)
            if attr=="create_key":
                if kwargs.get("MultiRegion",UNKNOWN).data is True:
                    self.fact(node,KMS,"KMS","multi-region-key-reference",key,evidence="configured",reason="runtime-unverified",configuration=True)
                return Value("dict",props=(("KeyMetadata",Value("dict",props=(("KeyId",key),))),))
            if attr=="replicate_key":
                # ReplicaKeyMetadata is a distinct returned handle. Source
                # cannot prove the target region, service, or version match.
                return Value("dict",props=(("ReplicaKeyMetadata",Value("dict",props=(("KeyId",key),))),))
            if attr=="generate_data_key":
                # The optional recipient may cause output to be encrypted for
                # a recipient instead of the usual plaintext. Do not assume
                # plaintext key bytes or alias its origin from opaque options.
                if "Recipient" in kwargs:
                    self.mark("partial-source")
                    return Value("dict",props=(("KeyId",self.idx(ref,node)),("CiphertextBlob",self.val(node,"derived",kind="ciphertext")),("CiphertextForRecipient",self.val(node,"derived",kind="ciphertext"))))
                # Keys share only the generation-site identity; no key bytes
                # or ciphertext emitted. Ciphertext is not a usable data key.
                return Value("dict",props=(("Plaintext",key),("KeyId",self.idx(ref,node)),("CiphertextBlob",self.val(node,"derived",kind="ciphertext"))))
            if attr=="get_public_key":return Value("dict",props=(("PublicKey",key),("KeyId",self.idx(ref,node))))
            return UNKNOWN
        detail=None
        if self.lifecycle_details and attr in ("enable_key_rotation","schedule_key_deletion"):
            slot={"enable_key_rotation":"RotationPeriodInDays","schedule_key_deletion":"PendingWindowInDays"}[attr]
            value=kwargs.get(slot)
            detail={"kind":"key-lifecycle-request","request":op,"unit":"days","state":"omitted" if value is None else "unknown","effectiveState":"not-observed"}
            if value is not None and value.kind=="literal" and type(value.data)is int and 1<=value.data<=36500:
                # The numeric source argument is captured only. This is not
                # the effective provider interval or API validity guarantee.
                detail.update(state="literal",days=value.data)
            elif value is not None:self.mark("unsupported-form")
        if attr in ("enable_key_rotation","disable_key_rotation","update_alias","create_alias"):
            self.fact(node,KMS,"KMS",op,key,evidence="configured",reason="runtime-unverified",configuration=True,detail=detail)
        else:self.fact(node,KMS,"KMS",op,key,evidence=ev,reason=reason,detail=detail)
        return UNKNOWN
    def assign(self,node,v,env):
        if isinstance(node,ast.Name):env[node.id]=v;return
        if isinstance(node,(ast.Tuple,ast.List)) and v.kind=="tuple" and len(node.elts)==len(v.props) and not any(isinstance(x,ast.Starred) for x in node.elts):
            for a,(_,b) in zip(node.elts,v.props):self.assign(a,b,env)
            return
        if isinstance(node,(ast.Tuple,ast.List)):
            for a in node.elts:self.assign(a,UNKNOWN,env)
            self.mark("unsupported-form");return
        if isinstance(node,(ast.Attribute,ast.Subscript)):
            v=self.get(node.value,env)
            if v.kind in ("class","function"):
                for k,x in list(env.items()):
                    if x is v:env[k]=UNKNOWN
                self.mark("ambiguous-binding")
            else:self.invalidate(env,v.kind=="module")
            return
        if isinstance(node,ast.Starred):self.assign(node.value,UNKNOWN,env)
    def block(self,body,env):
        for s in body:
            self.enter()
            try:stop=self.stmt(s,env)
            finally:self.exit()
            if stop:return True
        return False
    def stmt(self,s,env):
        if isinstance(s,ast.Import):
            for a in s.names:
                name=a.asname or a.name.split(".")[0]
                env[name]=self.imported(a.name if a.asname else name,(a.name,))
            return False
        if isinstance(s,ast.ImportFrom):
            for a in s.names:
                if s.level or not s.module or a.name=="*":
                    if a.name!="*":env[a.asname or a.name]=UNKNOWN
                    else:self.invalidate(env,True)
                else:
                    q=s.module+"."+a.name;env[a.asname or a.name]=self.imported(q,(s.module,q))
            return False
        if isinstance(s,(ast.Assign,ast.AnnAssign)):
            v=self.get(s.value,env)
            for n in s.targets if isinstance(s,ast.Assign) else (s.target,):self.assign(n,v,env)
            return False
        if isinstance(s,ast.AugAssign):self.assign(s.target,UNKNOWN,env);self.get(s.value,env);return False
        if isinstance(s,ast.Expr):self.get(s.value,env);return False
        if isinstance(s,(ast.Return,ast.Raise)):self.get(s.value if isinstance(s,ast.Return) else s.exc,env);return True
        if isinstance(s,ast.If):
            t=self.get(s.test,env)
            if t.kind=="literal" and type(t.data) is bool:
                return self.block(s.body if t.data else s.orelse,env)
            left=dict(env);right=dict(env);old=self.mode;self.mode="test" if old=="test" else "conditional"
            try:lstop=self.block(s.body,left);rstop=self.block(s.orelse,right)
            finally:self.mode=old
            if lstop and rstop:return True
            if lstop or rstop:
                env.clear();env.update(right if lstop else left);return False
            for k in left.keys()|right.keys():env[k]=left.get(k,UNKNOWN) if left.get(k,UNKNOWN)==right.get(k,UNKNOWN) else self.val(s)
            return False
        if isinstance(s,(ast.FunctionDef,ast.AsyncFunctionDef)):
            env[s.name]=Value("function",data=s);self.functions.append((s,set(self.lexical)))
            if any(self.potential(v) for v in (*s.decorator_list,*s.args.defaults,*[v for v in s.args.kw_defaults if v is not None])):
                self.mark("unsupported-form")
            return False
        if isinstance(s,ast.ClassDef):
            # Only class with one direct __init__ assignment; no inheritance,
            # descriptors, custom attribute resolution or other side effects.
            body=s.body
            if not s.bases and not s.decorator_list and not s.keywords and len(body)==1 and isinstance(body[0],ast.FunctionDef):
                f=body[0]
                if f.name=="__init__" and not f.decorator_list and len(f.args.args)==2 and not f.args.posonlyargs and not f.args.kwonlyargs and not f.args.vararg and not f.args.kwarg and not f.args.defaults and len(f.body)==1 and isinstance(f.body[0],ast.Assign):
                    a=f.body[0]
                    if len(a.targets)==1 and isinstance(a.targets[0],ast.Attribute) and isinstance(a.targets[0].value,ast.Name) and a.targets[0].value.id==f.args.args[0].arg and isinstance(a.value,ast.Name) and a.value.id==f.args.args[1].arg and not a.targets[0].attr.startswith("__"):
                        env[s.name]=Value("class",name=a.targets[0].attr);return False
            env[s.name]=UNKNOWN
            if self.potential(s):self.mark("unsupported-form")
            return False
        if isinstance(s,ast.Pass):return False
        if isinstance(s,ast.Delete):
            for t in s.targets:self.assign(t,UNKNOWN,env)
            return False
        # Source branches with unavailable semantics neither execute nor
        # establish ownership. Clear aliases for potential receiver mutation.
        if self.potential(s):self.mark("unsupported-form")
        authority={k for k,v in env.items() if v.kind in ("module","class","function")}
        mutated=False
        for n in ast.walk(s):
            if isinstance(n,(ast.Attribute,ast.Subscript)) and isinstance(n.ctx,(ast.Store,ast.Del)):
                base=n.value
                while isinstance(base,(ast.Attribute,ast.Subscript)):base=base.value
                if isinstance(base,ast.Name) and base.id in authority:mutated=True
            if isinstance(n,ast.Call):
                for arg in (*n.args,*[k.value for k in n.keywords]):
                    if any(isinstance(v,ast.Name) and v.id in authority for v in ast.walk(arg)):mutated=True
        if mutated:self.invalidate(env,True)
        for k in census((s,)).names:env[k]=UNKNOWN
        for k,v in list(env.items()):
            if v.kind in ("dict","record","kms","kms-session","aead","derive","key","handle"):env[k]=UNKNOWN
        return False
    def run(self,tree):
        env={};c=census(tree.body)
        self.block(tree.body,env)
        module_end=dict(env)
        count=0
        # Function bodies are source declaration evidence only; callbacks and
        # arbitrary invocation arguments are not executed or inferred.
        while count<len(self.functions):
            if count>512:raise Limit("function budget")
            s,captured_lexical=self.functions[count];count+=1
            b=census(s.body)
            if b.dynamic:
                self.mark("unsupported-form");continue
            local={k:v for k,v in module_end.items() if c.names.get(k,0)==1}
            for key in set(b.names)|captured_lexical:local[key]=UNKNOWN
            # Source argument origin only if an exact operation consumes it.
            for p in (*s.args.posonlyargs,*s.args.args,*s.args.kwonlyargs):
                local[p.arg]=self.val(p,"user-supplied")
            for p in (s.args.vararg,s.args.kwarg):
                if p is not None:local[p.arg]=UNKNOWN
            old=self.mode;old_lexical=self.lexical
            params={p.arg for p in (*s.args.posonlyargs,*s.args.args,*s.args.kwonlyargs)}
            params|={p.arg for p in (s.args.vararg,s.args.kwarg) if p is not None}
            self.lexical=set(b.names)|params|captured_lexical
            self.mode="test" if s.name.startswith("test_") else "conditional"
            try:self.block(s.body,local)
            finally:self.mode=old;self.lexical=old_lexical
        return self.facts

def analyze(files,lifecycle_details=False):
    if not isinstance(files,list) or len(files)>MAX_FILES:raise ValueError("file budget")
    total=0;seen=set();shadow=set()
    for f in files:
        if not fields(f,("ordinal","sha256","path","language","source")) or f["language"]!="python" or type(f["ordinal"]) is not int or not 1<=f["ordinal"]<=MAX_FILES or f["ordinal"] in seen or not identifier_path(f["path"]) or type(f["source"]) is not str:raise ValueError("input contract")
        raw=f["source"].encode("utf8","strict");total+=len(raw)
        if len(raw)>MAX_SOURCE or total>MAX_TOTAL or hashlib.sha256(raw).hexdigest()!=f["sha256"]:raise ValueError("input digest/budget")
        seen.add(f["ordinal"])
        p=PurePosixPath(f["path"])
        for name in ("boto3","cryptography","os","pathlib"):
            if p.name==name+".py" or p.name=="__init__.py" and p.parent.name==name:shadow.add(name)
    rows=[];remaining=MAX_FACTS
    for f in files:
        status="parsed";reason=None;facts=[]
        try:
            tree=ast.parse(f["source"])
            if sum(1 for _ in ast.walk(tree))>MAX_NODES or remaining<=0:raise Limit("node budget")
            a=Analyzer(f,shadow,lifecycle_details);facts=a.run(tree)
            if a.partial:status="partial";reason=a.partial
            if len(facts)>remaining:raise Limit("batch fact budget")
            remaining-=len(facts)
        except SyntaxError:status="partial";reason="partial-source";facts=[]
        except (Limit,RecursionError,UnicodeError):status="partial";reason="limit";facts=[]
        rows.append({"ordinal":f["ordinal"],"sha256":f["sha256"],"status":status,"reason":reason,"facts":facts})
    return rows

def main():
    if sys.argv[1:] not in ([],["--lifecycle-details"]):raise SystemExit(1)
    try:
        raw=sys.stdin.buffer.read(3*1024*1024+1)
        if len(raw)>3*1024*1024:raise ValueError("request budget")
        def unique(pairs):
            d={}
            for k,v in pairs:
                if k in d:raise ValueError("duplicate input")
                d[k]=v
            return d
        request=json.loads(raw.decode("utf8"),object_pairs_hook=unique)
        if not fields(request,("version","files")) or type(request["version"]) is not int or request["version"]!=1:raise ValueError("request")
        result={"version":1,"rows":analyze(request["files"],"--lifecycle-details" in sys.argv)}
        body=json.dumps(result,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
        if len(body)>2*1024*1024:raise ValueError("output budget")
        sys.stdout.buffer.write(body+b"\n")
        return 0
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
        return 1
if __name__=="__main__":raise SystemExit(main())

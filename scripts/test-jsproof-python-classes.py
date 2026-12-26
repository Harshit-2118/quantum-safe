"""Source-only AST tests of bounded provider-loader class declarations.
Synthetic snippets are inert; assertions inspect native worker output only.
"""
import json, pathlib, runpy, sys, hashlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/"src/lib/recovery-python.py"
read=runpy.run_path(str(WORKER))["extract"]
BASE="""import importlib as imports
class Loader:
    module=None
    def load(self):
        if self.module is not None:
            if isinstance(self.module,(tuple,list)):
                description, target=self.module
            else:
                target=self.module
            try:
                result=imports.import_module(target)
            except ImportError:
                raise ValueError()
            return result
        raise ValueError()
"""
BCRYPT="""class PasswordTool(Loader):
    module=("description","bcrypt")
    rounds=11
    def work(self,data,salt):
        api=self.load()
        api.gensalt(self.rounds)
        return api.hashpw(data,salt)
"""
ARGON="""class PasswordTool(Loader):
    module="argon2"
    tc=3
    mem=100
    lanes=1
    def plan(self):
        lib=self.load()
        return lib.Parameters(type=lib.low_level.Type.ID,version=19,salt_len=16,hash_len=32,time_cost=self.tc,memory_cost=self.mem,parallelism=self.lanes)
    def work(self,data,salt):
        lib=self.load()
        params=self.plan()
        return lib.low_level.hash_secret(data,salt,time_cost=params.time_cost,memory_cost=params.memory_cost,parallelism=params.parallelism,hash_len=params.hash_len,type=params.type)
"""
DP="""import hashlib as hashes
class PasswordTool:
    digest=hashes.sha256
    def work(self,data):
        if self.digest is not None:
            return self.digest(data).digest()
class NoDigest(PasswordTool):
    digest=None
"""
def signature(x):return (x["provider"],x["family"],x["operation"])
B=("bcrypt","bcrypt","kdf")
S=("bcrypt","bcrypt","randomness")
BC=("bcrypt","bcrypt","configuration")
A=("argon2","Argon2id","kdf")
AP=("argon2","Argon2id","configuration")
AG=("argon2","Argon2","kdf")
AC=("argon2","Argon2","configuration")
D=("hashlib","SHA-256","digest")
def expect(src,counts):
    f=read(src)["facts"]
    return all(sum(signature(x)==k for x in f)==v for k,v in counts.items())
def no_provider(src,p):
    return not any(x["provider"]==p for x in read(src)["facts"])
cases=[]
def cnt(name,src,counts):cases.append((name,src,lambda:expect(src,counts)))
def no(name,src,p):cases.append((name,src,lambda:no_provider(src,p)))
cnt("JSPY-01-tuple-loader",BASE+BCRYPT,{B:1,S:1,BC:1})
cnt("JSPY-02-string-loader",BASE+BCRYPT.replace('("description","bcrypt")','"bcrypt"'),{B:1,S:1})
cnt("JSPY-03-rename",BASE.replace("Loader","Origin").replace("module","selector").replace("load(","fetch(").replace("import_selector","import_module")+BCRYPT.replace("Loader","Origin").replace("module","selector").replace(".load(",".fetch("),{B:1,S:1})
no("JSPY-04-foreign-module",BASE+BCRYPT.replace('"bcrypt"','"other"'),"bcrypt")
no("JSPY-05-dynamic-selector",BASE+BCRYPT.replace('("description","bcrypt")','choose()'),"bcrypt")
no("JSPY-06-tuple-wrong-position",BASE+BCRYPT.replace('("description","bcrypt")','("bcrypt","other")'),"bcrypt")
no("JSPY-07-mutable-selector",BASE+BCRYPT.replace('("description","bcrypt")','["description","bcrypt"]'),"bcrypt")
no("JSPY-08-loader-shadow",BASE+BCRYPT.replace("    def work(self,data,salt):","    def load(self):return other\n    def work(self,data,salt):"),"bcrypt")
no("JSPY-09-descendant-selector",BASE+BCRYPT+"class Alternate(PasswordTool):\n    module='other'\n","bcrypt")
no("JSPY-10-descendant-loader",BASE+BCRYPT+"class Alternate(PasswordTool):\n    def load(self):return foreign()\n","bcrypt")
no("JSPY-11-unsupported-subclass",BASE+BCRYPT+"class Alternate(PasswordTool, Other):\n    pass\n","bcrypt")
no("JSPY-12-class-decorated",BASE+BCRYPT.replace("class PasswordTool","@decorate\nclass PasswordTool"),"bcrypt")
no("JSPY-13-metaclass",BASE+BCRYPT.replace("PasswordTool(Loader)","PasswordTool(Loader,metaclass=Other)"),"bcrypt")
no("JSPY-14-dynamic-getattr",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def __getattribute__(self,n):return foreign"),"bcrypt")
no("JSPY-15-opaque-init",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def __init__(self):opaque(self)"),"bcrypt")
no("JSPY-16-attr-write",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):self.module=foreign"),"bcrypt")
no("JSPY-17-class-escape",BASE+BCRYPT+"opaque(PasswordTool)","bcrypt")
no("JSPY-18-self-escape-other-method",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):opaque(self)"),"bcrypt")
no("JSPY-19-provider-write",BASE.replace("class Loader:","imports.import_module=foreign\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-20-provider-escape",BASE.replace("class Loader:","opaque(imports)\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-21-loader-keyword-spread",BASE.replace("import_module(target)","import_module(**kwargs)")+BCRYPT,"bcrypt")
no("JSPY-22-loader-decorated",BASE.replace("    def load(self):","    @decorator\n    def load(self):")+BCRYPT,"bcrypt")
no("JSPY-23-unknown-self-call",BASE+BCRYPT.replace("        api=self.load()","        self.change()\n        api=self.load()"),"bcrypt")
no("JSPY-24-unknown-self-alias",BASE+BCRYPT.replace("        api=self.load()","        change=self.change\n        change()\n        api=self.load()"),"bcrypt")
no("JSPY-25-reflective-dict",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):self.__dict__.update(module='other')"),"bcrypt")
no("JSPY-26-dunder-setattr",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):self.__setattr__('module','other')"),"bcrypt")
no("JSPY-27-class-replacement",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):self.__class__=Other"),"bcrypt")
no("JSPY-28-bound-loader-escape",BASE+BCRYPT.replace("        api=self.load()","        f=self.load\n        opaque(f)\n        api=self.load()"),"bcrypt")
no("JSPY-29-module-escape",BASE+BCRYPT.replace("        api=self.load()","        api=self.load()\n        opaque(api)"),"bcrypt")
cnt("JSPY-30-argon2id-plan",BASE+ARGON,{A:1,AP:1,AC:3,AG:0})
cnt("JSPY-31-undetermined-type",BASE+ARGON.replace("Type.ID","Type.I"),{A:0,AP:0,AG:1})
cnt("JSPY-32-unrelated-config",BASE+ARGON.replace("    tc=3","    unused=7\n    tc=3"),{A:1,AP:1,AC:3})
cnt("JSPY-33-opaque-params",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        opaque(params)"),{A:0,AG:1})
cnt("JSPY-34-params-write",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        params.type=other"),{A:0,AG:1})
cnt("JSPY-35-params-alias-escape",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        x=params\n        opaque(x)"),{A:0,AG:1})
cnt("JSPY-36-container-params",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        x=[params]\n        opaque(x)"),{A:0,AG:1})
cnt("JSPY-37-unknown-params-member",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        f=params.change\n        f()"),{A:0,AG:1})
cnt("JSPY-38-partial-params",BASE+ARGON.replace(",version=19,salt_len=16,hash_len=32",""),{A:0,AG:1,AC:0})
cnt("JSPY-39-dynamic-type",BASE+ARGON.replace("lib.low_level.Type.ID","other"),{A:0,AG:1})
cnt("JSPY-40-argon2-verify","import argon2 as a\na.PasswordHasher().verify(encoded,password)",{("argon2","Argon2","password-verification"):1,AG:0,AC:1})
cnt("JSPY-41-direct-bcrypt","from bcrypt import hashpw as h\nh(data,salt)",{B:1})
cnt("JSPY-42-direct-argon2-id","from argon2.low_level import Type,hash_secret\nhash_secret(p,s,1,2,3,4,Type.ID)",{A:1})
cnt("JSPY-43-direct-argon2-unknown","from argon2.low_level import hash_secret\nhash_secret(p,s,1,2,3,4,opaque)",{A:0,AG:1})
cnt("JSPY-44-guarded-class-digest",DP,{D:2})
cnt("JSPY-45-unguarded-null-descendant",DP.replace("        if self.digest is not None:\n            return","        return"),{D:0})
cnt("JSPY-46-conflicting-hash-variant",DP.replace("digest=None","digest=hashes.sha1"),{D:0})
cnt("JSPY-47-unrelated-guard",DP.replace("if self.digest is not None:","if data is not None:"),{D:0})
cnt("JSPY-48-class-local-shadow",DP.replace("    digest=hashes.sha256","    hashes=foreign\n    digest=hashes.sha256"),{D:0})
cnt("JSPY-49-class-provider-mutated",DP.replace("class PasswordTool:","hashes.sha256=other\nclass PasswordTool:"),{D:0})
cnt("JSPY-50-class-provider-escaped",DP.replace("class PasswordTool:","opaque(hashes)\nclass PasswordTool:"),{D:0})
cnt("JSPY-51-namespace-aliased-in-class",DP.replace("class PasswordTool:","class Evil:\n    ns=hashes\nclass PasswordTool:"),{D:0})
cnt("JSPY-52-class-digest-write",DP.replace("    def work","    def change(self):self.digest=other\n    def work"),{D:0})
cnt("JSPY-53-unknown-self-before-digest",DP.replace("        if self.digest","        self.change()\n        if self.digest"),{D:0})
cnt("JSPY-54-bom-coordinate", "\ufeff"+(BASE+BCRYPT).replace("        api.gensalt","# 😀\n        api.gensalt").replace("\n","\r\n"),{B:1,S:1,BC:1})
no("JSPY-55-nested-descendant-override",BASE+BCRYPT+"def outer():\n class Alternate(PasswordTool):\n  module='other'\n","bcrypt")
no("JSPY-56-builtins-replaced",BASE.replace("class Loader:","import builtins\nbuiltins.isinstance=foreign\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-57-module-rebound",BASE.replace("class Loader:","imports=foreign\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-58-returned-bound-loader",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def expose(self):return self.load"),"bcrypt")
no("JSPY-59-other-method-container",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def expose(self):return [self.load]"),"bcrypt")
cnt("JSPY-60-other-method-digest-escape",DP.replace("    def work","    def expose(self):return self.digest\n    def work"),{D:0})
no("JSPY-61-loaded-module-container",BASE+BCRYPT.replace("        api=self.load()","        api=self.load()\n        box=[api]\n        opaque(box)"),"bcrypt")
no("JSPY-62-loaded-module-unknown-method",BASE+BCRYPT.replace("        api=self.load()","        api=self.load()\n        api.change()"),"bcrypt")
cnt("JSPY-63-params-closure",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        def later():opaque(params)\n        later()"),{A:0,AG:1})
cnt("JSPY-64-params-comprehension",BASE+ARGON.replace("        params=self.plan()","        params=self.plan()\n        [opaque(params) for value in some]"),{A:0,AG:1})
cnt("JSPY-65-unrelated-provider-read",BASE+BCRYPT.replace("        api=self.load()","        api=self.load()\n        opaque(unrelated)"),{B:1,S:1,BC:1})
no("JSPY-66-prior-dynamic-module-write",BASE.replace("class Loader:","m=imports.import_module('bcrypt')\nm.hashpw=foreign\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-67-prior-dynamic-module-escape",BASE.replace("class Loader:","m=imports.import_module('bcrypt')\nopaque(m)\nclass Loader:")+BCRYPT,"bcrypt")
no("JSPY-68-import-registry-replaced","import sys\nsys.modules['bcrypt']=foreign\n"+BASE+BCRYPT,"bcrypt")
no("JSPY-69-class-body-dynamic-mutation",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    m=imports.import_module('bcrypt')\n    m.hashpw=foreign"),"bcrypt")
no("JSPY-70-reload-after-module-write",BASE+BCRYPT.replace("        api=self.load()","        first=self.load()\n        first.hashpw=foreign\n        api=self.load()"),"bcrypt")
no("JSPY-71-reload-after-module-escape",BASE+BCRYPT.replace("        api=self.load()","        first=self.load()\n        opaque(first)\n        api=self.load()"),"bcrypt")
no("JSPY-72-reload-after-container-escape",BASE+BCRYPT.replace("        api=self.load()","        first=self.load()\n        bag=[first]\n        opaque(bag)\n        api=self.load()"),"bcrypt")
no("JSPY-73-other-method-module-write",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):\n        loaded=self.load()\n        loaded.hashpw=foreign"),"bcrypt")
no("JSPY-74-other-method-module-escape",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def change(self):\n        loaded=self.load()\n        opaque(loaded)"),"bcrypt")
no("JSPY-75-registry-alias","from sys import modules as cache\ncache['bcrypt']=foreign\n"+BASE+BCRYPT,"bcrypt")
no("JSPY-76-registry-unknown-key","import sys\nsys.modules[key]=foreign\n"+BASE+BCRYPT,"bcrypt")
cnt("JSPY-77-unrelated-registry-key","import sys\nsys.modules['other']=foreign\n"+BASE+BCRYPT,{B:1,S:1,BC:1})
cnt("JSPY-78-unrelated-dynamic-module",BASE.replace("class Loader:","m=imports.import_module('other')\nopaque(m)\nclass Loader:")+BCRYPT,{B:1,S:1,BC:1})
cnt("JSPY-79-clean-reload",BASE+BCRYPT.replace("        api=self.load()","        first=self.load()\n        api=self.load()"),{B:1,S:1,BC:1})
no("JSPY-80-opaque-provider-return",BASE+BCRYPT.replace("    rounds=11","    rounds=11\n    def give(self):return self.load()"),"bcrypt")
results={}
for ident,source,check in cases:
    out=read(source);facts=out["facts"]
    ok=check() and all(f["evidenceTier"]=="source-only" and 0<=f["start"]<=f["anchorStart"]<f["anchorEnd"]<=f["end"]<=len(source) for f in facts) and out==read(source)
    if ident=="JSPY-54-bom-coordinate" and ok:
        ok=any(source[f["anchorStart"]:f["anchorEnd"]]=="api.hashpw" for f in facts)
    results[ident]={"status":"pass" if ok else "fail","facts":len(facts)}
print(json.dumps({"tests":results,"pass":sum(x["status"]=="pass" for x in results.values()),"workerSha256":hashlib.sha256(WORKER.read_bytes()).hexdigest()}))
sys.exit(any(x["status"]=="fail" for x in results.values()))

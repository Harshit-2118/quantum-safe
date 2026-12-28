"""Source-only semantic controls, with exact operation or explicit absence checks.
No snippets are executed; trusted worker parses AST data.
"""
import ast, json, hashlib, runpy, sys, textwrap
from pathlib import Path
R=Path(__file__).resolve().parents[1]
CASES=[]
H="import hashlib as h\n"
def case(id,source,expected,reason=None):
    if isinstance(source,str): source=textwrap.dedent(source)
    CASES.append((id,source,expected,reason))
def group(track,start,examples):
    for n,(src,want) in enumerate(examples,start):
        case(f"{track}-{n:02d}",src,want)
def f(body): return H+textwrap.dedent(body).lstrip("\n")
# CFG: exact path/line/family; calls in uninvoked bodies are conditional, not runtime.
group(45,1,[
(f("def run():\n return h.sha1(x)\n h.md5(x)\nrun()\n"),[(3,"SHA-1")]),
(f("def run():\n h.md5(x)\n return h.sha1(x)\nrun()\n"),[(3,"MD5"),(4,"SHA-1")]),
(f("def pick(flag):\n if flag:return h.md5\n return h.sha1\npick(unknown)(x)\nh.sha256(x)\n"),[(6,"SHA-256")]),
(f("try:\n raise ValueError()\nexcept ValueError:\n h.sha384(x)\nexcept TypeError:\n h.md5(x)\n"),[(5,"SHA-384")]),
(f("try:\n raise TypeError()\nexcept ValueError:\n h.sha384(x)\nexcept TypeError:\n h.md5(x)\n"),[(7,"MD5")]),
(f("a=h.md5\ntry: a=unknown()\nexcept Exception: a=h.sha1\na(x)\nh.sha512(x)\n"),[(6,"SHA-512")]),
(f("def pick():\n try:return h.md5\n finally:return h.sha256\npick()(x)\n"),[(5,"SHA-256")]),
(f("def pick():\n try:return h.sha1\n finally:pass\npick()(x)\n"),[(5,"SHA-1")]),
(f("def pick():\n try:return h.md5\n finally:\n  if flag:return h.sha1\npick()(x)\nh.sha512(x)\n"),[(7,"SHA-512")]),
(f("for i in []:\n h.md5(x)\nelse:\n h.sha384(x)\n"),[(5,"SHA-384")]),
(f("for i in [1]:\n break\nelse:\n h.md5(x)\nh.sha384(x)\n"),[(6,"SHA-384")]),
(f("a=h.md5\nfor i in unknown:\n a=h.sha1\na(x)\nh.sha384(x)\n"),[(6,"SHA-384")]),
(f("match 'a':\n case 'a' if True: h.sha384(x)\n case _:h.md5(x)\n"),[(3,"SHA-384")]),
(f("match 'a':\n case 'a' if False: h.sha384(x)\n case _:h.md5(x)\n"),[(4,"MD5")]),
(f("a=h.md5\nmatch value:\n case 'a':a=h.sha1\na(x)\nh.sha256(x)\n"),[(6,"SHA-256")]),
(f("with opaque():\n h.sha256(x)\nh.sha384(x)\n"),[(3,"SHA-256"),(4,"SHA-384")]),
(f("with opaque() as h:\n h.sha256(x)\n"),[]),
(f("with opaque() as factory:\n factory(x)\nh.sha384(x)\n"),[(4,"SHA-384")]),
(f("g=(h.md5(x) for x in h.sha256(data))\n"),[(2,"SHA-256")]),
(f("def gen():\n yield h.md5(x)\ngen()\n"),[(3,"MD5")]), # lexical inventory only, extra condition below
(f("g=(factory(x) for x in unknown)\nh.sha384(x)\n"),[(3,"SHA-384")]),
(f("True or h.md5(x)\nTrue and h.sha256(x)\n"),[(3,"SHA-256")]),
(f("False or h.sha1(x)\nFalse and h.md5(x)\n"),[(2,"SHA-1")]),
(f("a=h.md5 if flag else h.sha1\na(x)\nh.sha384(x)\n"),[(4,"SHA-384")]),
(f("if True:h.sha512(x)\nelse:h.md5(x)\n"),[(2,"SHA-512")]),
(f("if False:h.sha512(x)\nelse:h.md5(x)\n"),[(3,"MD5")]),
(f("if unknown:a=h.md5\nelse:a=h.sha256\na(x)\nh.sha1(x)\n"),[(5,"SHA-1")]),
])
# Object identities; shadowed and escaped receivers may not transfer facts.
group(46,1,[
(f("from dataclasses import dataclass\n@dataclass\nclass C:\n make: object=h.sha256\nC().make(x)\n"),[(6,"SHA-256")]),
(f("from dataclasses import dataclass\n@dataclass\nclass C:\n make: object=h.md5\nC(opaque).make(x)\n"),[]),
(f("from dataclasses import dataclass\n@dataclass\nclass C:\n make: object\nc=C(h.sha1)\nopaque(c)\nc.make(x)\nh.sha512(x)\n"),[(9,"SHA-512")]),
(f("class C:\n def __init__(self):self.make=h.sha256\n make=h.md5\nC().make(x)\n"),[(5,"SHA-256")]),
(f("class C:\n def __init__(self):self.make=opaque\n make=h.md5\nC().make(x)\n"),[]),
(f("class C:\n make=h.md5\nc=C()\nc.make=unknown\nc.make(x)\nh.sha1(x)\n"),[(7,"SHA-1")]),
(f("class A:\n def get(self):return h.sha1\nclass B(A):\n def get(self):return super().get()\nB().get()(x)\n"),[(6,"SHA-1")]),
(f("class A:\n def get(self):return h.sha1\nclass B(A):\n def get(self):return opaque\nB().get()(x)\n"),[]),
(f("class A:\n def get(self):return h.sha1\nclass B(unknown,A):\n def get(self):return super().get()\nB().get()(x)\nh.sha512(x)\n"),[(7,"SHA-512")]),
(f("class C:\n @staticmethod\n def get():return h.sha384\nC.get()(x)\n"),[(5,"SHA-384")]),
(f("class C:\n @staticmethod\n def get():return unknown\nC.get()(x)\n"),[]),
(f("class C:\n @opaque\n def get():return h.sha384\nC.get()(x)\nh.sha1(x)\n"),[(6,"SHA-1")]),
(f("class C:\n @classmethod\n def get(cls):return h.sha512\nC().get()(x)\n"),[(5,"SHA-512")]),
(f("class C:\n @classmethod\n def get(cls):return cls.unknown\nC().get()(x)\n"),[]),
(f("class C:\n @classmethod\n def get(cls):return h.sha512\nC.get=unknown\nC.get()(x)\nh.sha1(x)\n"),[(7,"SHA-1")]),
(f("class C:\n def get(self):return h.sha256\nc=C()\nf=c.get\nf()(x)\n"),[(6,"SHA-256")]),
(f("class C:\n def get(self):return h.sha256\nc=C()\nf=c.get\nf=unknown\nf()(x)\n"),[]),
(f("class C:\n def get(self):return h.sha256\nc=C()\nf=c.get\nopaque(c)\nf()(x)\nh.sha1(x)\n"),[(8,"SHA-1")]),
(f("class C:\n @property\n def digest(self):return h.sha512\nC().digest(x)\n"),[(5,"SHA-512")]),
(f("class C:\n @property\n def digest(self):return factory()\nC().digest(x)\n"),[]),
(f("class C:\n @property\n def digest(self):return h.sha512\nc=C()\nc.digest=unknown\nc.digest(x)\nh.sha1(x)\n"),[(8,"SHA-1")]),
(f("class C:\n @property\n def digest(self):return h.sha384\nC().digest(x)\n"),[(5,"SHA-384")]),
(f("class C:\n @property\n def digest(self):return h.sha384\nC.digest(x)\n"),[]),
(f("class C:\n @property\n def digest(self):return h.sha384\nC.digest=unknown\nC().digest(x)\nh.sha512(x)\n"),[(7,"SHA-512")]),
(f("class A:\n def get(self):return h.sha256\nclass B:\n def get(self):return h.md5\nclass C(A,B):pass\nC().get()(x)\n"),[(7,"SHA-256")]),
(f("class A:\n def get(self):return h.sha256\nclass B:\n def get(self):return h.md5\nclass C(B,A):pass\nC().get()(x)\n"),[(7,"MD5")]),
(f("class A:\n def get(self):return h.sha256\nclass B(A):pass\nclass C(A,B):pass\nC().get()(x)\nh.sha1(x)\n"),[(7,"SHA-1")]),
])
# Project-owned imports with explicit admitted topology. Exact source path required.
group(47,1,[
({"pkg/__init__.py":"","pkg/a.py":"from .b import fn\nfn(x)\n","pkg/b.py":"from hashlib import sha256 as fn\n"},[("pkg/a.py",2,"SHA-256")]),
({"pkg/__init__.py":"","pkg/a.py":"from .b import fn\nfn(x)\n","pkg/b.py":"fn=unknown\n"},[]),
({"pkg/__init__.py":"","pkg/a.py":"from .b import fn\nfn(x)\nimport hashlib\nhashlib.sha384(x)\n"},[("pkg/a.py",4,"SHA-384")]),
({"ns/a.py":"from ns.b import fn\nfn(x)\n","ns/b.py":"from hashlib import sha1 as fn\n"},[("ns/a.py",2,"SHA-1")]),
({"ns/a.py":"from ns.b import fn\nfn(x)\n","ns/b.py":"fn=other\n"},[]),
({"ns/a.py":"from ns.b import fn\nfn(x)\nimport hashlib\nhashlib.sha256(x)\n"},[("ns/a.py",4,"SHA-256")]),
({"main.py":"from hashlib import sha1\nsha1(x)\n"},[("main.py",2,"SHA-1")]),
({"main.py":"from hashlib import sha1\nsha1(x)\n","hashlib.py":"def sha1(x):pass\n"},[]),
# The local hashlib shadows sha1, but hmac.digest remains a keyed MAC.
({"main.py":"from hashlib import sha1\nsha1(x)\nimport hmac\nhmac.digest(k,m,'sha512')\n","hashlib/__init__.py":""},[("main.py",4,"HMAC-SHA512")]),
({"a.py":"from b import fn\n","b.py":"from a import fn\n","main.py":"from a import fn\nfn(x)\n"},[]),
({"a.py":"from b import fn\n","b.py":"from hashlib import sha256 as fn\n","main.py":"from a import fn\nfn(x)\n"},[("main.py",2,"SHA-256")]),
({"a.py":"from b import fn\n","b.py":"from a import fn\n","main.py":"from a import fn\nfn(x)\nimport hashlib\nhashlib.sha1(x)\n"},[("main.py",4,"SHA-1")]),
({"a.py":"from hashlib import sha1 as fn\n__all__=['fn']\n","main.py":"from a import fn\nfn(x)\n"},[("main.py",2,"SHA-1")]),
({"a.py":"from hashlib import sha1 as fn\n__all__=['fn']\n","main.py":"from a import *\nfn(x)\n"},[]),
({"a.py":"from hashlib import sha1 as fn\n__all__=unknown\n","main.py":"from a import *\nfn(x)\nimport hashlib\nhashlib.sha256(x)\n"},[("main.py",4,"SHA-256")]),
(f("try:\n from hashlib import sha256 as make\nexcept ImportError:\n from hashlib import sha256 as make\nmake(x)\n"),[(6,"SHA-256")]),
(f("try:\n from hashlib import sha256 as make\nexcept ImportError:\n make=unknown\nmake(x)\n"),[]),
(f("try:\n from unavailable import make\nexcept ImportError:make=unknown\nmake(x)\nh.sha512(x)\n"),[(6,"SHA-512")]),
(f("if __name__=='__main__':h.sha256(x)\n"),[(2,"SHA-256")]),
(f("if False:h.sha256(x)\n"),[]),
(f("if __name__==unknown:make=h.sha1\nmake(x)\nh.sha384(x)\n"),[(4,"SHA-384")]),
({"a/__init__.py":"","a/app.py":"from .util import make\nmake(x)\n","a/util.py":"from hashlib import sha256 as make\n","b/__init__.py":"","b/app.py":"from .util import make\nmake(x)\n","b/util.py":"from hashlib import sha512 as make\n"},[("a/app.py",2,"SHA-256"),("b/app.py",2,"SHA-512")]),
({"a/__init__.py":"","a/app.py":"from .util import make\nmake(x)\n","b/__init__.py":"","b/util.py":"from hashlib import sha512 as make\n"},[]),
({"a/__init__.py":"","a/app.py":"from .util import make\nmake(x)\n","b/__init__.py":"","b/app.py":"from .util import make\nmake(x)\n","b/util.py":"from hashlib import sha512 as make\n"},[("b/app.py",2,"SHA-512")]),
])
# Async consumers; unknown/no-call results remain explicitly non-runtime.
group(48,1,[
(f("async def factory():return h.sha256\nasync def main():\n a=await factory()\n a(x)\n"),[(5,"SHA-256")]),
(f("async def factory():return h.sha256\nasync def main():\n a=factory()\n a(x)\n"),[]),
(f("async def factory():return h.sha256\nasync def main():\n a=await factory()\n opaque(a)\n a(x)\n"),[]),
(f("async def gen():\n yield h.sha384\nasync def main():\n async for item in gen():item(x)\n"),[(5,"SHA-384")]),
(f("async def gen():\n yield h.sha384\nasync def main():\n item=gen()\n item(x)\n"),[]),
(f("async def gen():\n yield h.sha384\n yield h.sha1\nasync def main():\n async for item in gen():item(x)\n h.sha512(x)\n"),[(7,"SHA-512")]),
(f("async def main():\n async with opaque() as c:\n  h.sha256(x)\n"),[(4,"SHA-256")]),
(f("async def main():\n async with opaque() as h:\n  h.sha256(x)\n"),[]),
(f("async def main():\n async with opaque() as f:\n  f(x)\n h.sha384(x)\n"),[(5,"SHA-384")]),
(f("import asyncio as a\nasync def first():return h.sha512\nasync def second():return h.sha1\nasync def main():\n x,y=await a.gather(first(),second())\n x(v)\n y(v)\n"),[(7,"SHA-512"),(8,"SHA-1")]),
(f("import asyncio as a\nasync def first():return h.sha512\nasync def second():return h.sha1\nasync def main():\n a=opaque\n x,y=await a.gather(first(),second())\n x(v)\n y(v)\n"),[]),
(f("import asyncio\nasync def first():return h.sha512\nasync def second():return h.sha1\nasync def main():\n x,y=await asyncio.gather(first(),second(),return_exceptions=True)\n x(v)\n y(v)\n h.sha384(v)\n"),[(9,"SHA-384")]),
(f("def factory():return h.sha256\ncb=factory\ncb()(x)\n"),[(4,"SHA-256")]),
(f("def factory():return h.sha256\nregister(factory)\n"),[]),
(f("def factory():return h.sha256\nunknown.add_done_callback(factory)\nunknown.result()(x)\nh.sha1(x)\n"),[(5,"SHA-1")]),
(f("from asyncio import run\nasync def factory():return h.sha256\nrun(factory())(x)\n"),[(4,"SHA-256")]),
(f("from asyncio import create_task\nasync def factory():return h.sha256\ncreate_task(factory())(x)\n"),[]),
(f("from asyncio import run\nasync def factory():return h.sha256\nrun=opaque\nrun(factory())(x)\nh.sha1(x)\n"),[(6,"SHA-1")]),
(f("from functools import partial as wrap\nwrap(h.sha384)(x)\n"),[(3,"SHA-384")]),
(f("from fake import partial as wrap\nwrap(h.sha384)(x)\n"),[]),
(f("from functools import partial as wrap\nf=wrap(h.sha384)\nf.keywords['x']=unknown\nf(x)\nh.sha1(x)\n"),[(6,"SHA-1")]),
(f("def route(make=h.sha512):return make(x)\nroute(h.sha384)\n"),[(2,"SHA-384")]),
(f("def route(make=h.sha512):return make(x)\nroute(opaque)\n"),[]),
(f("def route(make=h.sha512):return make(x)\nroute(unknown if flag else h.sha1)\nh.sha256(x)\n"),[(4,"SHA-256")]),
(f("async def make():return h.sha512\nasync def main():\n (await make())(x)\n"),[(4,"SHA-512")]),
(f("async def make():return h.sha512\nasync def main():\n make()(x)\n"),[]),
(f("async def make():\n await opaque()\n return h.sha512\nasync def main():\n (await make())(x)\n h.sha256(x)\n"),[(7,"SHA-256")]),
])
# Supplemental adversarial controls for new rules (no extra task credit).
case("AUX-partial-namespace-escape",f("import functools as ft\nopaque(ft)\na=ft.partial(h.sha256)\na(x)\nh.sha1(x)\n"),[(6,"SHA-1")])
case("AUX-partial-alias-escape",f("from functools import partial\na=partial(h.sha256)\nopaque(a)\na(x)\nh.sha1(x)\n"),[(6,"SHA-1")])
case("AUX-dataclass-shadow",f("from fake import dataclass\n@dataclass\nclass C:\n make: object\nC(h.sha1).make(x)\n"),[])
case("AUX-dataclass-extra-arg",f("from dataclasses import dataclass\n@dataclass\nclass C:\n make: object=h.sha1\nC(h.sha256,h.md5).make(x)\n"),[])
case("AUX-property-setter",f("class C:\n @property\n def make(self):return h.sha1\n @make.setter\n def make(self,v):pass\nC().make(x)\nh.sha512(x)\n"),[(8,"SHA-512")])
case("AUX-scheduler-namespace-escape",f("import asyncio\nopaque(asyncio)\nasync def make():return h.sha1\nasyncio.run(make())(x)\nh.sha512(x)\n"),[(6,"SHA-512")])
case("AUX-gather-unawaited",f("import asyncio\nasync def make():return h.sha1\nasync def main():\n f,g=asyncio.gather(make(),make())\n f(x)\n g(x)\nh.sha512(x)\n"),[(8,"SHA-512")])
case("AUX-target-addressing",f("table[h.md5(x).digest()]=h.sha256(y).digest()\n"),[(2,"MD5"),(2,"SHA-256")])
case("AUX-target-delete",f("del table[h.sha384(x).digest()]\n"),[(2,"SHA-384")])
case("AUX-target-augmented",f("table[h.sha512(x).digest()]+=1\n"),[(2,"SHA-512")])
def admission(root):
    import tempfile
    w=runpy.run_path(str(root/"scripts/depth-inventory.py"))
    raw=b"import hashlib\nhashlib.sha256(payload)\n"
    with tempfile.TemporaryDirectory(prefix="closure-py-admit-") as directory:
        d=Path(directory);base=d/"admitted";base.mkdir()
        file=base/"unit.py";file.write_bytes(raw)
        outside=d/"outside.py";outside.write_bytes(raw)
        m=d/"manifest.json";m.write_text(json.dumps({"version":1,"files":[{"path":"unit.py","sha256":hashlib.sha256(raw).hexdigest()}]}))
        def observe():
            try:
                _,rows=w["admit"](m,base)
                return ["admitted",len(rows),rows[0]["sha256"]==hashlib.sha256(raw).hexdigest()]
            except (OSError,ValueError):return ["rejected",0,False]
        rows=[]
        def report(id,want):
            got=observe();rows.append(dict(id=id,state="pass" if got==want else "fail",expected=want,observed=got))
        report("47-25",["admitted",1,True]);file.unlink()
        try:file.symlink_to(outside)
        except OSError:
            rows.extend(dict(id=i,state="skip",expected="symlink boundary",observed="symlink creation unavailable") for i in ("47-26","47-27"));return rows
        report("47-26",["rejected",0,False]);file.unlink();file.write_bytes(raw)
        report("47-27",["admitted",1,True])
        return rows

def context_controls(root):
    w=runpy.run_path(str(root/"scripts/closure-context.py"))
    cases=[
      ("AUX-cli-guard-shadow",'__name__=unknown\nif __name__=="__main__":target()\n',"unknown"),
      ("AUX-cli-guard-inverse",'if __name__!="__main__":target()\n',"unknown"),
      ("AUX-cli-guard-reverse",'if "__main__"==__name__:target()\n',"cli-command"),
      ("AUX-export-mutation",'def api():target()\n__all__=["api"]\n__all__.clear()\n',"unknown"),
      ("AUX-export-rebound",'def api():target()\n__all__=["api"]\napi=unknown\n',"unknown"),
      ("AUX-export-known",'def api():target()\n__all__=["api"]\n',"library-export"),
      ("AUX-benchmark-lookalike",'from fake import timeit\ndef trial():target()\ntimeit(trial)\n',"unknown"),
      ("AUX-benchmark-rebound",'from timeit import timeit\ndef trial():target()\ntimeit=unknown\ntimeit(trial)\n',"unknown"),
      ("AUX-benchmark-explicit",'from timeit import timeit as timer\ndef trial():target()\ntimer(trial)\n',"benchmark-harness"),
    ]
    rows=[]
    for id,s,want in cases:
      offset=s.index("target()");line=s[:offset].count("\n")+1;column=len(s[s.rfind("\n",0,offset)+1:offset].encode("utf-16-le"))//2+1
      got=w["classify_source"](s,line,column)
      rows.append(dict(id=id,state="pass" if got["context"]==want else "fail",expected=want,observed=got))
    return rows
def execute(root):
    w=runpy.run_path(str(root/"src/lib/python-flow.py"));rows=[]
    for id,src,want,reason in CASES:
        try:
            out=w["ProjectFlow"](src).analyze() if isinstance(src,dict) else w["analyze_flow"](ast.parse(src),src,"main.py")
            calls=out["calls"]
            actual=sorted((x["path"],x["start"]["line"],x["algorithm"]) if isinstance(src,dict) else (x["start"]["line"],x["algorithm"]) for x in calls)
            expected=sorted(want); ok=actual==expected and not out["limitReached"]
            if id=="45-20":ok=ok and all(x["conditional"] and not x["callChains"] for x in calls)
            rows.append(dict(id=id,state="pass" if ok else "fail",expected=expected,observed=actual,skipped=out["skippedCalls"]))
        except Exception as ex:rows.append(dict(id=id,state="fail",expected=want,observed=type(ex).__name__))
    return rows + admission(root) + context_controls(root)
if __name__=="__main__":
    root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else R
    rows=execute(root);print(json.dumps({"version":1,"results":rows,"counts":{x:sum(r["state"]==x for r in rows) for x in ("pass","fail")}},sort_keys=True))
    raise SystemExit(int(any(r["state"]=="fail" for r in rows)))

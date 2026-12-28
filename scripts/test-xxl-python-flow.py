"""Native, non-executing synthetic ownership, control flow and injection tests.
Every ID checks its own source-site projection. Sources are AST data only.
"""
import ast,hashlib,json,runpy,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
CASES=[]
def c(id,source,expected,goal='operation'):
    CASES.append((id,source,expected,goal))
# Intent declared before running baseline. Pairs: path,line,family; optional conditional.
def p(line,family,cond=None): return ('main.py',line,family,cond)
H='import hashlib as h\n'
M='from hashlib import md5 as f\n'
# 04: ownership
c('04-01','import hashlib as digestor\ndigestor.sha384(data)\n',[p(2,'SHA-384')])
c('04-02','from hashlib import sha512 as hash_data\nhash_data(payload)\n',[p(2,'SHA-512')])
c('04-03',{'pkg/__init__.py':'','pkg/impl.py':'from hashlib import sha256 as make\n','pkg/main.py':'from .impl import make\nmake(data)\n'},[('pkg/main.py',2,'SHA-256',None)])
c('04-04',M+'from other import *\nf(payload)\n',[])
c('04-05',{'pkg/__init__.py':'from .impl import f\n','pkg/impl.py':'from hashlib import sha384 as f\n','main.py':'from pkg import f\nf(data)\n'},[p(2,'SHA-384')])
c('04-06',H+'def run(h):\n return h.sha1(payload)\nrun(fake)\n',[])
c('04-07',H+'getattr=custom\ngetattr(h,"sha1")(payload)\n',[])
c('04-08',{'ns/impl.py':'from hashlib import sha1 as f\n','main.py':'from ns.impl import f\nf(data)\n'},[p(2,'SHA-1',False)])
c('04-08-shadow',{'ns/impl.py':'from hashlib import sha1 as f\n','main.py':'from ns.impl import f\nf=other\nf(data)\n'},[])
c('04-09',{'a/hashlib.py':'def sha1(x): return x\n','b/hashlib.py':'def sha1(x): return x\n','main.py':'import a.hashlib as h\nh.sha1(data)\n'},[])
c('04-10',H+'def outer():\n f=h.sha1\n def inner():\n  return f(data)\n return inner()\nouter()\n',[p(5,'SHA-1')])
c('04-11',H+'def outer():\n f=h.md5\n def inner(): return f(data)\n f=h.sha384\n return inner()\nouter()\n',[p(4,'SHA-384')])
c('04-12',H+'def outer():\n f=h.md5\n def inner():\n  nonlocal f\n  f=other\n return inner\nouter()()(data)\n',[])
c('04-13',M+'def mutate():\n global f\n f=other\nmutate()\nf(data)\n',[])
c('04-14',H+'f=h.sha1\ndef run(make=f): return make(payload)\nf=other\nrun()\n',[p(3,'SHA-1')])
c('04-15',H+'def factory():\n f=h.sha512\n def inner(): return f(payload)\n return inner\nfactory()()\n',[p(4,'SHA-512')])
c('04-16',H+'def outer():\n f=h.md5\n def inner(): return f(payload)\n opaque(inner)\nouter()\n',[])
c('04-17',H+'@opaque\ndef factory(): return h.md5\nf=factory()\nf(payload)\n',[])
c('04-18',H+'from functools import partial\nf=partial(h.sha512)\nf(payload)\n',[p(4,'SHA-512')])
c('04-19',H+'class C:\n def __init__(self): self.make=h.sha256\n def run(self): return self.make(data)\nC().run()\n',[p(4,'SHA-256')])
c('04-20',H+'class C:\n make=h.sha384\nC.make(data)\n',[p(4,'SHA-384')])
c('04-21',H+'class C:\n @staticmethod\n def run(): return h.sha1(data)\nC.run()\n',[p(4,'SHA-1')])
c('04-22',H+'class C:\n @classmethod\n def run(cls): return h.sha512(data)\nC.run()\n',[p(4,'SHA-512')])
c('04-23',H+'class C:\n @property\n def make(self): return h.md5\nC().make(data)\n',[p(5,'MD5')])
c('04-24',H+'class A:\n def make(self): return h.md5\nclass B:\n def make(self): return other\nclass C(A,B): pass\nC().make()(data)\n',[p(7,'MD5')])
c('04-25',H+'class A:\n def make(self): return h.sha256\nclass B(A):\n def make(self): return super().make()\nB().make()(data)\n',[p(6,'SHA-256')])
c('04-26',H+'class C:\n def make(self): return h.sha256\nC.make=other\nC().make()(data)\n',[])
c('04-27',H+'from dataclasses import dataclass\n@dataclass\nclass C:\n make: object\nC(h.sha1).make(payload)\n',[p(6,'SHA-1')])
# 05: control
c('05-01',H+'def run(flag):\n if flag: return None\n return h.sha256(data)\nrun(unknown)\n',[p(4,'SHA-256',True)])
c('05-02',H+'if False: h.md5(data)\nelse: h.sha384(data)\n',[p(3,'SHA-384')])
c('05-03',H+'digest=h.sha1 if flag else h.sha512\ndigest(data)\n',[])
c('05-04',H+'match "x":\n case "x" if False: h.sha1(data)\n case _: h.md5(data)\n',[p(4,'MD5')])
c('05-05',H+'False and h.sha512(payload)\nTrue and h.sha1(payload)\n',[p(3,'SHA-1',False)])
c('05-06',H+'(make := h.sha384)\nmake(payload)\n',[p(3,'SHA-384')])
c('05-07',H+'assert True, h.sha1(payload)\nh.sha512(payload)\n',[p(3,'SHA-512')])
c('05-08',H+'def stop():\n return None\n h.md5(data)\nstop()\n',[])
c('05-09',H+'if flag: make=h.sha384\nelse: make=h.sha384\nmake(data)\n',[p(4,'SHA-384')])
c('05-10',H+'try: raise ValueError()\nexcept TypeError: h.md5(data)\nexcept ValueError: h.sha512(data)\n',[p(4,'SHA-512',True)])
c('05-11',H+'try: raise KeyError("x")\nexcept: h.sha1(data)\n',[p(3,'SHA-1',True)])
c('05-12',H+'try: marker=1\nexcept TypeError: pass\nelse: h.sha256(data)\n',[p(4,'SHA-256',True)])
c('05-13',H+'f=h.sha1\ntry: x=other\nfinally: f=h.sha384\nf(data)\n',[p(5,'SHA-384')])
c('05-14',H+'def f():\n raise ValueError()\n h.sha512(data)\nf()\n',[])
c('05-15',H+'with opaque() as f:\n f(payload)\nh.sha1(payload)\n',[p(4,'SHA-1')])
c('05-16',H+'def choose():\n try: return h.sha1\n finally: return h.sha512\nchoose()(data)\n',[p(5,'SHA-512')])
c('05-17',H+'def run():\n try: raise TypeError()\n except TypeError: return h.sha256(payload)\nrun()\n',[p(4,'SHA-256',True)])
c('05-18',H+'try: f=h.sha1\nexcept Exception: f=opaque\nf(payload)\n',[])
c('05-19',H+'f=h.sha512\nfor f in []: h.md5(data)\nf(data)\n',[p(4,'SHA-512')])
c('05-20',H+'f=h.sha1\nwhile flag:\n f(payload)\n f=other\n',[])
c('05-21',H+'for f in [h.sha1]:\n break\nelse: h.md5(data)\nf(data)\n',[p(5,'SHA-1')])
c('05-22',H+'for f in [h.sha384]:\n continue\n h.md5(data)\nf(data)\n',[p(5,'SHA-384')])
c('05-23',H+'for f in []: h.md5(data)\nelse: h.sha1(data)\n',[p(3,'SHA-1')])
c('05-24',M+'items=[f for f in values]\nf(payload)\n',[p(3,'MD5')])
c('05-25',H+'g=(h.md5(data) for x in h.sha1(payload))\n',[p(2,'SHA-1')])
# budgets validated via explicit fields below
c('05-26',H+'def recursive(n):\n return recursive(n)\nrecursive(unknown)\n',[],'recursive')
c('05-27',H+'x=0\n'*20100+'h.md5(data)\n',[],'budget')
# 06: execution vs declarations
c('06-01',H+'async def make(): return h.sha384\nasync def app():\n fn=await make()\n return fn(payload)\n',[p(5,'SHA-384',True)])
c('06-02',H+'async def make(): return h.sha1\nfn=make()\nfn(payload)\n',[])
c('06-03',H+'import asyncio\nasync def a(): return h.sha1\nasync def b(): return h.sha512\nasync def run():\n f,g=await asyncio.gather(a(),b())\n f(payload)\n g(payload)\n',[p(7,'SHA-1'),p(8,'SHA-512')])
c('06-04',H+'import asyncio\nasync def make(): return h.sha1\nasync def run():\n f=asyncio.create_task(make())\n f(payload)\n',[])
c('06-05',H+'async def run():\n async with opaque() as f:\n  f(payload)\n h.sha512(data)\n',[p(5,'SHA-512',True)])
c('06-06',H+'async def gen():\n yield h.sha512\nasync def run():\n async for f in gen(): f(payload)\n',[p(5,'SHA-512',True)])
c('06-07',H+'async def run():\n f=h.sha1\n try: await opaque()\n except Exception: f=other\n f(payload)\n',[])
c('06-08',H+'async def make(): return h.sha1\nasync def run():\n f=await make()\n await handler(f)\n f(payload)\n',[])
c('06-09',H+'import asyncio\nasync def make(): return h.sha384\nf=asyncio.run(make())\nf(payload)\n',[p(5,'SHA-384')])
c('06-10',H+'class Service:\n def __init__(self,make): self.make=make\n def run(self): return self.make(payload)\nService(h.sha384).run()\n',[p(4,'SHA-384')])
c('06-11',H+'def run(make=h.sha512): return make(payload)\nrun()\n',[p(2,'SHA-512')])
c('06-12',H+'f=h.sha512\nf=opaque\nf(payload)\n',[])
c('06-13',H+'services={"hash":h.sha1}\nservices["hash"](payload)\n',[p(3,'SHA-1')])
c('06-14',H+'class Service:\n def run(self): return h.sha384(payload)\nservice=Service()\nservice.run()\n',[p(3,'SHA-384')])
c('06-15',H+'from fastapi import Depends\ndef make(): return h.sha1\ndef route(f=Depends(make)): return f(payload)\n',[])
c('06-16',H+'def f(make=h.md5): return make(payload)\nf(mock)\n',[])
c('06-17',H+'def a(): return h.sha1\ndef b(): return h.sha512\nfactory=a if flag else b\nfactory()(payload)\n',[])
c('06-18',H+'try: from missing_pkg import sha1 as make\nexcept ImportError: make=h.sha512\nmake(data)\n',[])
c('06-19',H+'def make(): return h.sha1\ncallback=make\ncallback()(payload)\n',[p(4,'SHA-1')])
c('06-20',H+'def handler(): return h.sha1\nregister(handler)\n',[])
c('06-21',H+'@router.get("/")\ndef route(): return h.sha384(payload)\n',[p(3,'SHA-384',True)])
c('06-22',H+'def f(): return h.sha1\nfuture.add_done_callback(f)\nfuture.result()(payload)\n',[])
c('06-23',H+'executor.submit(h.sha1,payload)\n',[])
c('06-24',H+'@pytest.fixture\nasync def make(): return h.sha1\nasync def test_x(make):\n f=await make()\n f(data)\n',[])
c('06-25',{'a.py':'from b import get\nf=get()\nf(payload)\n','b.py':'from a import f\ndef get():return f\n'},[])
c('06-26',H+'fn=opaque(h.sha1)\nfn(payload)\n',[])
c('06-27',H+'a=h.sha384\nb=other\nf=a if flag else b\nf(payload)\n',[])
def main():
    worker=Path(sys.argv[1]) if len(sys.argv)>1 else R/'src/lib/python-flow.py'
    ns=runpy.run_path(str(worker));rows=[]
    for id,src,expected,goal in CASES:
        try:
            if isinstance(src,dict): out=ns['ProjectFlow'](src).analyze()
            else: out=ns['analyze_flow'](ast.parse(src),src,'main.py')
            actual=sorted((x['path'],x['start']['line'],x['algorithm'],x['conditional']) for x in out['calls'])
            exp=sorted(expected,key=lambda x:x[:3])
            matches=len(exp)==len(actual) and all(e[:3]==a[:3] and (e[3] is None or e[3]==a[3]) for e,a in zip(exp,actual))
            budget=bool(out['limitReached']);skip=out['skippedCalls']
            if goal=='budget': ok=matches and budget
            elif goal=='recursive':ok=matches and (skip.get('recursive-call',0)>0 or out.get('interproceduralCalls',0)>0)
            else:ok=matches and not budget
            rows.append(dict(id=id,state='pass' if ok else 'fail',expected=exp,actual=actual,limit=budget,skipped=skip,issues=sorted({i['reason'] for i in out.get('issues',[])})))
        except (ValueError,KeyError,TypeError,RecursionError) as ex:
            rows.append(dict(id=id,state='fail',expected=expected,actual=[],error=type(ex).__name__))
    print(json.dumps(dict(version=1,results=rows,counts={x:sum(r['state']==x for r in rows) for x in ('pass','fail')},workerSha256=hashlib.sha256(worker.read_bytes()).hexdigest()),sort_keys=True))
    return int(any(r['state']=='fail' for r in rows))
if __name__=='__main__':raise SystemExit(main())

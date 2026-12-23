"""Predeclared inert Python root and scope challenge; no fixture execution."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

WORKER = Path(__file__).resolve().parents[1] / "src/lib/python-pq-inventory.py"
if len(sys.argv) > 1:
    WORKER = Path(sys.argv[1]).resolve()
K = "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\n"
S = "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey as S\n"
H = K+"def key(): return K.generate()\n"
CALL = "from helper import key\nkey().public_key().encapsulate()\n"
cases=[]
def case(ident, files, roots, facts, status=None):
    cases.append((ident,files,roots,sorted(facts),status))
def gen(i): return (i,"key-generation","ML-KEM-768")
def enc(i): return (i,"encapsulation","ML-KEM-768")
def sign(i): return (i,"sign","ML-DSA-44")
def sgen(i): return (i,"key-generation","ML-DSA-44")
case("R01-flat-legacy",{"app.py":CALL,"helper.py":H},None,[enc(1),gen(2)],"bounded")
case("R02-flat-explicit",{"app.py":CALL,"helper.py":H},["."],[enc(1),gen(2)],"bounded")
case("R03-src-root",{"main.py":CALL,"src/helper.py":H},["src"],[enc(1),gen(2)],"bounded")
case("R04-src-no-optin",{"main.py":CALL,"src/helper.py":H},None,[], "partial")
case("R05-wrong-root",{"main.py":CALL,"src/helper.py":H},["."],[], "partial")
case("R06-nested-root",{"workspace/app/main.py":CALL,"workspace/app/helper.py":H},["workspace/app"],[enc(1),gen(2)],"bounded")
case("R07-renamed-root",{"main.py":CALL,"newname/helper.py":H},["newname"],[enc(1),gen(2)],"bounded")
case("R08-two-unique",{"main.py":CALL,"left/helper.py":H,"right/unrelated.py":"pass"},["left","right"],[enc(1),gen(2)],"bounded")
case("R09-two-collision",{"main.py":CALL,"left/helper.py":H,"right/helper.py":"def key(): return other"},["left","right"],[],"partial")
case("R10-no-suffix",{"main.py":CALL,"src/another/helper.py":H},["src"],[],"partial")
case("R11-missing-root",{"main.py":K+"K.generate()"},["not-admitted"],[],"partial")
case("R12-overlap",{"main.py":CALL,"src/helper.py":H},[".","src"],[],"failed")
case("R13-case-roots",{"main.py":CALL,"src/helper.py":H},["SRC","src"],[],"failed")
case("R14-empty-roots",{"main.py":K+"K.generate()"},[],[],"failed")
case("R15-traversal",{"main.py":K+"K.generate()"},["../src"],[],"failed")
case("R16-regular-package",{"main.py":"from pkg.helper import key\nkey().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[enc(1),gen(3)],"bounded")
case("R17-relative-reexport",{"main.py":"from pkg import key\nkey().public_key().encapsulate()","src/pkg/__init__.py":"from .helper import key","src/pkg/helper.py":H},["src"],[enc(1),gen(3)],"bounded")
case("R18-relative-parent",{"src/pkg/consumer/main.py":"from ..helper import key\nkey().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/consumer/__init__.py":"","src/pkg/helper.py":H},["src"],[enc(1),gen(4)],"bounded")
case("R19-missing-parent",{"main.py":"from pkg.helper import key\nkey().public_key().encapsulate()","src/pkg/helper.py":H},["src"],[],"partial")
case("R20-package-module-collision",{"main.py":"from pkg.helper import key\nkey().public_key().encapsulate()","src/pkg.py":"pass","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[],"partial")
case("R21-root-relative-denied",{"main.py":"from .helper import key\nkey().public_key().encapsulate()","src/helper.py":H},["src"],[],"partial")
case("R22-provider-shadow",{"main.py":K+"K.generate()","src/cryptography.py":"pass"},["src"],[],"partial")
case("R23-excluded-provider-shadow",{"main.py":K+"K.generate()","src/helper.py":"pass","other/cryptography.py":"pass"},["src"],[gen(1)],"bounded")
case("R24-partial-provider-package",{"main.py":K+"K.generate()","src/cryptography/sub.py":"pass"},["src"],[],"partial")
case("R25-case-module-collision",{"main.py":CALL,"src/helper.py":H,"src/Helper.py":"def key(): return other"},["src"],[],"partial")
case("R26-broken-package",{"main.py":"from pkg.helper import key\nkey().public_key().encapsulate()","src/pkg/__init__.py":"def broken(","src/pkg/helper.py":H},["src"],[],"partial")
case("R27-unrelated-broken",{"main.py":CALL,"src/helper.py":H,"src/broken.py":"def broken("},["src"],[enc(1),gen(2)],"partial")
case("R28-cycle",{"main.py":CALL,"src/helper.py":"from loop import key","src/loop.py":"from helper import key"},["src"],[],"partial")
case("R29-diamond",{"main.py":"from a import key as one\nfrom b import key as two\none().public_key().encapsulate()\ntwo().public_key().encapsulate()","src/a.py":"from helper import key","src/b.py":"from helper import key","src/helper.py":H},["src"],[enc(1),enc(1),gen(4)],"bounded")
case("R30-wrapper-default",{"main.py":"from helper import key\nkey().public_key().encapsulate()","src/helper.py":K+"def key(cls=K): return cls.generate()"},["src"],[enc(1),gen(2)],"bounded")
case("R31-wrapper-forward",{"main.py":K+"from helper import key\nkey(K).public_key().encapsulate()","src/helper.py":"def key(cls): return cls.generate()"},["src"],[enc(1),gen(2)],"bounded")
case("R32-nested-wrapper",{"main.py":CALL,"src/helper.py":K+"def key():\n def nested(cls=K): return cls.generate()\n return nested()"},["src"],[enc(1),gen(2)],"bounded")
case("R33-closure",{"main.py":"from helper import factory\nkey=factory()\nkey().public_key().encapsulate()","src/helper.py":K+"def factory():\n local=K\n def inner(): return local.generate()\n return inner"},["src"],[enc(1),gen(2)],"bounded")
case("R34-late-global",{"main.py":CALL,"src/helper.py":K+"def key(): return K.generate()\nK=other"},["src"],[],"bounded")
case("R35-conflicting-callers",{"main.py":K+"from helper import key\nkey(K).public_key().encapsulate()\nkey(other)","src/helper.py":"def key(cls): return cls.generate()"},["src"],[enc(1)],"partial")
case("R36-path-alter",{"main.py":"import sys\nsys.path.insert(0, chosen)\n"+K+"K.generate()","src/helper.py":"pass"},["src"],[],"partial")
case("R37-exception-target",{"main.py":K+"def f():\n try: pass\n except Exception as K: pass\n K.generate()\nf()","src/helper.py":"pass"},["src"],[],"partial")
case("R38-pattern-target",{"main.py":K+"def f():\n match x:\n  case K: pass\n K.generate()\nf()","src/helper.py":"pass"},["src"],[],"partial")
case("R39-class-attribute",{"main.py":K+"class Holder:\n K=other\nHolder.K.generate()","src/helper.py":"pass"},["src"],[],"partial")
case("R40-recovery",{"main.py":K+"K.generate()"},["."],[gen(1)],"bounded")

case("R41-bare-package-no-child",{"main.py":"import pkg\npkg.helper.key().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[],"partial")
case("R42-explicit-child",{"main.py":"import pkg.helper\npkg.helper.key().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[enc(1),gen(3)],"bounded")
case("R43-child-alias",{"main.py":"import pkg.helper as h\nh.key().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[enc(1),gen(3)],"bounded")
case("R44-init-relative-child",{"main.py":"from pkg import helper\nhelper.key().public_key().encapsulate()","src/pkg/__init__.py":"from . import helper","src/pkg/helper.py":H},["src"],[enc(1),gen(3)],"bounded")
case("R45-no-cross-entry-child",{"a.py":"import pkg.helper\npkg.helper.key().public_key().encapsulate()","b.py":"import pkg\npkg.helper.key().public_key().encapsulate()","src/pkg/__init__.py":"","src/pkg/helper.py":H},["src"],[enc(1),gen(4)],"partial")
case("R46-closure-late-local",{"main.py":"from helper import factory\nfactory()().public_key().encapsulate()","src/helper.py":K+"def factory():\n local=K\n def inner(): return local.generate()\n local=other\n return inner"},["src"],[],"bounded")
case("R47-isolated-closures",{"main.py":K+S+"from helper import factory\na=factory(K)\nb=factory(S)\na().public_key().encapsulate()\nb().sign(data)","src/helper.py":"def factory(cls):\n def inner(): return cls.generate()\n return inner"},["src"],[enc(1),sign(1)],"partial")
case("R48-before-exception-binding",{"main.py":K+"def f():\n K.generate()\n try: pass\n except Exception as K: pass\nf()"},["."],[],"partial")
case("R49-before-pattern-binding",{"main.py":K+"def f():\n K.generate()\n match x:\n  case K: pass\nf()"},["."],[],"partial")
case("R50-closure-default",{"main.py":"from helper import factory\nfactory()().public_key().encapsulate()","src/helper.py":K+"def factory():\n local=K\n def inner(cls=local): return cls.generate()\n local=other\n return inner"},["src"],[enc(1),gen(2)],"bounded")
case("R51-dynamic-import-path-alias",{"main.py":"from sys import path as search\nsearch.append(opaque)\n"+CALL,"src/helper.py":H},["src"],[],"partial")
case("R52-protected-root",{"main.py":K+"K.generate()"},[".git"],[],"failed")
case("R53-device-root",{"main.py":K+"K.generate()"},["COM1"],[],"failed")
case("R54-unicode-root",{"main.py":CALL,"café/helper.py":H},["café"],[enc(1),gen(2)],"bounded")
case("R55-deep-import-graph",{"a.py":"from b import key\nkey()","src/b.py":"from c import key","src/c.py":"from d import key","src/d.py":"from e import key","src/e.py":"from f import key","src/f.py":"from g import key","src/g.py":"from h import key","src/h.py":H},["src"],[],"partial")
case("R56-annotation-only",{"main.py":K+"x: K\n"},["."],[],"bounded")
case("R57-conflicting-returns",{"main.py":K+S+"def factory():\n if flag: return K.generate()\n return S.generate()\nvalue=factory()\nvalue.sign(data)"},["."],[gen(1),sgen(1)],"partial")

def run(order, roots):
    payload={"files":[{"input":i+1,"path":p,"source":code} for i,(p,code) in order]}
    if roots is not None:
        payload["projectRoots"]=roots
    proc=subprocess.run([sys.executable,"-I","-S","-B",str(WORKER)],input=json.dumps(payload),capture_output=True,text=True,timeout=10)
    return proc.returncode,json.loads(proc.stdout),proc.stdout
def main():
    results=[]
    for ident,files,roots,expected,status in cases:
        order=list(enumerate(files.items()))
        code,out,raw=run(order,roots)
        _,again,raw2=run(order[::-1],roots)
        actual=sorted((f["input"],f["operation"],f["parameter"]) for f in out["facts"] if f["provider"]=="python-cryptography" and f["state"]=="resolved")
        passed=code==0 and raw==raw2 and actual==expected and (status is None or out["status"]==status)
        results.append({"id":ident,"pass":passed,"actual":actual,"expected":expected,"status":out["status"],"expectedStatus":status,"permutationStable":raw==raw2,"reasons":out["reasons"]})
    print(json.dumps({"total":len(results),"pass":sum(r["pass"] for r in results),"results":results},sort_keys=True))
    return int(any(not r["pass"] for r in results))
if __name__=="__main__":
    raise SystemExit(main())

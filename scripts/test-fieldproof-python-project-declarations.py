"""Pre-tuning source-only graph/declared-body authority controls for 03-01 and 03-06."""
import hashlib,json,runpy,sys
from pathlib import Path
APP="import hashlib\nfrom flask import Flask\ndef create_app():\n app=Flask(__name__)\n @app.route('/')\n def view():\n  return hashlib.sha256(payload).hexdigest()\n return app\n"
X=[("app.py",7,"SHA-256")]
CASES=[
 ("FP03-P01",{"app.py":APP,"main.py":"from app import create_app\nvalue=create_app()\n"},X),
 ("FP03-P02",{"app.py":APP,"main.py":"import app\nvalue=app.create_app()\n"},X),
 ("FP03-P03",{"app.py":APP,"main.py":"import app\nopaque(app)\n"},[]),
 ("FP03-P04",{"app.py":APP,"main.py":"from app import hashlib as h\nopaque(h)\n"},[]),
 ("FP03-P05",{"app.py":APP,"main.py":"import app\napp.hashlib.sha256=other\n"},[]),
 ("FP03-P06",{"app.py":APP,"main.py":"import hashlib as h\nopaque(h)\n"},[]),
 ("FP03-P07",{"app.py":APP,"main.py":"import hashlib as h\nh.md5(data)\n"},X),
 ("FP03-P08",{"app.py":APP,"hashlib.py":"def sha256(x): return x\n"},[]),
 ("FP03-P09",{"app.py":APP,"bad.py":"def broken(\n"},[]),
 ("FP03-P10",{"app.py":APP,"main.py":"import app\ndef f(app): return app.create_app()\n"},[]),
 ("FP03-P11",{"app.py":APP,"main.py":"from app import create_app as make\nvalue=make()\n"},X),
 ("FP03-P12",{"pkg/__init__.py":"","pkg/app.py":APP,"pkg/main.py":"from .app import create_app\nvalue=create_app()\n"},[("pkg/app.py",7,"SHA-256")]),
 ("FP03-P13",{"app.py":APP,"bridge.py":"import app\n","main.py":"import bridge\nopaque(bridge.app)\n"},[]),
 ("FP03-P14",{"app.py":APP.replace("import hashlib","from hashlib import sha512 as digest").replace("hashlib.sha256(payload)","digest(payload)"),"main.py":"from app import create_app\nvalue=create_app()\n"},[("app.py",7,"SHA-512")]),
 ("FP03-P15",{"app.py":APP+"hashlib=unknown\n","main.py":"from app import create_app\n"},[]),
 ("FP03-P16",{"app.py":APP.replace("hashlib.sha256(payload)","getattr(hashlib,'sha256')(payload)"),"main.py":"from app import create_app\n"},[]),
 ("FP03-P17",{"app.py":APP,"main.py":"from other import *\n"},[]),
 ("FP03-P18",{"app.py":APP,"main.py":"from unrelated import missing\n"},X),
 ("FP03-P19",{"app.py":APP,"main.py":"import app as a\nvalue=a.create_app()\n"},X),
 ("FP03-P20",{"app.py":APP,"main.py":"from app import hashlib as h\nh.md5(data)\n"},[]),
 ("FP03-P21",{"app.py":APP,"main.py":"import hashlib as h\nother=h\nother.sha256=custom\n"},[]),
 ("FP03-P22",{"app.py":APP,"main.py":"import hashlib as h\nh.new('sha256',data)\n"},X),
 ("FP03-P23",{"app.py":APP,"main.py":"import app\napp.__dict__.get('hashlib')\n"},[]),
 ("FP03-P24",{"app.py":APP,"main.py":"import hashlib as h\ndef f(h): return h.sha1(data)\n"},[]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 scan=runpy.run_path(str(p))["ProjectFlow"];rows=[]
 for case,sources,expected in CASES:
  a=scan(sources).analyze();found=[r for r in a["calls"] if any(e["kind"]=="declared-body-only" for e in r["evidence"])]
  actual=sorted((r["path"],r["start"]["line"],r["algorithm"]) for r in found)
  valid=all(r["conditional"] and not r["callChains"] for r in found)
  rows.append(dict(id=case,status="pass" if sorted(expected)==actual and valid and not a["limitReached"] else "fail",expected=expected,actual=actual,issues=sorted(set(i["reason"] for i in a["issues"])),bound=len(a["calls"])))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())

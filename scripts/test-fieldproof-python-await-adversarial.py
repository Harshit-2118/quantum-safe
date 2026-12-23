"""Adversarial direct-await static authority; no coroutine execution."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-ASA01","import hashlib as h\nasync def choose(): return h.md5\nopaque(h)\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-ASA02","import hashlib as h\nasync def choose(): return h.md5\nasync def run():\n opaque(h)\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-ASA03","import hashlib as h\nasync def choose(api): return api\nasync def run():\n mod=await choose(h)\n mod.md5(data)\n",[]),
 ("FP03-ASA04","import hashlib as h\nasync def choose():\n opaque(h)\n return h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-ASA05","import hashlib as h\nasync def choose(): return h.md5\nasync def run():\n fn=await choose()\n fn=other\n fn(data)\n",[]),
 ("FP03-ASA06","import hashlib as h\nasync def choose(): return h.md5\nglobals()['h']=other\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-ASA07","import hashlib as h\nasync def choose(): return h.md5\nasync def run():\n opaque(unrelated)\n fn=await choose()\n fn(data)\n",[(6,"MD5")]),
 ("FP03-ASA08","import hashlib as h\nasync def choose(api): return api\nasync def run():\n fn=await choose(h.sha1)\n fn(data)\n",[(5,"SHA-1")]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 scan=runpy.run_path(str(p))["analyze_flow"];rows=[]
 for case,source,expected in CASES:
  a=scan(ast.parse(source),source,"fixture.py")
  actual=sorted((r["start"]["line"],r["algorithm"]) for r in a["calls"])
  rows.append(dict(id=case,status="pass" if sorted(expected)==actual and not a["limitReached"] else "fail",expected=expected,actual=actual,skippedCalls=a["skippedCalls"]))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())

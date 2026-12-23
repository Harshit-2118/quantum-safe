"""Pre-tuning returned-closure controls, 03-02/03-03; AST-only."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-CL01","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n fn=h.sha1\n return run\nf=make()\nf(data)\n",[(4,"SHA-1")]),
 ("FP03-CL02","import hashlib as h\ndef make(api):\n def run(data): return api(data)\n return run\nf=make(h.sha256)\nf(data)\n",[(3,"SHA-256")]),
 ("FP03-CL03","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n fn=unknown\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL04","import hashlib as h\nfn=h.md5\ndef make():\n fn=unknown\n def run(data): return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL05","import hashlib as h\ndef make():\n fn=h.md5\n def run(data):\n  nonlocal fn\n  fn=unknown\n  return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL06","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nopaque(f)\nf(data)\n",[]),
 ("FP03-CL07","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\ng=f\ng(data)\n",[]),
 ("FP03-CL08","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nmake()(data)\n",[(4,"MD5")]),
 ("FP03-CL09","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n if flag: fn=h.sha1\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL10","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n def change():\n  nonlocal fn\n  fn=h.sha1\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL11","import hashlib as h\ndef make(api):\n def run(data): return api(data)\n return run\nf=make(h.md5)\ng=make(h.sha1)\nf(data)\ng(data)\n",[]),
 ("FP03-CL12","import hashlib as h\ndef make(api):\n def run(data): return api(data)\n return run\nf=make(h.md5)\ng=make(h.md5)\nf(data)\ng(data)\n",[(3,"MD5")]),
 ("FP03-CL13","import hashlib as h\ndef make(api):\n def run(data): return api(data)\n return run\nf=make(h.md5)\ng=make(custom)\nf(data)\ng(data)\n",[]),
 ("FP03-CL14","import hashlib as h\ndef make():\n fn=h.md5\n @decorate\n def run(data): return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL15","import hashlib as h\ndef make():\n fn=h.md5\n def run(fn): return fn(data)\n return run\nf=make()\nf(h.sha512)\n",[(4,"SHA-512")]),
 ("FP03-CL16","import hashlib as h\ndef make():\n fn=h.md5\n def run(data):\n  fn=custom\n  return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL17","import hashlib as h\ndef make():\n kind='md5'\n def run(data): return h.new(kind,data)\n kind='sha256'\n return run\nf=make()\nf(data)\n",[(4,"SHA-256")]),
 ("FP03-CL18","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nf=custom\nf(data)\n",[]),
 ("FP03-CL19","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nvalues=[f]\nf(data)\n",[]),
 ("FP03-CL20","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nh.md5=other\nf(data)\n",[]),
 ("FP03-CL21","import hashlib as h\ndef outer():\n def make():\n  fn=h.md5\n  def run(data): return fn(data)\n  return run\n f=make()\n return f(data)\nouter()\n",[]),
 ("FP03-CL22","import hashlib as h\nasync def make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CL23","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\ndef use():\n f=make()\n return f(data)\nuse()\n",[(4,"MD5")]),
 ("FP03-CL24","import hashlib as h\ndef make(api):\n def run(data): return api(data)\n return run\nf=make(h.sha1)\nif flag: f=other\nf(data)\n",[]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 scan=runpy.run_path(str(p))["analyze_flow"];rows=[]
 for case,source,expected in CASES:
  a=scan(ast.parse(source),source,"fixture.py")
  actual=sorted((r["start"]["line"],r["algorithm"]) for r in a["calls"])
  rows.append(dict(id=case,status="pass" if sorted(expected)==actual and not a["limitReached"] else "fail",expected=expected,actual=actual,skippedCalls=a["skippedCalls"],callChainLengths=sorted({len(chain) for r in a["calls"] for chain in r["callChains"]})))
 print(json.dumps(dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
 return int(any(r["status"]!="pass" for r in rows))
if __name__=="__main__":raise SystemExit(main())

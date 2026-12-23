"""Post-first-edit adversarial controls for returned callable authority."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-CLA01","import hashlib as h\ndef make():\n m=h\n def run(data): return m.md5(data)\n return run\nf=make()\nopaque(h)\nf(data)\n",[]),
 ("FP03-CLA02","import hashlib as h\ndef make():\n m=h\n def run(data): return m.md5(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CLA03","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nopaque(h)\nf=make()\nf(data)\n",[]),
 ("FP03-CLA04","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\nopaque(h)\nf(data)\n",[]),
 ("FP03-CLA05","import hashlib as h\nfrom builtins import globals as g\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\ng()['f']=other\nf(data)\n",[]),
 ("FP03-CLA06","import hashlib as h\ndef make():\n fn=h.md5\n def run(data):\n  opaque(fn)\n  return fn(data)\n return run\nf=make()\nf(data)\n",[]),
 ("FP03-CLA07","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nmodule_alias=h\nopaque(module_alias)\nf=make()\nf(data)\n",[]),
 ("FP03-CLA08","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nopaque(unrelated)\nf=make()\nf(data)\n",[(4,"MD5")]),
 ("FP03-CLA09","import hashlib as h\ndef make():\n kind='sha1'\n def run(data): return h.new(kind,data)\n return run\nf=make()\nf(data)\n",[(4,"SHA-1")]),
 ("FP03-CLA10","import hashlib as h\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\ndef apply(f): return f(data)\napply(make())\n",[]),
 ("FP03-CLA11","import hashlib as h\nimport builtins\ndef make():\n fn=h.md5\n def run(data): return fn(data)\n return run\nf=make()\ngetattr(builtins,'globals')()['f']=other\nf(data)\n",[]),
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

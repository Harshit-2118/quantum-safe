"""Supplemental challenge: authority must survive each modeled nested-call edge."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("DEP-PY-NT01","import hashlib as h\ndef relay(m): opaque(m)\ndef outer(api):\n def run(m): return m.md5(data)\n relay(api)\n return run(api)\nouter(h)\n",[]),
 ("DEP-PY-NT02","import hashlib as h\ndef relay(m,*extra): opaque(m)\ndef outer(api):\n def run(m): return m.md5(data)\n relay(api)\n return run(api)\nouter(h)\n",[]),
 ("DEP-PY-NT03","import hashlib as h\ndef relay(m): return m\ndef outer(api):\n def run(m): return m.md5(data)\n chosen=relay(api)\n return run(chosen)\nouter(h)\n",[(4,"MD5")]),
 ("DEP-PY-NT04","import hashlib as h\ndef relay(m): opaque(m); return m\ndef outer(api):\n def run(m): return relay(m).md5(data)\n return run(api)\nouter(h)\n",[]),
 ("DEP-PY-NT05","import hashlib as h\ndef relay(m): opaque(m); return m\ndef outer(api):\n def run(m): return m.md5(data)\n chosen=relay(api)\n return run(chosen)\nouter(h)\n",[]),
 ("DEP-PY-NT06","import hashlib as h\ndef relay(d): opaque(d)\ndef outer(api):\n def run(m): return m.md5(data)\n relay(pure_data)\n return run(api)\nouter(h)\n",[(4,"MD5")]),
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

"""Supplemental post-first-edit adversarial controls for conservative branch joins."""
import ast, hashlib, json, runpy, sys
from pathlib import Path
CASES=[
 ("DEP-PY-A01","import hashlib as h\ntry:\n raise ValueError()\nexcept TypeError:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-A02","import hashlib as h\ndef run():\n try:\n  raise ValueError()\n except Exception:\n  return None\n except ValueError:\n  f=h.md5\n f(data)\nrun()\n",[]),
 ("DEP-PY-A03","import hashlib as h\ndef run():\n try:\n  pass\n except Exception:\n  f=h.md5\n else:\n  return None\n f(data)\nrun()\n",[]),
 ("DEP-PY-A04","import hashlib as h\ndef run():\n try:\n  return 1\n except Exception:\n  f=h.md5\n f(data)\nrun()\n",[]),
 ("DEP-PY-A05","import hashlib as h\ntry:\n f=h.md5\nexcept Exception as f:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-A06","import hashlib as h\nf=h.md5 if unknown(h) else h.md5\nf(data)\n",[]),
 ("DEP-PY-A07","import hashlib as h\nf=h.md5 if setattr(h,'md5',other) else h.md5\nf(data)\n",[]),
 ("DEP-PY-A08","import hashlib as h\nmatch unknown.attr:\n case _: f=h.md5\nf(data)\n",[]),
 ("DEP-PY-A09","import hashlib as h\nmatch 'x':\n case 'x' as h: h.md5(data)\n",[]),
 ("DEP-PY-A10","import hashlib as h\nf=h.md5 if (False and unknown(h)) else h.sha1\nf(data)\n",[(3,"SHA-1")]),
 ("DEP-PY-A11","import hashlib as h\nf=(h.md5 if flag else h.md5) if other else h.md5\nf(data)\n",[(3,"MD5")]),
 ("DEP-PY-A12","import hashlib as h\nf=h.md5 if flag else (h.md5 if other else h.sha1)\nf(data)\n",[]),
 ("DEP-PY-A13","import hashlib as h\nflag and (f:=h.md5)\nf(data)\n",[]),
 ("DEP-PY-A14","import hashlib as h\ntry:\n f=h.md5\nexcept BaseException:\n f=h.md5\nexcept ValueError:\n f=h.sha1\nf(data)\n",[(8,"MD5")]),
 ("DEP-PY-A15","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nexcept BaseException:\n f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-A16","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nelse:\n f=unknown\nf(data)\n",[]),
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

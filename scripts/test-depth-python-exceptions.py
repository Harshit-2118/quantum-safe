"""Supplemental pre-tuning controls for direct exception/loop flow; inert AST only."""
import ast, hashlib, json, runpy, sys
from pathlib import Path
CASES=[
 ("DEP-PY-T01","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nf(data)\n",[(6,"MD5")]),
 ("DEP-PY-T02","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-T03","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n pass\nf(data)\n",[]),
 ("DEP-PY-T04","import hashlib as h\ntry:\n f=h.md5\nexcept:\n f=h.md5\nf(data)\n",[(6,"MD5")]),
 ("DEP-PY-T05","import hashlib as h\ntry:\n f=h.md5\nexcept Exception as f:\n pass\nf(data)\n",[]),
 ("DEP-PY-T06","import hashlib as h\nException=unknown\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-T07","import hashlib as h\ntry:\n f=h.md5\nexcept (ValueError,TypeError):\n f=h.md5\nf(data)\n",[(6,"MD5")]),
 ("DEP-PY-T08","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nelse:\n f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-T09","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.sha1\nelse:\n f=h.sha1\nf(data)\n",[(8,"SHA-1")]),
 ("DEP-PY-T10","import hashlib as h\ndef choose():\n try:\n  return h.md5\n except Exception:\n  return h.md5\nf=choose()\nf(data)\n",[(8,"MD5")]),
 ("DEP-PY-T11","import hashlib as h\ndef choose():\n try:\n  return h.md5\n except Exception:\n  return h.sha1\nf=choose()\nf(data)\n",[]),
 ("DEP-PY-T12","import hashlib as h\ntry:\n raise ValueError()\nexcept ValueError:\n f=h.sha1\nf(data)\n",[(6,"SHA-1")]),
 ("DEP-PY-T13","import hashlib as h\ntry:\n f=h.md5\nexcept Exception:\n f=h.md5\nfinally:\n f=unknown\nf(data)\n",[]),
 ("DEP-PY-T14","import hashlib as h\ntry:\n f=h.md5\nexcept custom.Error:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-T15","import hashlib as h\ntry:\n h.md5=other\nexcept Exception:\n f=h.md5\nelse:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-T16","import hashlib as h\ntry:\n f=h.md5\nexcept* Exception:\n f=h.md5\nf(data)\n",[]),
 ("DEP-PY-L01","import hashlib as h\nf=h.md5\nwhile not True:\n f=unknown\nf(data)\n",[(5,"MD5")]),
 ("DEP-PY-L02","import hashlib as h\nwhile 1 != 1:\n h.md5(data)\nelse:\n h.sha1(data)\n",[(5,"SHA-1")]),
 ("DEP-PY-L03","import hashlib as h\nwhile True and True:\n break\nh.md5(data)\n",[(4,"MD5")]),
 ("DEP-PY-L04","import hashlib as h\nwhile not False:\n continue\nh.md5(data)\n",[]),
 ("DEP-PY-L05","import hashlib as h\nf=h.md5\nwhile flag:\n f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-L06","import hashlib as h\nfor x in []:\n h.md5(data)\nelse:\n h.sha1(data)\n",[(5,"SHA-1")]),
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

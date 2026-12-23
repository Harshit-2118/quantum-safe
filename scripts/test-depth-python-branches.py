"""Independent pre-tuning synthetic branch-flow cases; source is inert AST data."""
import ast
import hashlib
import json
import runpy
import sys
from pathlib import Path

# Expected tuples: call line, family, optional conditional flag. No scan outputs used.
CASES=[
 ("DEP-PY-E01","import hashlib as h\nFalse and h.md5(data)\n",[]),
 ("DEP-PY-E02","import hashlib as h\nTrue or h.sha1(data)\n",[]),
 ("DEP-PY-E03","import hashlib as h\nTrue and h.md5(data)\n",[(2,"MD5",False)]),
 ("DEP-PY-E04","import hashlib as h\nflag and h.md5(data)\n",[(2,"MD5",True)]),
 ("DEP-PY-E05","import hashlib as h\nf=h.md5 if flag else h.md5\nf(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-E06","import hashlib as h\nf=h.md5 if flag else h.sha1\nf(data)\n",[]),
 ("DEP-PY-E07","import hashlib as h\nf=h.md5 if True else unknown\nf(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-E08","import hashlib as h\nf=unknown if False else h.sha1\nf(data)\n",[(3,"SHA-1",None)]),
 ("DEP-PY-E09","import hashlib as h\nh.md5(data) if False else h.sha1(data)\n",[(2,"SHA-1",False)]),
 ("DEP-PY-E10","import hashlib as h\nif not False:\n h.sha1(data)\nelse:\n h.md5(data)\n",[(3,"SHA-1",None)]),
 ("DEP-PY-E11","import hashlib as h\nif 1 == 1:\n f=h.md5\nelse:\n f=h.sha1\nf(data)\n",[(6,"MD5",None)]),
 ("DEP-PY-E12","import hashlib as h\nif not user:\n f=h.md5\nelse:\n f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-E13","import hashlib as h\nf=False or h.md5\nf(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-E14","import hashlib as h\nf=True and h.sha1\nf(data)\n",[(3,"SHA-1",None)]),
 ("DEP-PY-E15","import hashlib as h\nf=unknown or h.sha1\nf(data)\n",[]),
 ("DEP-PY-E16","import hashlib as h\nf=h.md5 or h.md5\nf(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-E17","import hashlib as h\nf=h.md5\nflag and (f:=unknown)\nf(data)\n",[]),
 ("DEP-PY-E18","import hashlib as h\nf=h.md5\nTrue or (f:=unknown)\nf(data)\n",[(4,"MD5",None)]),
 ("DEP-PY-E19","import hashlib as h\nf=h.md5\nFalse and (f:=unknown)\nf(data)\n",[(4,"MD5",None)]),
 ("DEP-PY-E20","import hashlib as h\nflag and h.md5(data) and h.sha1(data)\n",[(2,"MD5",True),(2,"SHA-1",True)]),
 ("DEP-PY-E21","import hashlib as h\nf=h.md5\nflag and setattr(h,'md5',custom)\nf(data)\n",[]),
 ("DEP-PY-E22","import hashlib as h\nif not (False or True):\n h.md5(data)\nelse:\n h.sha1(data)\n",[(5,"SHA-1",None)]),
 ("DEP-PY-E23","import hashlib as h\nh.md5(data) if flag else h.sha1(data)\n",[(2,"MD5",True),(2,"SHA-1",True)]),
 ("DEP-PY-E24","import hashlib as h\nf=custom if flag else h.md5\nf(data)\n",[]),
 ("DEP-PY-M01","import hashlib as h\nmatch 'a':\n case 'a': h.md5(data)\n case 'b': h.sha1(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-M02","import hashlib as h\nmatch 1:\n case 1: f=h.md5\n case _: f=h.sha1\nf(data)\n",[(5,"MD5",None)]),
 ("DEP-PY-M03","import hashlib as h\nmatch 'a':\n case 'a' if False: h.md5(data)\n case _: h.sha1(data)\n",[(4,"SHA-1",None)]),
 ("DEP-PY-M04","import hashlib as h\nmatch 'a':\n case 'a' if not False: h.md5(data)\n case _: h.sha1(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-M05","import hashlib as h\nmode='a'\nmatch mode:\n case 'a': f=h.sha1\n case _: f=h.md5\nf(data)\n",[(6,"SHA-1",None)]),
 ("DEP-PY-M06","import hashlib as h\nmatch unknown:\n case _: f=h.md5\nf(data)\n",[(4,"MD5",None)]),
 ("DEP-PY-M07","import hashlib as h\nmatch unknown:\n case 1: f=h.md5\n case _: f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-M08","import hashlib as h\nmatch h.md5:\n case fn: fn(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-M09","from hashlib import md5 as f\nmatch unknown:\n case f: f(data)\n",[]),
 ("DEP-PY-M10","import hashlib as h\nmatch False:\n case 0: h.md5(data)\n case False: h.sha1(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-M11","import hashlib as h\nmatch 'a':\n case 'a' if unknown: f=h.md5\n case _: f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-M12","import hashlib as h\ndef choose():\n match 'a':\n  case 'a': return h.md5\n  case _: return h.sha1\nf=choose()\nf(data)\n",[(7,"MD5",None)]),
 ("DEP-PY-M13","import hashlib as h\ndef choose():\n match 1:\n  case 1: return None\n h.md5(data)\nchoose()\n",[]),
 ("DEP-PY-M14","import hashlib as h\nmatch 42:\n case 1|42: h.md5(data)\n case _: h.sha1(data)\n",[(3,"MD5",None)]),
 ("DEP-PY-M15","import hashlib as h\nmatch 'sha1':\n case 'sha1' as algo: h.new(algo,data)\n",[(3,"SHA-1",None)]),
 ("DEP-PY-M16","import hashlib as h\nmatch thing:\n case Some(x): f=h.md5\n case _: f=h.sha1\nf(data)\n",[]),
 ("DEP-PY-M17","import hashlib as h\nmatch 'b':\n case 'a': f=h.md5\nf(data)\n",[]),
 ("DEP-PY-M18","import hashlib as h\nf=h.md5\nmatch 'b':\n case 'a': f=unknown\nf(data)\n",[(5,"MD5",None)]),
]
def main():
 p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
 analyze=runpy.run_path(str(p))["analyze_flow"]; rows=[]
 for case,src,expected in CASES:
  a=analyze(ast.parse(src),src,"fixture.py")
  actual=[(c["start"]["line"],c["algorithm"],c["conditional"]) for c in a["calls"]]
  exp=sorted(expected,key=lambda x:(x[0],x[1]))
  got=sorted(actual,key=lambda x:(x[0],x[1]))
  yes=len(exp)==len(got) and all(e[:2]==g[:2] and (e[2] is None or e[2]==g[2]) for e,g in zip(exp,got)) and not a["limitReached"]
  rows.append(dict(id=case,status="pass" if yes else "fail",expected=exp,actual=got,skippedCalls=a["skippedCalls"],limitReached=a["limitReached"]))
 out=dict(version=1,workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),runtime=sys.version.split()[0],results=rows)
 print(json.dumps(out,sort_keys=True));return int(any(x["status"]!="pass" for x in rows))
if __name__=="__main__":raise SystemExit(main())

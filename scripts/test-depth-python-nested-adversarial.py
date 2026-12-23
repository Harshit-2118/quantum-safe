"""Additional challenge for newly admitted nested callable authority."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("DEP-PY-NA01","import hashlib as h\ndef outer(api):\n def run(m): return m.md5(data)\n opaque(api)\n return run(api)\nouter(h)\n",[]),
 ("DEP-PY-NA02","import hashlib as h\ndef outer(api):\n def run(m): return m.md5(data)\n return run(api)\nouter(h)\n",[(3,"MD5")]),
 ("DEP-PY-NA03","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n opaque(api)\n return run(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-NA04","import hashlib as h\ndef outer(api):\n def run(m): return m.md5(data)\n opaque([api])\n return run(api)\nouter(h)\n",[]),
 ("DEP-PY-NA05","import hashlib as h\ndef outer(kind):\n def run(k): return h.new(k,data)\n return run(kind)\nouter('md5')\nouter('sha1')\n",[]),
 ("DEP-PY-NA06","import hashlib as h\ndef outer(kind):\n def run(k): return h.new(k,data)\n return run(kind)\nouter('md5')\nouter(unknown)\n",[]),
 ("DEP-PY-NA07","import hashlib as h\ndef outer(kind):\n def run(k): return h.new(k,data)\n return run(kind)\nouter('md5')\nouter('md5')\n",[(3,"MD5")]),
 ("DEP-PY-NA08","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n return run(api)\nouter(h.md5)\nouter(h.md5)\n",[(3,"MD5")]),
 ("DEP-PY-NA09","import hashlib as h\ndef outer():\n def run(): return h.md5(data)\n opaque(h)\n return run()\nouter()\n",[]),
 ("DEP-PY-NA10","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n opaque(data)\n return run(api)\nouter(h.md5)\n",[(3,"MD5")]),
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

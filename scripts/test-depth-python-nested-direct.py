"""Explicit nested-helper calls; no closure, escape, or runtime execution assumptions."""
import ast, hashlib, json, runpy, sys
from pathlib import Path
CASES=[
 ("DEP-PY-N01","import hashlib as h\ndef outer(api):\n def run(fn, data):\n  return fn(data)\n return run(api,payload)\nouter(h.md5)\n",[(4,"MD5")]),
 ("DEP-PY-N02","import hashlib as h\ndef outer():\n def pick():\n  return h.sha1\n return pick()\nf=outer()\nf(data)\n",[(7,"SHA-1")]),
 ("DEP-PY-N03","import hashlib as h\ndef outer(api):\n def run():\n  return api(data)\n return run()\nouter(h.md5)\n",[]),
 ("DEP-PY-N04","import hashlib as h\ndef outer(h):\n def run():\n  return h.md5(data)\n return run()\nouter(custom)\n",[]),
 ("DEP-PY-N05","import hashlib as h\ndef outer():\n def run():\n  return h.md5(data)\n return run\nf=outer()\nf()\n",[(4,"MD5")]), # existing source-only fallback, no escape inference
 ("DEP-PY-N06","import hashlib as h\ndef outer(api):\n def run(fn):\n  return fn(data)\n local=run\n return local(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N07","import hashlib as h\ndef outer(api):\n def run(fn):\n  return fn(data)\n run=custom\n return run(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N08","import hashlib as h\ndef outer(api):\n run(api)\n def run(fn):\n  return fn(data)\nouter(h.md5)\n",[]),
 ("DEP-PY-N09","import hashlib as h\ndef outer(api):\n if flag:\n  def run(fn):\n   return fn(data)\n  return run(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N10","import hashlib as h\ndef outer(api):\n def run(h):\n  return h(data)\n return run(api)\nouter(h.sha256)\n",[(4,"SHA-256")]),
 ("DEP-PY-N11","import hashlib as h\ndef outer():\n def run():\n  f=h.sha1\n  return f(data)\n return run()\nouter()\n",[(5,"SHA-1")]),
 ("DEP-PY-N12","import hashlib as h\ndef outer():\n def run(fn=h.md5):\n  return fn(data)\n return run()\nouter()\n",[]),
 ("DEP-PY-N13","import hashlib as h\ndef outer(api):\n @decorate\n def run(fn):\n  return fn(data)\n return run(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N14","import hashlib as h\ndef outer(api):\n def run(fn):\n  if flag: return run(fn)\n  return fn(data)\n return run(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N15","import hashlib as h\ndef outer(api):\n def a(fn): return fn(data)\n def b(fn): return fn(data)\n a(api)\n return b(api)\nouter(h.md5)\n",[(3,"MD5"),(4,"MD5")]),
 ("DEP-PY-N16","import hashlib as h\ndef outer(api):\n def a(fn): return fn(data)\n def b(fn): return a(fn)\n return b(api)\nouter(h.md5)\n",[]),
 ("DEP-PY-N17","import hashlib as h\ndef invoke(fn): return fn(data)\ndef outer(api):\n def run(fn): return invoke(fn)\n return run(api)\nouter(h.md5)\n",[(2,"MD5")]),
 ("DEP-PY-N18","import hashlib as h\ndef outer():\n h=unknown\n def run(): return h.md5(data)\n return run()\nouter()\n",[]),
 ("DEP-PY-N19","from hashlib import md5 as digest\ndef outer():\n def digest_local(fn): return fn(data)\n return digest_local(digest)\nouter()\n",[(3,"MD5")]),
 ("DEP-PY-N20","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n return run(api)\nouter(h.md5)\nouter(h.sha1)\n",[]),
 ("DEP-PY-N21","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n return run(api)\nouter(h.md5)\nouter(custom)\n",[]),
 ("DEP-PY-N22","import hashlib as h\ndef outer(api):\n def run(fn):\n  f=fn\n  return f(data)\n return run(api)\nouter(h.md5)\nouter(h.sha1)\n",[]),
 ("DEP-PY-N23","import hashlib as h\ndef outer(api):\n def run(fn): return fn(data)\n return run(api)\nouter(h.md5)\nouter(h.md5)\n",[(3,"MD5")]),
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

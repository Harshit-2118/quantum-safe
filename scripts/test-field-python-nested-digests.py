"""Native source-only lexical digest challenge; fixtures are inert text."""
import ast, hashlib, json, runpy, sys
from pathlib import Path

CASES=[
("ND01","import hashlib\ndef outer(x):\n def inner(v):\n  if v: v=bytes(v)\n  return hashlib.md5(v).hexdigest()\n return inner(x)\n",[(5,"MD5")]),
("ND02","import hashlib as h\nclass C(object):\n def f(self):\n  def inner(x):\n   return h.sha256(x)\n  return inner(data)\n",[(5,"SHA-256")]),
("ND03","from hashlib import sha512 as digest\ndef outer():\n def inner(x):\n  return digest(x)\n return inner\n",[(4,"SHA-512")]),
("ND04","import hashlib\ndef outer(hashlib):\n def inner(v):\n  return hashlib.md5(v)\n return inner\n",[]),
("ND05","import hashlib\ndef outer():\n def inner(hashlib):\n  return hashlib.md5(data)\n return inner\n",[]),
("ND06","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n hashlib=unknown\n return inner\n",[]),
("ND07","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n h=hashlib\n h.md5=unknown\n return inner\n",[]),
("ND08","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n hashlib.md5=unknown\n return inner\n",[]),
("ND09","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n return inner\nhashlib=unknown\n",[]),
("ND10","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n globals()['hashlib']=unknown\n return inner\n",[]),
("ND11","import hashlib\ndef outer():\n def inner(v):\n  return [hashlib.md5(x) for x in v]\n return inner\n",[]),
("ND12","import hashlib\ndef outer():\n if False:\n  def inner(v):\n   return hashlib.md5(v)\n return None\n",[]),
("ND13","import hashlib\ndef outer():\n def inner(v):\n  return None\n  return hashlib.md5(v)\n return inner\n",[]),
("ND14","import hashlib\ndef outer():\n def inner(v):\n  global hashlib\n  return hashlib.md5(v)\n return inner\n",[]),
("ND15","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n import hashlib as other\n return inner\n",[]),
("ND16","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n return inner\nfrom unknown import *\n",[]),
("ND17","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n unknown(hashlib)\n return inner\n",[]),
("ND18","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n return inner\nfrom sys import modules as table\n",[]),
("ND19","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.md5(v)\n return inner\nx=hashlib.sha1(data)\n",[(4,"MD5")]),
("ND20","import hashlib\ndef outer():\n def inner(v):\n  return hashlib.new(v)\n return inner\n",[]),
]
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/"src/lib/python-flow.py"
analyze=runpy.run_path(str(p))["analyze_flow"]
rows=[]
for name, source, expected in CASES:
 a=analyze(ast.parse(source),source,"fixture.py")
 selected=[c for c in a["calls"] if c["resolvedCallee"].startswith("hashlib.") and any(s["kind"]=="declared-body-only" for s in c["evidence"])]
 actual=[(c["start"]["line"],c["algorithm"]) for c in selected]
 valid=all(c["conditional"] and not c["callChains"] for c in selected)
 rows.append(dict(id=name,expected=expected,actual=actual,status="pass" if actual==expected and valid and not a["limitReached"] else "fail"))
print(json.dumps(dict(workerSha256=hashlib.sha256(p.read_bytes()).hexdigest(),harnessSha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),results=rows),sort_keys=True))
raise SystemExit(int(any(r["status"]!="pass" for r in rows)))

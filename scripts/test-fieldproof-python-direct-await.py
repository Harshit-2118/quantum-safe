"""Pre-tuning direct-await source binding controls; no coroutine execution."""
import ast,hashlib,json,runpy,sys
from pathlib import Path
CASES=[
 ("FP03-AS01","import hashlib as h\nasync def choose(): return h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[(5,"MD5")]),
 ("FP03-AS02","import hashlib as h\nasync def choose(): return 'sha1'\nasync def run(): return h.new(await choose(),data)\n",[(3,"SHA-1")]),
 ("FP03-AS03","import hashlib as h\nasync def choose(): return h.md5\nfn=choose()\nfn(data)\n",[]),
 ("FP03-AS04","import hashlib as h\nasync def choose(): return h.md5\nasync def run():\n c=choose()\n fn=await c\n fn(data)\n",[]),
 ("FP03-AS05","import hashlib as h\nimport asyncio\nasync def choose(): return h.md5\nasync def run():\n fn=await asyncio.gather(choose())\n fn(data)\n",[]),
 ("FP03-AS06","import hashlib as h\ndef choose(): return h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS07","import hashlib as h\nasync def choose():\n await unknown()\n return h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS08","import hashlib as h\n@decorate\nasync def choose(): return h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS09","import hashlib as h\nasync def choose(): return h.md5\nchoose=custom\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS10","import hashlib as h\nasync def choose(api): return api\nasync def run():\n fn=await choose(h.sha256)\n fn(data)\n",[(5,"SHA-256")]),
 ("FP03-AS11","import hashlib as h\nasync def choose(api): return api(data)\nasync def run(): await choose(h.md5)\n",[(2,"MD5")]),
 ("FP03-AS12","import hashlib as h\nasync def choose(api): return api(data)\nasync def run():\n await choose(h.md5)\n await choose(h.sha1)\n",[]),
 ("FP03-AS13","import hashlib as h\nasync def choose(api): return api(data)\nasync def run():\n await choose(h.md5)\n await choose(custom)\n",[]),
 ("FP03-AS14","import hashlib as h\nasync def choose(): return h.md5\nfn=await choose()\nfn(data)\n",[]),
 ("FP03-AS15","import hashlib as h\nasync def run():\n async def choose(): return h.md5\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS16","import hashlib as h\nasync def choose(): yield h.md5\nasync def run():\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS17","import hashlib as h\nasync def choose(): return h.md5\nasync def run(choose):\n fn=await choose()\n fn(data)\n",[]),
 ("FP03-AS18","import hashlib as h\nasync def choose(): return h.md5\nregister(choose)\n",[]),
 ("FP03-AS19","import hashlib as h\nasync def choose(): h.md5(data)\nchoose()\n",[(2,"MD5")]),
 ("FP03-AS20","import hashlib as h\nasync def choose(flag):\n if flag: return h.sha1\n return h.sha1\nasync def run():\n fn=await choose(flag)\n fn(data)\n",[(7,"SHA-1")]),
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

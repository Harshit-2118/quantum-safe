"""Scanner-owned native Python half of paired static questions; fixtures stay inert."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import platform
import runpy

HERE=Path(__file__).resolve()
p=argparse.ArgumentParser(description=__doc__)
p.add_argument("--scanner",type=Path,default=HERE.parents[1])
p.add_argument("--fixture",type=Path,default=HERE.parent/"fixtures/implementation-paired.json")
a=p.parse_args()
raw=a.fixture.read_bytes()
obj=json.loads(raw.decode("utf-8"))
crypto=runpy.run_path(str(a.scanner/"src/lib/python-flow.py"))["analyze_flow"]
tls=runpy.run_path(str(a.scanner/"src/lib/python-tls-flow.py"))["analyze"]
def read(row,key):
    for part in key.split("."):
        row=row.get(part) if isinstance(row,dict) else None
    return row
def ordered(rows):return sorted(rows,key=lambda x:json.dumps(x,sort_keys=True))
def tls_rows(out):
    return [dict(r,setting=s["name"],value=s["value"],invoked="invocation" in r)
            for r in out["observations"] for s in r["settings"]]
results=[]
for case in obj["cases"]:
    if "python" not in case:continue
    spec=case["python"]
    file,source=next(iter(spec["files"].items()))
    rows=tls_rows(tls(source)) if spec["engine"]=="tls" else crypto(ast.parse(source),source,file)["calls"]
    got=ordered([[read(r,f) for f in spec["fields"]] for r in rows if all(read(r,k)==v for k,v in spec["where"].items())])
    results.append(dict(id=case["id"],status="pass" if got==ordered(spec["expected"]) else "fail"))
coord=obj["coordinates"]["python"]
rows=tls_rows(tls(coord["source"]))
got=sorted([[r["line"],r["column"],r["value"]] for r in rows
            if r["consumer"]==coord["consumer"] and r["setting"]=="trust-chain"])
results.append(dict(id="IMP-COORD-PY",status="pass" if got==coord["sites"] else "fail"))
print(json.dumps(dict(version=1,fixtureSha256=hashlib.sha256(raw).hexdigest(),
    harnessSha256=hashlib.sha256(HERE.read_bytes()).hexdigest(),
    runtime=dict(engine="CPython",version=platform.python_version()),results=results)))
raise SystemExit(int(any(r["status"]!="pass" for r in results)))

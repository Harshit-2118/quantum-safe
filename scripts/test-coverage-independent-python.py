"""Independent frozen fixture check; parses inert input, then evaluates scanner-owned AST results."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import runpy
import sys

def lookup(item,key):
    # The preregistered fixture expresses semantic "line"; the scanner's
    # internal wire field for it is start.line rather than a top-level key.
    if key=="line":key="start.line"
    for point in key.split("."):
        if not isinstance(item,dict) or point not in item:return False,None
        item=item[point]
    return True,item

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("worker",type=Path);p.add_argument("output",type=Path)
    p.add_argument("--fixture",type=Path,default=Path(__file__).with_name("fixtures")/"coverage-independent-python.json")
    a=p.parse_args()
    if a.output.resolve().is_relative_to(a.worker.resolve().parents[2]):p.error("keep evidence outside scanner tree")
    fixture=a.fixture.read_bytes()
    analyze=runpy.run_path(str(a.worker))["analyze_flow"]
    cases=[]
    for c in json.loads(fixture):
        source=c["source"]
        result=analyze(ast.parse(source),source,"fixture.py")
        observations=result["calls"]
        selected=[r for r in observations if all(lookup(r,k)==(True,v) for k,v in c["selector"].items())]
        truth=c["expected"];n=truth["count"]
        missed=max(0,n-len(selected));extra=max(0,len(selected)-n)
        unexpected_unknown=0
        mismatch=[]
        for r in selected:
            for k,v in truth["fields"].items():
                present,value=lookup(r,k)
                if (present,value)!=(True,v):
                    missed+=1;mismatch.append(k)
                    if present:
                        if value=="unknown":unexpected_unknown+=1
                        elif value is not None:extra+=1
            for k in truth["absent"]:
                if lookup(r,k)[0]:extra+=1;mismatch.append(k)
        status="unusable" if result.get("limitReached") else "fail" if missed or extra else "pass"
        cases.append(dict(id=c["id"],status=status,missed=missed,unexpectedDefinite=extra,
              unexpectedUnknown=unexpected_unknown,mismatch=sorted(set(mismatch))))
    payload=dict(fidelity="native-cpython-ast",runtime=sys.version.split()[0],
                 fixtureSha256=hashlib.sha256(fixture).hexdigest(),workerSha256=hashlib.sha256(a.worker.read_bytes()).hexdigest(),cases=cases)
    a.output.write_text(json.dumps(payload,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({r["id"]:r["status"] for r in cases},sort_keys=True))
    return int(any(r["status"]!="pass" for r in cases))

if __name__=="__main__":sys.exit(main())

#!/usr/bin/env python3
"""Measure exact semantic Python evidence from inert text using scanner-owned CPython AST."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import runpy
import sys

ROOT=Path(__file__).resolve().parents[1]
HERE=Path(__file__).resolve()
MISSING=object()

def field(row,path):
    for part in path.split("."):
        if not isinstance(row,dict) or part not in row:
            return MISSING
        row=row[part]
    return row

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker",type=Path,default=ROOT/"src/lib/python-flow.py")
    parser.add_argument("--fixture",type=Path,default=HERE.parent/"fixtures/python-evidence-truth.json")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    analyzer=runpy.run_path(str(args.worker))["analyze_flow"]
    cases=json.loads(args.fixture.read_text(encoding="utf-8"))
    assert len({c["id"] for c in cases})==len(cases)
    hashes={"fixtureSha256":digest(args.fixture),"harnessSha256":digest(HERE)}
    results=[]
    for c in cases:
        source=c["source"]
        result=analyzer(ast.parse(source),source,"fixture.py")
        assertions=c["expected"]
        selected=[row for row in result["calls"] if all(field(row,k)==v for k,v in c["selector"].items())]
        n=assertions["count"]
        missed=max(0,n-len(selected))
        extra=max(0,len(selected)-n)
        actual=[]
        for row in selected:
            # Export only assertion labels/status; never include observed
            # arbitrary data, matched text, source material or snippets.
            for key,value in assertions["fields"].items():
                if field(row,key)!=value:
                    missed+=1
                    if field(row,key) is not MISSING and field(row,key) not in ("unknown",None):
                        extra+=1
                    actual.append(key+":mismatch")
            for key in assertions["absent"]:
                if field(row,key) is not MISSING:
                    extra+=1
                    actual.append(key+":unexpected")
        status="unusable" if result.get("limitReached") else "fail" if missed or extra else "pass"
        record={"id":c["id"],"status":status,"missed":None if status=="unusable" else missed,
                "unexpectedDefinite":None if status=="unusable" else extra,**hashes}
        if status!="pass":
            record["reason"]=("scanner-limit" if status=="unusable" else "; ".join(actual) or "site count")
        print(c["id"],status,record.get("reason",""))
        results.append(record)
    payload={"fidelity":"native-cpython-ast","runtime":sys.version.split()[0],"workerSha256":digest(args.worker),
             "results":results}
    if args.output:
        args.output.write_text(json.dumps(payload,indent=2)+"\n",encoding="utf-8")
    print(len(results),"cases;",sum(c["status"]=="pass" for c in results),"pass")
    return int(any(c["status"]!="pass" for c in results))

if __name__=="__main__":
    raise SystemExit(main())

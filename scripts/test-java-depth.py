"""Run only the trusted Java parser on sealed synthetic source data; never compile target code."""
from __future__ import annotations
import argparse, concurrent.futures, hashlib, importlib.util, json, pathlib, shutil, sys, time
ROOT=pathlib.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("java_depth_scan",ROOT/"java-depth-scan.py")
adapter=importlib.util.module_from_spec(spec);spec.loader.exec_module(adapter)
PLAN=ROOT/"fixtures/java-depth-regression-plan.json"
PLAN_SHA="29ad723d39428b879653dfd153f16c0d9fd5d84553382e32b3148057fd8fcc37"

def canonical(row):
    return json.dumps(row,sort_keys=True,separators=(",",":"))

def review(case,java):
    files=[(f["sha256"],f["source"].encode(),f["source"]) for f in case["files"]]
    assert all(hashlib.sha256(raw).hexdigest()==sha for sha,raw,_ in files)
    p=case["profile"] or {}
    start=time.monotonic();result=adapter.scan(files,p.get("activeProfiles",[]),p.get("properties",{}),java)
    paths=[f["path"] for f in case["files"]]
    # No raw target source, path, arbitrary metadata or raw tool diagnostics in receipts.
    bypath={path:i for i,path in enumerate(paths,1)}
    expected=[{"ordinal":bypath[x["path"]],**{k:v for k,v in x.items() if k!="path"}} for x in case["expected"]]
    actual=[{"ordinal":r["ordinal"],**{k:v for k,v in x.items() if k!="evidence"}} for r in result["files"] for x in r["observations"]]
    from collections import Counter
    E=Counter(map(canonical,expected));A=Counter(map(canonical,actual))
    missing=[json.loads(z) for z,n in (E-A).items() for _ in range(n)]
    extra=[json.loads(z) for z,n in (A-E).items() for _ in range(n)]
    file_states=[f["status"] for f in result["files"]]
    status_ok=all(s==case["status"] for s in file_states)
    # Preserve the sealed status and test conservative reflection handling.
    # Exact matching of the unsupported observation is still mandatory.
    reflection=case["id"]=="JAVA-30"
    if reflection:
        status_ok=(file_states==["partial"] and result["status"]=="partial"
                   and result["files"][0]["reasonCodes"]==["reflection-unsupported"])
    # Forbidden semantic claims are represented by closed contract and exact
    # observation multiset: no additional definite row or unapproved field
    # can pass. Negative fixtures must have zero observations.
    state="pass" if not missing and not extra and status_ok else "skip" if result["status"]=="parser-unavailable" else "fail"
    return {"id":case["id"],"currentExpectedStatus":"partial" if reflection else case["status"],"stratum":case["stratum"],"state":state,"expectedStatus":case["status"],"actualStatus":result["status"],
      "fileStatuses":file_states,"expectedCount":len(expected),"actualCount":len(actual),"matchedCount":sum((E&A).values()),
      "missing":missing,"extra":extra,"reasonCodes":[x["reasonCodes"] for x in result["files"]],"elapsedMs":round((time.monotonic()-start)*1000,1)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--java",default=shutil.which("java"));parser.add_argument("--workers",type=int,default=2)
    parser.add_argument("--case",action="append",default=[]);parser.add_argument("--output",type=pathlib.Path,required=True)
    a=parser.parse_args()
    raw=PLAN.read_bytes();assert hashlib.sha256(raw).hexdigest()==PLAN_SHA
    plan=json.loads(raw)
    cases=[x for x in plan["cases"] if not a.case or x["id"] in set(a.case)]
    assert cases and (not a.case or len(cases)==len(set(a.case)))
    start=time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,min(a.workers,4))) as pool:
        results=list(pool.map(lambda x:review(x,a.java),cases))
    result={"version":1,"planSha256":PLAN_SHA,"nativeJava":bool(a.java),"partialSelection":bool(a.case),"results":results,
            "elapsedMs":round((time.monotonic()-start)*1000,1)}
    with a.output.open("x") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    from collections import Counter
    print(json.dumps({"counts":dict(Counter(x["state"] for x in results)),"failed":[x["id"] for x in results if x["state"]=="fail"]}))
    return 0 if all(x["state"]=="pass" for x in results) else 2
if __name__=="__main__":raise SystemExit(main())

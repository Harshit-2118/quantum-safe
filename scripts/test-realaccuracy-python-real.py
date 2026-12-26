"""One offline batch of approved Python V2 files and synthetic purpose projections.

Reference paths must be the shipped handoff source-index/labels. This reuses
the unchanged V2 evaluator and scans only the six supplied Python files.
No target code execution, no source snippets in receipt, no label edits.
"""
import argparse, hashlib, json, pathlib, runpy, subprocess, sys, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--reference",type=pathlib.Path,required=True)
    p.add_argument("--output",type=pathlib.Path,required=True)
    p.add_argument("--root",type=pathlib.Path,default=ROOT)
    p.add_argument("--real-only",action="store_true",help="Skip synthetic projection cases; approved V2 only")
    a=p.parse_args()
    root=a.root.resolve()
    out=a.output.resolve()
    if out.exists() or out.is_relative_to(root):raise ValueError("output-must-be-new-outside-source")
    v=runpy.run_path(str(ROOT/"scripts/field-evaluation.py"))
    cv=runpy.run_path(str(ROOT/"scripts/closure-evaluation.py"))
    sha=v["sha"];read=v["read_path"];parse=v["read_json"];need=v["need"]
    ib=read(a.reference/"source-index.json");lb=read(a.reference/"labels.json")
    need(sha(ib)==v["INDEX_SHA"] and sha(lb)==v["LABELS_SHA"])
    index=parse(ib);labels=parse(lb)["labels"]
    approved,cache=v["_validate_index"](root,index)
    inputs=[];source={}
    for r in approved:
        if not r["path"].endswith(".py") or r["sha256"] in source:continue
        text=cache[r["path"]].decode("utf-8")
        source[r["sha256"]]=text
        inputs.append(dict(id=r["id"],source=text,sha256=r["sha256"],language="python"))
    need(len(inputs)==6)
    synth=[] if a.real_only else runpy.run_path(str(ROOT/"scripts/test-realaccuracy-python-purpose.py"))["cases"]
    for id,text,*_ in synth:
        inputs.append(dict(id=id,source=text,sha256=sha(text.encode()),language="python"))
    need(len(inputs)<=32)
    worker_sha=sha((root/"src/lib/python-flow.py").read_bytes())
    start=time.perf_counter()
    cmd=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(root/"scripts/pq-test-register.mjs").as_uri(),str(root/"scripts/field-source-scan.mjs"),str(root),sys.executable]
    r=subprocess.run(cmd,input=json.dumps(inputs,ensure_ascii=False).encode(),capture_output=True,timeout=180,cwd=out.parent)
    need(r.returncode==0 and 0<len(r.stdout)<16*1024*1024 and sha((root/"src/lib/python-flow.py").read_bytes())==worker_sha)
    received=parse(r.stdout)
    expected={x["id"]:x["sha256"] for x in inputs}
    need(len(received["files"])==len(inputs) and {x["id"]:x["sha256"] for x in received["files"]}==expected)
    allfiles={f["id"]:f for f in received["files"]}
    realfiles=[allfiles[x["id"]] for x in inputs[:6]]
    receipt={**received,"files":realfiles}
    m=v["measure"](labels,receipt,index)
    ctx=cv["context_measure"](labels,receipt,source)
    counts=lambda x:tuple(x[k] for k in ("tp","fp","fn"))
    res=[]
    def check(id,actual,want):res.append(dict(id=id,state="pass" if actual==want else "fail",expected=want,observed=actual))
    check("PY-REAL-NORMALIZED",counts(m["relaxedFamilyRoleLine"]),(153,0,0))
    check("PY-REAL-CANONICAL",counts(m["analyzerAnchorCore"]),(153,0,0))
    check("PY-REAL-RAW",counts(m["exactCoreWithoutPurposeContext"]),(144,9,9))
    check("PY-REAL-COVERAGE",[(x["status"],x["omittedLines"],x["findingLimitReached"]) for x in realfiles],[("parsed",0,False)]*6)
    check("PY-REAL-CTX-138",(ctx["eligibleSourceContextLabels"],ctx["counts"]),(138,{"match":135,"unknown":3}))
    unknown=sorted(x["sourceLabelId"] for x in ctx["rows"] if x["state"]!="match")
    check("PY-REAL-CTX-UNKNOWN",unknown,["pyca-aead:54:26:key-generation","pyca-aead:54:9:constructor","pyca-x448:41:9:key-generation"])
    for id,text,callee,marker in synth:
        f=allfiles[id]
        bound=[q for q in f["rows"] if q["evidence"]=="bound"]
        got=[q for q in bound if q["callee"]==callee] if callee else []
        if callee:
            correct=(len(got)==1 and got[0]["fieldAdvice"]["scoreCredit"]==0 and
                     got[0]["fieldAdvice"]["runtimeEvidence"]=="not-collected" and
                     bool(got[0]["sourceAnchor"]) and
                     ("directly" in got[0]["fieldAdvice"]["guidance"])==bool(marker) and
                     got[0]["rule"]==("PBKDF2 API" if callee=="hashlib.pbkdf2_hmac" else "HMAC-SHA256"))
        else:correct=not any(q["callee"] in ("hmac.digest","hashlib.pbkdf2_hmac") for q in bound)
        check("PROJECTION-"+id,correct and f["status"]=="parsed",True)
    detail={"version":1,"sourceIndexSha256":sha(ib),"labelsSha256":sha(lb),
            "workerSha256":worker_sha,
            "scannerReceiptSha256":sha(r.stdout),"runtime":received["runtime"],"python":sys.version.split()[0],
            "seconds":round(time.perf_counter()-start,3),"processLaunches":1,
            "realPythonMetrics":{k:m[k] for k in ("relaxedFamilyRoleLine","analyzerAnchorCore","exactCoreWithoutPurposeContext")},
            "context":ctx,"coverage":[{k:x[k] for k in ("id","sha256","status","discoveredLines","omittedLines","findingLimitReached")} for x in realfiles],
            "syntheticProjectionResults":res[6:],"results":res,"counts":{s:sum(x["state"]==s for x in res) for s in ("pass","fail")}}
    out.write_text(json.dumps(detail,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"counts":detail["counts"],"receiptSha256":sha(out.read_bytes()),"elapsed":detail["seconds"],"results":res},sort_keys=True))
    return int(any(x["state"]!="pass" for x in res))
if __name__=="__main__":raise SystemExit(main())

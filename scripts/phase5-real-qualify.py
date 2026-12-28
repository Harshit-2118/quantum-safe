"""Distinct Phase 5 source/CLI qualification assertions over exact fresh receipts.

Run captures and comparator first. This revalidates receipt binding, full raw
semantics, matching/site populations, aggregate counters and independent controls.
It does not replace actually running the capture children.
"""
from __future__ import annotations
import argparse
from collections import Counter
from pathlib import Path
import json
import runpy
import zipfile

ROOT=Path(__file__).resolve().parents[1]
comparison=runpy.run_path(str(ROOT/"scripts/phase5-real-compare.py"))
r=comparison["replay"]; runner=r["runner"]; need=r["need"]
controls=runpy.run_path(str(ROOT/"scripts/phase5-real-controls.py"))
COMMAND_SEAL="b85ba9d3e5601ffe21906c92c94b771d20cd2601ac99c4bfd3ae4e9aecd1839d"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("baseline","repeat","candidate","reference","outer","baseline-aggregate","candidate-aggregate","controls","command-seal","output"):
        p.add_argument("--"+key,type=Path,required=True)
    p.add_argument("--case",action="append")
    a=p.parse_args()
    out=a.output.parent.resolve(strict=True)/a.output.name
    need(not out.exists() and not out.is_symlink() and not runner.within(out,ROOT),"fresh-external-output")
    base,br=comparison["capture_rows"](a.baseline)
    rep,rr=comparison["capture_rows"](a.repeat)
    cand,cr=comparison["capture_rows"](a.candidate)
    _,_,repeat_rows=comparison["compare"](a.baseline,a.repeat,repeat=True)
    _,_,final_rows=comparison["compare"](a.baseline,a.candidate)
    before=r["read_obj"](a.baseline/"analysis.json")
    after=r["read_obj"](a.candidate/"analysis.json")
    manifest=r["provenance"].validate_manifest(a.reference.resolve())
    approved={f["id"]:f for f in manifest}
    files,labels,_=r["matching"].load_population(a.reference.resolve())
    source_count=Counter(x["repo"] for x in manifest)
    ctrl=r["rows"](a.controls)
    aggb=r["rows"](a.baseline_aggregate);aggc=r["rows"](a.candidate_aggregate)
    ctree=cand["tree"]
    tests=[]
    def check(id,expected,mode,fn):
        if a.case and id not in a.case:return
        try:
            observed=fn()
            need(observed is not None,"empty-assertion-result")
            tests.append({"id":id,"state":"pass","expected":expected,"observed":observed,"mode":mode,"tree":ctree})
        except (ValueError,AssertionError,KeyError,TypeError,IndexError,RuntimeError,OSError) as exc:
            tests.append({"id":id,"state":"fail","expected":expected,"observed":str(exc),"mode":mode,
                          "tree":ctree,"reason":"actual qualification assertion failed"})
    def ok(predicate,observed):
        need(predicate,"assertion-not-met");return observed
    def runpairs():
        for lane in ("ordinary","scale"):
            x={(z["command"],z["mode"]):z for z in before[lane]["runs"]}
            y={(z["command"],z["mode"]):z for z in after[lane]["runs"]}
            need(set(x)==set(y),"run-membership")
            for k in sorted(x):yield lane,k,x[k],y[k]
    def lane_rows(scale,cmd,mode):
        return [z for z in final_rows if z["scaleEnabled"]==scale and z["command"]==cmd and z["mode"]==mode]
    def lanecheck(scale,cmd,mode,count):
        v=lane_rows(scale,cmd,mode)
        result={"invocations":len(v),"equal":sum(z["state"]=="equal" for z in v),
                "nonpassing":[z["id"] for z in v if z["state"]!="equal"],
                "exits":dict(Counter(str(z["candidateExit"]) for z in v))}
        need(len(v)==count and result["equal"]==count,"lane-delta:"+",".join(result["nonpassing"]))
        return result
    check("01-01","Original authoritative tree plus exact final selected worker hashes","static",lambda:
        ok(runner.sha(runner.canonical(r["read_obj"](a.outer/"base.json")["files"]))==r["BASE_TREE"]==base["tree"] and
           r["outer_identity"](a.outer.resolve(),ROOT,ctree)==cand["sourceHashes"],
           {"originalFiles":len(r["read_obj"](a.outer/"base.json")["files"]),"baselineTree":base["tree"],"candidateTree":ctree}))
    def launch():
        routes=Counter(z["evidenceTier"] for z in cr)
        need(routes=={"node-type-stripping-adapter":148,"native-node-entrypoint-supplied-kit":37},"route-count")
        need(all(("scripts/recovery-inventory.mjs" in z["argv"])==(z["command"]=="source-inventory") for z in cr),"route-argv")
        return dict(routes)
    check("01-02","Identify actual public entry points and distinguish offline adapter/native Node","adapter",launch)
    def protocol():
        x=ctrl[1]["externalWitness"]
        families=Counter(z["worker"] for z in x)
        need({"flow-project","flow-batch","optional-recovery"}<=families.keys(),"witness-route")
        need(all(z["flags"]==(["-I","-S","-B"] if z["worker"]=="optional-recovery" else ["-I","-S","-c"]) for z in x),"worker-flags")
        need((ROOT/"docs/PHASE5_REAL_REPLAY.md").is_file(),"missing-protocol-doc")
        return dict(families)
    check("01-03","Diagram scanner-owned bootstrap, ProjectFlow, batch context and separate recovery worker; observed witness flags","adapter",protocol)
    check("01-04","Pin all actual command lane argv and preserve explicit syntax/scale distinction","adapter",lambda:
        ok(all(z["fieldEquality"]["argv"] and z["fieldEquality"]["evidenceTier"] for z in final_rows) and
           all(("--python-syntax" in z["argv"])==(z["command"]=="default-python-syntax") for z in cr if z["command"]!="source-inventory") and
           all(("--scale-project" in z["argv"])==bool(z.get("scaleEnabled")) for z in cr),
           {"commandKeys":len(cr),"ordinary":cand["ordinary"],"optIn":cand["optIn"]}))
    check("01-05","Fresh native Python and Node versions match across all roots","native",lambda:
        ok(base["runtime"]==rep["runtime"]==cand["runtime"] and cand["runtime"]["node"].startswith("v24.") and cand["runtime"]["python"].startswith("Python 3."),
           {k:cand["runtime"][k] for k in ("node","python","platform")}))
    def parserkit():
        identity=runner.kit_identity(a.reference.resolve(),ROOT)
        with zipfile.ZipFile(a.reference/"parser-kit.zip") as z: n=len(z.infolist())
        need(all(cand["runtime"][k]==v for k,v in identity.items()),"parser-kit")
        return identity|{"members":n}
    check("01-06","Verify all supplied parser-kit member bytes, distinct from installed tsx","static",parserkit)
    check("01-07","Approved manifest all 31 unique files and six repositories hashed","static",lambda:
        ok(len(approved)==31 and len(source_count)==6 and runner.sha(runner.canonical(manifest))==base["manifestSha256"]==cand["manifestSha256"],
           {"files":len(approved),"manifestSha256":cand["manifestSha256"]}))
    def commandseal():
        need(r["sha_path"](a.command_seal)==COMMAND_SEAL,"command-seal-hash")
        seal=r["read_obj"](a.command_seal)
        need(seal["commands"]==base["commands"]==cand["commands"] and seal["sampleCommands"]==rep["commands"] and
             set(z["exit"] for z in br+cr)<=set(seal["expectedExit"]),"command-seal-identity")
        return {"seal":COMMAND_SEAL,"commands":len(cand["commands"]),"repeat":len(rep["commands"])}
    check("01-08","Predeclared lane command keys and fixture seal unchanged; accepted exits explicitly bounded","review",commandseal)
    def repeat_check(project=False):
        v=[z for z in repeat_rows if not project or z["mode"]=="project"]
        count=30 if project else 60
        need(len(v)==count,"repeat-count")
        need(all(z["state"]=="equal" for z in v),"repeat-delta:"+",".join(z["id"] for z in v if z["state"]!="equal"))
        if project:
            groups=Counter((z["scaleEnabled"],z["command"]) for z in v)
            need(all(n==6 for n in groups.values()) and len(groups)==5,"mixed-cohort-repeat")
            for k in groups:
                member={f["fileId"] for z in rr if bool(z.get("scaleEnabled"))==k[0] and z["command"]==k[1] and z["mode"]=="project" for f in z["files"]}
                need(member==set(approved),"mixed-cohort-repeat-members")
        return {"exact":count,"distinctRoot":base["sourceRootSha256"]!=rep["sourceRootSha256"],"sameAbsoluteStage":base["stageRootSha256"]==rep["stageRootSha256"]}
    check("01-09","Unchanged dual-process exact structured report equivalence at same stage identity","adapter",lambda:repeat_check())
    check("01-10","Unchanged mixed cohort all 31 project files per five command families, independently re-staged","adapter",lambda:repeat_check(True))
    def roots():
        need(base["sourceRootSha256"]!=cand["sourceRootSha256"] and base["stageRootSha256"]==cand["stageRootSha256"],"root-role")
        need(ctrl[2]["role"]=="wrong-root" and ctrl[2]["runs"]["wrong-root"]["exit"]==2 and any(not z["match"] for z in ctrl[2]["externalWitness"]),"wrong-root-control")
        for role,expect in ((ctrl[0],base["sourceHashes"]),(ctrl[1],cand["sourceHashes"])):
            for z in role["externalWitness"]:
                need(z["match"] and z["workerSha256"]==expect["src/lib/recovery-python.py" if z["worker"]=="optional-recovery" else "src/lib/python-flow.py"],"external-worker-sha")
        return {"baselineWorker":base["sourceHashes"]["src/lib/python-flow.py"],"candidateWorker":cand["sourceHashes"]["src/lib/python-flow.py"],"wrongRootExit":2}
    check("01-11","External program prefix/isolated worker path witness; wrong-root changed worker rejected","adapter",roots)
    def digests():
        n=len(br)+len(rr)+len(cr);need(n==430,"capture-count")
        for z in br+rr+cr:
            need(z["sourceDigestBefore"]==z["sourceDigestAfter"] and z["stdoutSha256"]==z["rawStdoutSha256"] and
                 (z["command"]=="source-inventory" or z["projectIdentityWitness"]),"receipt-binding")
        return {"receipts":n,"cacheIdentities":[base["cacheIdentity"],rep["cacheIdentity"],cand["cacheIdentity"]]}
    check("01-12","Bind every accepted fixture staging and raw output digest; review root identity witnessed","review",digests)
    for id,scale,cmd,mode,n in [
        ("17-01",False,"default-scan","isolated",31),("17-02",False,"default-scan","project",6),
        ("17-03",False,"default-python-syntax","isolated",31),("17-04",False,"default-python-syntax","project",6),
        ("17-05",False,"source-inventory","isolated",31),("17-06",False,"source-inventory","project",6),
        ("17-07",True,"default-scan","isolated",31),("17-08",True,"default-scan","project",6),
        ("17-09",True,"default-python-syntax","isolated",31),("17-10",True,"default-python-syntax","project",6)]:
        check(id,"Exact schema, ordered full payload after only timestamp, and safe projection on "+cmd+" "+mode+(" opt-in" if scale else ""),"native" if cmd=="source-inventory" else "adapter",lambda s=scale,c=cmd,m=mode,n=n:lanecheck(s,c,m,n))
    def aggregate():
        need(len(aggb)==len(aggc)==12 and [x["id"] for x in aggb]==[x["id"] for x in aggc],"aggregate-missing")
        for x,y in zip(aggb,aggc):
            need(x["tree"]==base["tree"] and y["tree"]==ctree and all(y[k]==x[k] for k in ("fixture","runtime","argv","exit","stageRootSha256","manifestSha256","semanticSha256","stdoutSha256","stderrSha256")),"aggregate-receipt-delta")
            z=comparison["cmp"]["compare_payloads"]("scale-summary",x["payload"],y["payload"],schema_root=ROOT/"schemas")
            need(z["exit"]==0,"aggregate-delta")
        return {"exact":12,"exits":dict(Counter(str(x["exit"]) for x in aggc))}
    check("17-11","Actual aggregate-only all six approved project roots with/without explicit Python; exact counters","adapter",aggregate)
    check("17-12","Presealed dist and node_modules exclusions: three expected reads, omitted MD5/SHA-1 decoys","adapter",lambda:
        ok(ctrl[0]["legacyScanned"]==ctrl[1]["legacyScanned"]=={"automatic":3,"explicit":3,"scale":3} and
           ctrl[1]["aggregate"]["resources"]["skippedDirectories"]>=2,ctrl[1]["legacyScanned"]))
    check("18-01","Manifest before/after exact bytes for each admitted file on every invocation","review",lambda:
        ok(all((f["sha256"],f["bytes"])==(approved[f["fileId"]]["sha256"],approved[f["fileId"]]["bytes"]) for z in br+cr for f in z["files"]),
           {"fileReceiptRows":sum(len(z["files"]) for z in br+cr),"uniqueFiles":31}))
    def repo():
        for lane,key,x,y in runpairs():
            need(Counter(z["repo"] for z in x["files"])==Counter(z["repo"] for z in y["files"])==source_count,"repo-population")
        return dict(source_count)
    check("18-02","Unchanged six repository source populations in all ten command-mode sets","review",repo)
    def statuses():
        n=0
        for l,k,x,y in runpairs():
            need([(z["id"],z["status"],z["seenBytes"],z["parserStatus"]) for z in x["files"]]==[(z["id"],z["status"],z["seenBytes"],z["parserStatus"]) for z in y["files"]],"status-delta:"+l+":"+":".join(k))
            n+=len(y["files"])
        return {"exactStatusRows":n}
    check("18-03","Per-file admission, seen bytes, parser and status unchanged","review",statuses)
    def exact_sites():
        n=0
        for l,k,x,y in runpairs():
            ref=lambda z:{(v["id"],v["prediction"]) for v in z["sites"] if v["state"]=="exact"}
            need(ref(x)==ref(y),"site-id-delta:"+l+":"+":".join(k));n+=len(ref(y))
        return {"retainedCommandSpecificMatches":n,"scope":"not unique across modes; weak geometry endpoint"}
    check("18-04","Exact sites and assigned prediction IDs retained, not merely equal totals","review",exact_sites)
    def multisets():
        n=0
        for l,k,x,y in runpairs():
            need(Counter(runner.canonical(v) for v in x["predictions"])==Counter(runner.canonical(v) for v in y["predictions"]),"prediction-multiset-delta")
            n+=len(y["predictions"])
        need(all(z["state"]=="equal" for z in final_rows),"ordered-raw-delta")
        return {"projectedRows":n,"rawOrderedReports":len(final_rows)}
    check("18-05","Projected multiset and full ordered raw reports both preserved","review",multisets)
    def reasons():
        n=0
        for l,k,x,y in runpairs():
            need([(z["id"],z["reasons"]) for z in x["files"]]==[(z["id"],z["reasons"]) for z in y["files"]],"reason-delta:"+l+":"+":".join(k))
            n+=sum(len(z["reasons"]) for z in y["files"])
        return {"exactReasonInstances":n}
    check("18-06","Closed omission/status reasons retained","review",reasons)
    def privacy():
        count=0
        for s,z in zip(br,cr):
            if z["summary"].get("privacyWithheld") and len(z["files"])>1:
                need(s["summary"]==z["summary"] and all(f["status"]=="unavailable" and f["seenBytes"] is None and not f["predictions"] for f in z["files"]),"opaque-attribution")
                count+=z["summary"]["unattributedPredictions"]
        need(count>0,"no-opaque-control")
        return {"unattributedPredictions":count,"notReidentified":True}
    check("18-07","Public project source identities remain withheld with explicit unattributed rows","review",privacy)
    def unsupported():
        counts=Counter(v["inclusion"] for v in labels.values())
        need(counts=={"eligible":315,"unknown":94,"excluded":70} and not any(v["inclusion"]=="eligible" and files[v["file"]]["language"]=="typescript" for v in labels.values()),"unsupported-reference")
        for l,k,x,y in runpairs():
            ref=lambda z:{v["id"]:v["reason"] for v in z["sites"] if not v["representable"]}
            need(ref(x)==ref(y),"unsupported-comparability")
        return dict(counts)|{"eligibleTypeScript":0}
    check("18-08","Unknown/excluded labels and unsupported comparability unchanged; TypeScript no eligible denominator","review",unsupported)
    def denominators():
        n=[]
        for l,k,x,y in runpairs():
            overall=lambda z:next(v for v in z["summaries"]["strata"] if v["dimension"]=="overall")
            xv,yv=overall(x),overall(y)
            fields=("eligible","representable","evaluated","exact","precision","conditionalAgreement")
            need(all(xv[f]==yv[f] for f in fields) and yv["precision"] is None and (yv["evaluated"]!=0 or yv["conditionalAgreement"] is None),"denominator-delta")
            n.append({"lane":l,"command":k[0],"mode":k[1],**{f:yv[f] for f in fields}})
        return n
    check("18-09","Command-specific denominator and exact matches; zero evaluated remains undefined, precision unknown","review",denominators)
    check("18-10","Same previously exposed historical manifest and all label file provenance; no independent accuracy claim","review",lambda:
        ok(set(approved)==set(files) and before["ordinary"]["labelsSha256"]==after["ordinary"]["labelsSha256"] and before["ordinary"]["population"]==after["ordinary"]["population"],
           {"cohort":"previously exposed 31-file development reference","labelDigest":after["ordinary"]["labelsSha256"],"precision":None}))
    check("18-11","Presealed first-look synthetic positive and nearest local decoy negative remain exact","native",lambda:
        ok(r["sha_path"](controls["CONTROL"])==controls["SEAL"] and ctrl[0]["positiveMatches"]==ctrl[1]["positiveMatches"]==1 and ctrl[0]["negativeMatches"]==ctrl[1]["negativeMatches"]==0,
           {"positive":1,"negative":0,"seal":controls["SEAL"]}))
    check("18-12","Independently computed source selector span and distinct literal fact census agree","native",lambda:
        ok(ctrl[0]["positiveSelector"]==ctrl[1]["positiveSelector"] and ctrl[0]["familyCounts"]==ctrl[1]["familyCounts"] and ctrl[1]["familyCounts"]["entry.py"]==1,
           {"selector":ctrl[1]["positiveSelector"],"counts":ctrl[1]["familyCounts"]}))
    r["write_rows"](out,tests)
    print("qualified",sum(z["state"]=="pass" for z in tests),"of",len(tests),"fail",*[z["id"] for z in tests if z["state"]!="pass"])
    return 0 if all(z["state"]=="pass" for z in tests) else 1
if __name__=="__main__":raise SystemExit(main())

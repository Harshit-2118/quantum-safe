"""Phase 4 development-only replay: keep unchanged Phase 3 lanes and an explicitly separate opt-in lane.

The Phase 3 runner, provenance, matching/crosswalk and historical inputs remain
unaltered. The nested reference is data only; its assignment is never run.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import parity_runner as runner
import parity_matching as matching
import parity_provenance as provenance

PHASE4_BASE = "cd6fcde69993e8e070bb09de3b1faa826060813d0ec38a125d9a72febc6bb3d6"
OUTER_TOOL_SHA = "98e834a9c14494492151d19053d87dd0a90ede79e9374132328cf2ccc003f093"
OUTER_SUM_SHA = "151bd74e9efabc7dd2bb0c70a9383971fbeaaeecc73ed4af798f40d5fa28efd6"
HIST_TREE = "36be2f6685c3fc5f3e6c5e5bb126ab42ec578893fa3fba93ab8aa132b4ab6a4b"
HIST_SHA = {
    "prior-detail-parity-report.jsonl": "47316300859262162a4c7bbe2a42dad937a0da84a36f61dc678fdad1581723f9",
    "prior-detail-parity-receipts.jsonl": "311df54b9d77e964f79dcb95232b28b4d7e67b374f86e5b782b908ad0406a5f5",
    "prior-detail-parity-seal.jsonl": "cfcf5bc0ecfc5cab1b3fedf59724a86147afbb6fc9ccc8b382a7e465f6c38bcb",
}
SCALE_COMMANDS = ("default-scan", "default-python-syntax")
LOADER = ["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", "--import", "./scripts/test-phase1-writer-loader.mjs"]
HEX = re.compile(r"[0-9a-f]{64}\Z")

def require(ok, label):
    if not ok:
        raise ValueError(label)

def read_jsonl(path):
    data = path.read_bytes()
    require(0 < len(data) <= runner.MAX_STREAM, "receipt-size")
    return [runner.unique_json(line) for line in data.splitlines() if line]

def write_rows(path, rows):
    with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb") as f:
        for row in rows:
            f.write(runner.canonical(row)+b"\n")

def verify_tree(outer, root, expected):
    require(runner.sha(runner.safe_read(outer,"tools/scale.py"))==OUTER_TOOL_SHA and runner.sha(runner.safe_read(outer,"SHA256SUMS"))==OUTER_SUM_SHA,"outer-tool-pin")
    # Use the exact original trusted packager, verified before execution.
    cp=subprocess.run([sys.executable,"-I","-B",str(outer/"tools/scale.py"),"tree",str(root)],cwd=outer,
                     stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,timeout=120)
    require(cp.returncode==0 and cp.stdout.decode("ascii").strip()==expected,"source-tree-mismatch")

def historical(outer):
    for p,d in HIST_SHA.items():
        require(runner.sha(runner.safe_read(outer, p)) == d, "historical-hash")
    seal = runner.unique_json(runner.safe_read(outer,"prior-detail-parity-seal.jsonl"))
    report = runner.unique_json(runner.safe_read(outer,"prior-detail-parity-report.jsonl"))
    require(seal["sourceTree"] == report["sourceTree"] == HIST_TREE and seal["receiptDigest"] == HIST_SHA["prior-detail-parity-receipts.jsonl"], "historical-tree")
    return report["analysis"]

def specs_for(rows, mode):
    require(bool(rows) and len(rows)<=runner.MAX_FILES and sum(r["bytes"] for r in rows)<=runner.MAX_TOTAL, "stage-budget")
    require(mode in runner.MODES and (mode!="isolated" or len(rows)==1), "stage-mode")
    result=[]; seen=set()
    for r in sorted(rows, key=lambda x:x["id"]):
        p=PurePosixPath(runner.safe_rel(r["path"]))
        dest=runner.safe_rel(p.name if mode=="isolated" else "/".join(p.parts[2:]))
        require(dest.casefold() not in seen, "stage-alias")
        seen.add(dest.casefold());result.append(r|{"stagePath":dest})
    return result

def run_scaled(handoff, rows, command, mode, *, source_root, node, python, identity, tree, manifest_sha, timeout):
    require(command in SCALE_COMMANDS,"scaled-command")
    specs=specs_for(rows,mode)
    group=specs[0]["id"] if mode=="isolated" else specs[0]["repo"]
    contents={}
    with tempfile.TemporaryDirectory(prefix="qs-scale-stage-") as t:
        temp=Path(t); stage=temp/"stage"; stage.mkdir(mode=0o700)
        for r in specs:
            data=runner.safe_read(handoff,r["path"])
            require(runner.sha(data)==r["sha256"] and len(data)==r["bytes"],"stale-manifest")
            contents[r["id"]]=data.decode("utf-8",errors="strict")
            dest=stage/r["stagePath"];dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open("xb") as f:f.write(data)
        pre=runner.stage_identity(specs, stage)
        env=runner.safe_env(source_root,source_root,node,python,temp)
        argv=["node",*LOADER,"scripts/cli.ts","<stage>","--format","json","--scale-project"]
        args=[str(node),*LOADER,"scripts/cli.ts",str(stage),"--format","json","--scale-project"]
        if command=="default-python-syntax":
            argv+=["--python-syntax","<python>"];args+=["--python-syntax",str(python)]
        raw=runner.run_bounded(args,cwd=source_root,env=env,timeout=timeout)
        post=runner.stage_identity(specs,stage)
        require(pre==post,"scaled-stage-mutation")
        failure=None
        if raw["spawnFailed"]:failure="child-process-unavailable"
        elif raw["timedOut"]:failure="child-timeout"
        elif raw["overflow"]:failure="child-output-limit"
        elif not raw.get("streamComplete",True):failure="child-stream-not-closed"
        else:
            try:
                require(raw["exit"] in (0,2),"unexpected-exit")
                report=runner.unique_json(raw["stdout"])
                known={x[0] for x in runner.unique_json((source_root/"src/lib/rule-identifiers.json").read_bytes())}
                known|={"AES API","SHA-384","HMAC-SHA256","HMAC-SHA512"}
                files,aggregate=runner.safe_default_facts(report,specs,contents,known,command)
            except (ValueError,KeyError,IndexError,TypeError,AttributeError,UnicodeError) as exc:
                failure="report-rejected-"+(str(exc) if isinstance(exc,ValueError) and str(exc) in runner.FAILURE_DETAILS else "invalid-contract")
        if failure:
            state="unavailable" if raw["spawnFailed"] or raw["timedOut"] else "error"
            files=[runner.mkfile(r,status=state,reasons=[failure],parser="not-reported",seen=None) for r in specs]
            aggregate={k:None for k in ("reportedFiles","reportedBytes","reportedFindings","incomplete","unattributedPredictions","privacyWithheld")}
        return {"version":1,"scaleEnabled":True,
            "runId":runner.sha(runner.canonical([command,mode,group,pre,manifest_sha,tree,identity,argv]))[:24],
            "command":command,"mode":mode,"group":group,"manifestSha256":manifest_sha,"benchmarkTree":tree,
            "sourceDigestBefore":pre,"sourceDigestAfter":post,"runtime":identity,
            "evidenceTier":"node-type-stripping-adapter","argv":argv,
            "staging":"isolated-direct-basename" if mode=="isolated" else "project-preserved-snapshot-relative",
            "exit":raw["exit"],"timedOut":raw["timedOut"],"overflow":raw["overflow"],"artifactVersion":"1.13",
            "stdoutSha256":raw.get("stdoutHash",runner.sha(raw["stdout"])),"stderrSha256":raw.get("stderrHash",runner.sha(raw["stderr"])),
            "stdoutBytes":raw.get("stdoutCaptured",len(raw["stdout"])),"stderrBytes":raw.get("stderrCaptured",len(raw["stderr"])),
            "timingMs":raw["timingMs"],"failure":failure,"summary":aggregate,"files":files}

def validate_scaled(rows, manifest, *, tree, identity):
    """Verify real opt-in receipts without relabeling them as default receipts.

    Payload was parsed through unchanged safe_default_facts. This additionally
    checks exact expected invocation, source membership and summary reconciliation.
    It is not a cryptographic proof of hostile-origin re-sealed receipts.
    """
    groups=defaultdict(list)
    for r in manifest:groups[r["repo"]].append(r)
    expected={}
    for cmd in SCALE_COMMANDS:
        for m in runner.MODES:
            for g,r in ((x["id"],[x]) for x in manifest) if m=="isolated" else sorted(groups.items()):
                expected[(cmd,m,g)]=specs_for(r,m)
    require(len(rows)==len(expected),"scale-membership-count")
    ids=set();keys=set();manifest_sha=runner.sha(runner.canonical(manifest))
    for r in rows:
        key=(r["command"],r["mode"],r["group"])
        require(key in expected and key not in keys and r["runId"] not in ids,"scale-duplicate")
        keys.add(key);ids.add(r["runId"]);specs=expected[key]
        cmd,mode,group=key
        argv=["node",*LOADER,"scripts/cli.ts","<stage>","--format","json","--scale-project"]
        if cmd=="default-python-syntax":argv+=["--python-syntax","<python>"]
        dig=runner.sha(runner.canonical([[v["id"],v["stagePath"],v["sha256"],v["bytes"]] for v in specs]))
        rid=runner.sha(runner.canonical([cmd,mode,group,dig,manifest_sha,tree,identity,argv]))[:24]
        require(r["scaleEnabled"] is True and r["argv"]==argv and r["benchmarkTree"]==tree and r["runtime"]==identity and r["runId"]==rid and r["manifestSha256"]==manifest_sha,"scale-binding")
        require(r["sourceDigestBefore"]==r["sourceDigestAfter"]==dig,"scale-stage")
        require(r["artifactVersion"]=="1.13" and r["evidenceTier"]=="node-type-stripping-adapter" and all(HEX.fullmatch(r[k]) for k in ("stdoutSha256","stderrSha256")),"scale-fidelity")
        require([f["fileId"] for f in r["files"]]==[v["id"] for v in specs],"scale-file-membership")
        for f,v in zip(r["files"],specs):
            require((f["sha256"],f["bytes"])==(v["sha256"],v["bytes"]) and f["seenBytes"] in (None,0,v["bytes"]),"scale-file-identity")
            require(f["status"] in ("complete","partial","error","unavailable") and f["reasons"] and all(x in runner.FILE_REASONS for x in f["reasons"]),"scale-status")
        if r["failure"] is None:
            counts=r["summary"]
            require(r["exit"] in (0,2) and not r["timedOut"] and not r["overflow"],"scale-child-exit")
            require(counts["reportedFindings"]==counts["unattributedPredictions"]+sum(len(f["predictions"]) for f in r["files"]),"scale-count-conservation")
            if counts["privacyWithheld"] and len(specs)>1:
                require(all(f["status"]=="unavailable" and not f["predictions"] and f["seenBytes"] is None for f in r["files"]),"scale-opaque-attribution")
        else:
            require(r["failure"] in runner.FAILURES and all(not f["predictions"] for f in r["files"]),"scale-rejected-report")
    require(keys==set(expected),"scale-membership")
    return rows

def summarize_scale(handoff, rows):
    cw=matching.load_crosswalk();files,labels,sources=matching.load_population(handoff)
    groups=defaultdict(list)
    for r in rows:groups[(r["command"],r["mode"])].append(r)
    require(set(groups)=={(c,m) for c in SCALE_COMMANDS for m in runner.MODES},"opt-in-cohort")
    return {"endpoint":cw["endpoint"],"scope":"--scale-project explicitly enabled; evaluated only against unchanged Phase 3 default command comparison contract",
            "runs":[matching.build_run(c,m,v,files,labels,sources,cw)|{"scaleEnabled":True} for (c,m),v in sorted(groups.items())]}

def compare(before,after, *, lane):
    by=lambda r:{(x["command"],x["mode"]):x for x in r["runs"]}
    b=by(before);a=by(after)
    out=[]
    for c,m in sorted(a):
        x=b[(c,m)]; y=a[(c,m)]
        xsites={v["id"]:v for v in x["sites"]};ysites={v["id"]:v for v in y["sites"]}
        require(set(xsites)==set(ysites),"site-population-changed")
        xmatches={k for k,v in xsites.items() if v["state"]=="exact"};ymatches={k for k,v in ysites.items() if v["state"]=="exact"}
        xf={v["id"]:v for v in x["files"]}; yf={v["id"]:v for v in y["files"]}
        require(set(xf)==set(yf),"file-population-changed")
        xp={v["id"]:v for v in x["predictions"]};yp={v["id"]:v for v in y["predictions"]}
        overall=lambda r:next(s for s in r["summaries"]["strata"] if s["dimension"]=="overall")
        metrics=lambda r:{k:overall(r)[k] for k in ("eligible","representable","evaluated","exact","unmatched","incomparable","unavailable","predictions","unassessedPredictions","precision")}
        out.append({"id":lane+":"+c+":"+m,"lane":lane,"command":c,"mode":m,
            "before":metrics(x),"after":metrics(y),"exactRetained":sorted(xmatches&ymatches),"exactGained":sorted(ymatches-xmatches),"exactLost":sorted(xmatches-ymatches),
            "siteChanges":[{"id":k,"before":{"state":xsites[k]["state"],"prediction":xsites[k]["prediction"]},"after":{"state":ysites[k]["state"],"prediction":ysites[k]["prediction"]}} for k in sorted(xsites) if xsites[k]!=ysites[k]],
            "fileChanges":[{"id":k,"before":{f:xf[k][f] for f in ("status","seenBytes","parserStatus","reasons","semanticAvailable")},"after":{f:yf[k][f] for f in ("status","seenBytes","parserStatus","reasons","semanticAvailable")}} for k in sorted(xf) if xf[k]!=yf[k]],
            "predictionsAdded":sorted(set(yp)-set(xp)),"predictionsRemoved":sorted(set(xp)-set(yp)),
            "predictionChanges":[k for k in sorted(set(yp)&set(xp)) if yp[k]!=xp[k]],
            "beforeUnattributed":x["nativeScope"]["unattributedPredictions"],"afterUnattributed":y["nativeScope"]["unattributedPredictions"],
            "fieldsEqual":{k:x[k]==y[k] for k in ("sites","predictions","files","summaries","nativeScope","fileScope","unattributed","unreportedPredictionInvocations")},
            "scope":"Exact IDs and static/source contract only; no provider/runtime execution or inferred precision."})
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handoff", required=True,type=Path)
    p.add_argument("--outer-handoff",required=True,type=Path)
    p.add_argument("--baseline-receipts",required=True,type=Path)
    p.add_argument("--tree",required=True)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--timeout",default=120,type=float)
    p.add_argument("--workers",default=2,type=int)
    args=p.parse_args()
    require(HEX.fullmatch(args.tree) and 0<args.timeout<=600 and 1<=args.workers<=4,"options")
    h=args.handoff.resolve(strict=True);outer=args.outer_handoff.resolve(strict=True)
    dest=args.output.parent.resolve(strict=True)/args.output.name
    require(not dest.exists() and not dest.is_symlink() and not runner.within(dest,ROOT) and not runner.within(dest,h) and not runner.within(dest,outer),"new-external-output")
    verify_tree(outer,ROOT,args.tree)
    dest.mkdir(mode=0o700)
    manifest=provenance.validate_manifest(h)
    require(len(manifest)==31 and len({r["repo"] for r in manifest})==6,"development-population")
    base_rows=read_jsonl(args.baseline_receipts);runner.validate_receipts(h,base_rows,tree=PHASE4_BASE)
    base=matching.build_report(h,base_rows)
    prior=historical(outer)
    hist_delta=compare(prior,base,lane="historical-to-fresh-baseline")
    ordinary=runner.run_fresh(h,dest/"detail-scale-real-default-receipts.jsonl",args.timeout,source_root=ROOT,runtime_root=ROOT,tree=args.tree,workers=args.workers)
    runner.validate_receipts(h,ordinary,tree=args.tree)
    candidate=matching.build_report(h,ordinary)
    ordinary_delta=compare(base,candidate,lane="fresh-default-baseline-to-candidate")
    with tempfile.TemporaryDirectory(prefix="qs-scale-runtime-") as t:
        node,python,identity=runner.local_tools(ROOT,ROOT,Path(t))
    kit=runner.kit_identity(h,ROOT)
    require(all(identity[k]==kit[k] for k in ("typescript","ajv")),"kit-mismatch")
    identity.update(kit)
    manifest_sha=runner.sha(runner.canonical(manifest))
    grouped=defaultdict(list)
    for r in manifest:grouped[r["repo"]].append(r)
    jobs=[(cmd,m,rows) for cmd in SCALE_COMMANDS for m in runner.MODES for rows in ([r] for r in manifest) if m=="isolated"]
    jobs.extend((cmd,"project",v) for cmd in SCALE_COMMANDS for _,v in sorted(grouped.items()))
    def run(j):
        c,m,r=j
        return run_scaled(h,r,c,m,source_root=ROOT,node=node,python=python,identity=identity,tree=args.tree,manifest_sha=manifest_sha,timeout=args.timeout)
    with ThreadPoolExecutor(max_workers=args.workers) as pool:scaled=list(pool.map(run,jobs))
    validate_scaled(scaled,manifest,tree=args.tree,identity=identity)
    write_rows(dest/"detail-scale-real-opt-in-receipts.jsonl",scaled)
    scale_analysis=summarize_scale(h,scaled)
    scale_delta=compare(candidate,scale_analysis,lane="fresh-default-to-explicit-scale")
    write_rows(dest/"detail-scale-real-comparison.jsonl",hist_delta+ordinary_delta+scale_delta)
    write_rows(dest/"detail-scale-real-analysis.jsonl",[{"id":"fresh-baseline","tree":PHASE4_BASE,"analysis":base},{"id":"fresh-default","tree":args.tree,"analysis":candidate},{"id":"fresh-opt-in","tree":args.tree,"analysis":scale_analysis}])
    summary={"id":"scale-real-replay","tree":args.tree,"baselineTree":PHASE4_BASE,
             "historicalTree":HIST_TREE,"manifestSha256":manifest_sha,"crosswalkSha256":candidate["crosswalkSha256"],
             "invocations":{k:len(v) for k,v in (("baseline",base_rows),("ordinary",ordinary),("optIn",scaled))},
             "exits":{k:dict(Counter(str(r["exit"]) for r in v)) for k,v in (("baseline",base_rows),("ordinary",ordinary),("optIn",scaled))},
             "rejected":{k:sum(r["failure"] is not None for r in v) for k,v in (("baseline",base_rows),("ordinary",ordinary),("optIn",scaled))},
             "comparisons":{"historicalToBaseline":len(hist_delta),"baselineToCandidate":len(ordinary_delta),"ordinaryToScale":len(scale_delta)},
             "scope":"Default and optional run through unchanged Phase 3 runner, opt-in through separate actual adapter and unchanged closed projection. Historical and fresh evidence never pooled."}
    verify_tree(outer,ROOT,args.tree)
    write_rows(dest/"detail-scale-real-summary.jsonl",[summary]);print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()

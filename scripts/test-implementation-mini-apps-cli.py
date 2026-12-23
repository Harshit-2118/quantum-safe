"""Offline installed CLI and comparator integration over the preregistered mini-apps."""
from collections import Counter
import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
NATIVE=runpy.run_path(str(HERE/"test-implementation-mini-apps.py"))
LIMIT=16*1024*1024
CANARY=b"APP_INERT_KEYVAL"
COUNTS=("appeared","persisted","changedEvidence","metadataMatch","metadataChanged",
        "noLongerObserved","unmatchedBefore","unmatchedAfter")


def require(ok):
    if not ok: raise ValueError("unexpected mini-app CLI or comparator result")


def invoke(argv, root):
    t=time.perf_counter()
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        done=subprocess.run(argv,cwd=root,stdout=stdout,stderr=stderr,timeout=60)
        ms=round(1000*(time.perf_counter()-t),3)
        require(stdout.tell()<=LIMIT and stderr.tell()<=65536)
        stdout.seek(0)
        stderr.seek(0)
        return done.returncode, stdout.read(), stderr.read(), ms


def clean_counts(report):
    require(type(report["counts"]) is dict and set(report["counts"])==set(COUNTS))
    c=report["counts"]
    require(all(type(v) is int and v>=0 for v in c.values()))
    pairs=sum(c[k] for k in ("persisted","changedEvidence","metadataMatch","metadataChanged"))
    require(pairs+c["noLongerObserved"]+c["unmatchedBefore"]==report["before"]["observations"])
    require(pairs+c["appeared"]+c["unmatchedAfter"]==report["after"]["observations"])
    return c


def run_compare(node,tsx,root,before,after,capture):
    argv=[node,str(tsx),"scripts/compare-reports.ts",str(before),str(after)]
    if capture is not None: argv.extend(["--output",str(capture)])
    code,out,err,ms=invoke(argv,root)
    require(code==0 and not err and (capture is None or not out))
    payload=out if capture is None else capture.read_bytes()
    data=NATIVE["decode"](payload)
    require(data["format"]=="quantumsafe-comparison" and data["mode"] in ("aggregate","sites"))
    require(CANARY not in payload)
    clean_counts(data)
    return data,ms


def stage(project,sources):
    for relative,source in sources.items():
        p=project/relative
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(source.encode("utf-8"))


def scan(node,tsx,root,project,restricted=False,profile="same"):
    args=[node,str(tsx),"scripts/cli.ts",str(project),"--format","json",
          "--source-tls","--source-tls-project","--python-syntax",sys.executable]
    if restricted: args.append("--redact")
    if profile=="exclude": args+=["--exclude","nightly"]
    code,out,err,ms=invoke(args,root)
    require(code in (0,2) and not err and CANARY not in out)
    d=NATIVE["decode"](out)
    require(type(d["summary"]["incomplete"]) is bool and code==int(d["summary"]["incomplete"])*2)
    if restricted:
        require(d["format"]=="quantumsafe-redacted")
        require(not any(x["decisionApplied"] or x["recordApplied"] for a in d["inventory"] for x in a["findings"]))
    else:
        require(all(not x["review"]["decisionApplied"] for a in d["inventory"] for x in a["locations"]))
        require(all(not x["recordApplied"] and x["evidenceStatus"]!="reviewer-confirmed" for x in d["migrationActions"]))
    return out,d,code,ms


def measure(node,tsx,root,app,bucket,baseline=None):
    project=bucket/"project"
    scan_rows={}
    baseline_rows={}
    paths={}
    for snapshot in ("before","after"):
        if project.exists(): shutil.rmtree(project)
        stage(project,app[snapshot])
        paths[snapshot]={}
        for mode in ("inventory","restricted"):
            blob,report,code,ms=scan(node,tsx,root,project,mode=="restricted")
            if app["id"]=="MIN07" and snapshot=="after":
                require(report["summary"]["incomplete"])
            dest=bucket/(snapshot+"-"+mode+".json")
            dest.write_bytes(blob)
            paths[snapshot][mode]=dest
            scan_rows[f"{snapshot}-{mode}"]={"exit":code,"wallMs":ms,"observations":report["summary"]["totalFindings"],
                                          "files":report["summary"]["totalFilesScanned"],"incomplete":report["summary"]["incomplete"]}
            if baseline is not None:
                _,old,exit_old,ms_old=scan(node,baseline/"node_modules/tsx/dist/cli.mjs",baseline,project,mode=="restricted")
                baseline_rows[f"{snapshot}-{mode}"]={"exit":exit_old,"wallMs":ms_old,"observations":old["summary"]["totalFindings"],
                                  "files":old["summary"]["totalFilesScanned"],"incomplete":old["summary"]["incomplete"]}
    compare_rows={}
    for mode in ("inventory","restricted"):
        a,b=(paths[phase][mode] for phase in ("before","after"))
        result,elapsed=run_compare(node,tsx,root,a,b,None)
        controls={}
        if mode=="restricted":
            controls["restricted-aggregate"]=result["mode"]=="aggregate" and not result["counts"]["noLongerObserved"]
        if app["id"]=="MIN07":
            controls["coverage-loss-not-fix"]=not result["counts"]["noLongerObserved"] and result["after"]["incomplete"]
        if mode=="inventory":
            reverse,_=run_compare(node,tsx,root,b,a,None)
            self_result,_=run_compare(node,tsx,root,a,a,None)
            exported,exported_ms=run_compare(node,tsx,root,a,b,bucket/"comparison.json")
            x,y=result["counts"],reverse["counts"]
            controls.update(reversal=result["observationDelta"] == -reverse["observationDelta"] and
                    all(x[k]==y[k] for k in ("persisted","changedEvidence","metadataMatch","metadataChanged")) and
                    x["appeared"]==y["noLongerObserved"] and x["unmatchedBefore"]==y["unmatchedAfter"],
                selfNoChange=all(self_result["counts"][k]==0 for k in ("changedEvidence","metadataChanged","noLongerObserved","appeared")),
                exportEquality=exported==result)
        else:
            exported_ms=None
        require(all(controls.values()))
        compare_rows[mode]=dict(result=result,wallMs=elapsed,exportWallMs=exported_ms,controls=controls)
    return {"status":"pass","scans":scan_rows,"baselineScans":baseline_rows or None,"comparisons":compare_rows}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scanner",type=Path,default=HERE.parent)
    p.add_argument("--baseline",type=Path,help="Also scan the exact same before/after sources with installed baseline CLI")
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    root=args.scanner.resolve()
    baseline=args.baseline.resolve() if args.baseline else None
    if args.output.resolve().is_relative_to(root) or (baseline is not None and args.output.resolve().is_relative_to(baseline)):
        p.error("keep evidence outside scanner tree")
    projects=NATIVE["load"]()
    node=shutil.which("node")
    tsx=root/"node_modules/tsx/dist/cli.mjs"
    missing=[k for k in ("typescript","ajv") if not (root/"node_modules"/k/"package.json").is_file()]
    if not tsx.is_file():missing.append("tsx")
    if not node:missing.append("node")
    baseline_missing = [k for k in ("typescript","ajv") if baseline is not None and
                        not (baseline/"node_modules"/k/"package.json").is_file()]
    if baseline is not None and not (baseline/"node_modules/tsx/dist/cli.mjs").is_file():
        baseline_missing.append("tsx")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="qs-mini-app-") as d:
        for app in projects:
            if missing:
                rows.append({"project":app["id"],"status":"skipped","reason":"installed tools unavailable","missing":missing})
                continue
            bucket=Path(d)/app["id"]
            bucket.mkdir()
            try:
                measurement=measure(node,tsx,root,app,bucket,baseline if not baseline_missing else None)
            except (OSError,ValueError,KeyError,subprocess.SubprocessError):
                measurement={"status":"fail","reason":"native consumer or assertions failed"}
            rows.append(dict(project=app["id"],**measurement))
    count=dict(Counter(r["status"] for r in rows))
    code=1 if count.get("fail") else 2 if count.get("skipped") else 0
    if not code and baseline_missing:code=2
    result={"version":1,"counts":count,"rows":rows,"fixtureSha256":NATIVE["FIXTURE_SHA"],"exit":code,
            "baselineMissing":baseline_missing,
            "fidelity":"actual local CLI, local Ajv and comparator when installed; no adapters"}
    with args.output.open("x",encoding="utf-8") as f:json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(count,sort_keys=True))
    return code


if __name__=="__main__": raise SystemExit(main())

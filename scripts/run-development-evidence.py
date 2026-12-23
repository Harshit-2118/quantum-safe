"""Run scanner-owned current cohorts bound to exact scoped inputs."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
PY_ARGS=["-I","-S","-B"]
OS=platform.system()+"-"+platform.machine()
TSX="node_modules/tsx/dist/cli.mjs"
OLD_PY="scripts/fixtures/python-evidence-truth.json"
NEW_PY="scripts/fixtures/coverage-python-truth.json"
PY_TEST="scripts/test-python-evidence-truth.py"
OLD_NODE="scripts/fixtures/evidence-node.json"
NEW_NODE="scripts/fixtures/coverage-node.json"
OLD_NODE_TEST="scripts/test-evidence-node.ts"
NEW_NODE_TEST="scripts/test-coverage-node.ts"
MIXED_FIXTURE="scripts/fixtures/evidence-mixed-challenge.json"
MIXED_TEST="scripts/test-mixed-coverage.py"
PACKAGE_NAMES=("typescript","tsx","ajv","next")
PY_OVERLAP={
    "COV-P24":"legacy SealedBox public receiver/provider-managed case",
    "COV-P28":"legacy KDF surrogate salt byte-count case",
    "COV-P46":"legacy cross-AES caught failed authentication control (C07)",
}

REG=runpy.run_path(str(ROOT/"scripts/scenario-registry.py"))
COHORT=runpy.run_path(str(ROOT/"scripts/evidence-cohorts.py"))
IDENT=runpy.run_path(str(ROOT/"scripts/coverage-identity.py"))
READ=REG["read"]

def require(condition,reason):
    if not condition:
        raise ValueError(reason)

def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def write(path,doc):
    path.write_bytes((json.dumps(doc,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode("utf-8"))

def read_doc(path):
    require(0<path.stat().st_size<=4*1024*1024,"empty or oversized child evidence")
    return READ(path)

def child(argv, timeout=120):
    try:
        proc=subprocess.run(argv,cwd=ROOT,capture_output=True,timeout=timeout)
        require(0<len(proc.stdout)<=4*1024*1024,"empty or oversized child output")
        proc.stdout.decode("utf-8","strict")
        return proc
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise ValueError(type(exc).__name__) from exc

def cases(path):
    obj=READ(ROOT/path)
    return obj["cases"] if isinstance(obj,dict) else obj

def rows_for(fixt,harness,lang,include_regressions=False):
    rows=[]
    for c in cases(fixt):
        if not include_regressions and c["id"] in PY_OVERLAP:continue
        rec=COHORT["row"](ROOT,c["id"],lang,c["provider"],c["operation"],c["scope"],c["sourceProperty"],
                         c["callerPolicy"],c["expected"],c["capability"],fixt,harness)
        if c.get("duplicateOf"):
            rec.update(duplicateOf=c["duplicateOf"],reason=c["duplicateReason"])
        rows.append(rec)
    return rows

def output_row(row,status,missed=None,extra=None,reason=None):
    return COHORT["measured"](row,status,missed,extra,reason)

def nonresults(entries,state,reason):
    return [output_row(r,state,reason=reason) for r in entries if r["id"]!="EVD-N06"]

def collect(entries, rows, exit_code, *, skip_exit=1, scope=None):
    expected={r["id"]:r for r in entries}
    require(type(rows) is list and len(rows)==len(expected),"wrong cohort result count")
    results={}
    for got in rows:
        keys={"id","status","missed","unexpectedDefinite"}
        if scope in {"node-old","node-new"}:keys.add("language")
        if scope in {"python","node-new"}:keys.update(("fixtureSha256","harnessSha256"))
        if scope=="mixed":keys.update(("checks","reason"))
        require(type(got) is dict and keys<=got.keys()<=keys|{"reason"},"unexpected or missing child row fields")
        key=got["id"]
        require(key in expected and key not in results,"unknown or duplicate child ID")
        meta=expected[key]
        require(got.get("language",meta["language"])==meta["language"],"wrong child language")
        status=got["status"]
        require(status in REG["STATUS"],"unknown child status")
        if got.get("fixtureSha256",meta["fixture"]["sha256"])!=meta["fixture"]["sha256"] or got.get(
                "harnessSha256",meta["harness"]["sha256"])!=meta["harness"]["sha256"]:
            raise ValueError("stale child row")
        if scope=="mixed":
            checks=got["checks"]
            require(type(checks) is dict and set(checks)=={"projection","inventory","restricted","web"},
                    "missing or unknown mixed consumer checks")
            require(set(checks.values()) <= {"pass","fail","skipped","unusable","not-applicable","not-run"},
                    "unknown mixed consumer check result")
            if status=="pass":
                require(all(checks[k]=="pass" for k in ("projection","inventory","restricted"))
                        and checks["web"]==("pass" if key in {"EMX04","EMX06","EMX08"} else "not-applicable"),
                        "whole mixed pass does not cover all required consumers")
        missed,extra=got["missed"],got["unexpectedDefinite"]
        if status in {"fail","pass"}:
            require(all(type(x) is int and 0<=x<=1000000 for x in (missed,extra))
                    and (status!="pass" or (missed,extra)==(0,0)),"contradictory child totals")
        else:
            require((missed,extra)==(None,None),"unmeasured child claims counts")
        reason=None if status=="pass" else got.get("reason") or "native assertions did not pass"
        result=output_row(meta,status,missed,extra,reason)
        results[key]=result
    states={r["status"] for r in results.values()}
    required=0 if states=={"pass"} else skip_exit if states & {"skipped","unusable"} else 1
    require(type(exit_code) is int and exit_code==required,"child exit disagrees with per-case outcomes")
    return list(results.values())

LEGACY_RETIRED="EVD-N06"
LEGACY_REPLACEMENT="COV-K01"
LEGACY_IDS=tuple(f"EVD-N{i:02}" for i in range(1,27))
LEGACY_CONTROL_IDS=LEGACY_IDS[12:]

def legacy_node_entries(entries):
    # Transport identity only. These controls are not registry scenarios.
    ids=[c["id"] for c in cases(OLD_NODE)]
    registered={r["id"] for r in entries}
    require(len(ids)==26 and set(ids)==set(LEGACY_IDS) and len(entries)==12 and
            registered==set(LEGACY_IDS[:12]),"bad legacy Node membership")
    fixture=COHORT["identity"](ROOT,OLD_NODE)
    harness=COHORT["identity"](ROOT,OLD_NODE_TEST)
    return entries+[{"id":key,"language":"node","fixture":fixture,"harness":harness} for key in LEGACY_CONTROL_IDS]

def collect_legacy_node(entries,rows,exit_code):
    measured=collect(legacy_node_entries(entries),rows,exit_code,scope="node-old")
    by_id={r["id"]:r for r in measured}
    old=by_id[LEGACY_RETIRED]
    controls=[by_id[k] for k in LEGACY_CONTROL_IDS]
    current=[by_id[k] for k in LEGACY_IDS[:12] if k!=LEGACY_RETIRED]
    reason=None
    if old["status"]!="fail" or (old["missed"],old["unexpectedDefinite"])!=(1,0):
        reason="retired KDF observation changed; investigate before granting any known-conflict exception"
    elif any(r["status"]!="pass" for r in controls):
        reason="mandatory legacy Node auxiliary control failed"
    elif any(r["status"]!="pass" for r in current):
        reason="a second legacy Node failure is not an historical exception"
    return current,controls,old,reason

def legacy_summary(entries, runtime, revision, run_sha, process_exit, *, current=None, verdict=None):
    missing=verdict is None and process_exit is None and current=="unavailable"
    bank={r["id"]:r for r in legacy_node_entries(entries)}
    plan={f["id"]:f["description"] for f in cases(OLD_NODE)}
    reason=None
    if verdict is not None:
        _,rows,retired,reason=verdict
        state="fail" if reason else "known-historical-disagreement"
    else:
        state="skipped" if missing else "unusable"
        reason="native Node/tsx/TypeScript unavailable" if missing else "invalid legacy runner evidence"
        rows=[output_row(bank[k],state,reason=reason) for k in LEGACY_CONTROL_IDS]
        retired=None
    controls=[{**x,"testIdentity":plan[x["id"]]} for x in rows]
    out={"version":1,"revision":revision,"runSha256":run_sha,"provenance":"native-legacy-node-regression-only",
         "runtime":runtime,"processExit":process_exit,"state":state,"reason":reason,
         "registeredCount":11,"controls":controls,
         "retired":{"id":LEGACY_RETIRED,"replacement":LEGACY_REPLACEMENT,"historicalStatus":"fail",
                    "observation":retired}}
    return {**out,"sha256":IDENT["sha_bytes"](IDENT["canonical"](out))}

def package_version(package):
    try:
        value=READ(ROOT/"node_modules"/package/"package.json")["version"]
        return value if REG["line"](value) else None
    except (OSError,KeyError,TypeError,ValueError):
        return None

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir",required=True,type=Path,help="fresh directory outside scanner tree")
    p.add_argument("--baseline-patch",type=Path)
    p.add_argument("--baseline-manifest",type=Path)
    p.add_argument("--delta-patch",type=Path)
    p.add_argument("--delivery-manifest",type=Path,help="target hashes and exact patch digests")
    a=p.parse_args()
    artifact_args=(a.baseline_patch,a.baseline_manifest,a.delta_patch,a.delivery_manifest)
    if any(artifact_args) and not all(artifact_args):
        p.error("supply all four artifact identity inputs together")
    out=a.output_dir.resolve()
    if out.is_relative_to(ROOT) or out.exists():
        p.error("choose a fresh directory outside scanner tree")
    try:
        tree=IDENT["scoped_tree"](ROOT)
        artifacts=IDENT["bound_artifacts"](ROOT,*artifact_args,READ) if all(artifact_args) else None
        node=shutil.which("node")
        version=subprocess.run([node,"--version"],check=True,capture_output=True,timeout=10).stdout.decode().strip().removeprefix("v") if node else None
        packages={name:package_version(name) for name in PACKAGE_NAMES}
        native_node=bool(node and packages["typescript"] and packages["tsx"] and (ROOT/TSX).is_file())
        py_ver=platform.python_version()
        command=lambda script,*args:[*PY_ARGS,script,*args]
        plans={
            "legacy-python":{"argv":command("scripts/evidence-cohorts.py","<internal>"),"engine":"CPython","version":py_ver,"platform":OS},
            "python-existing":{"argv":command(PY_TEST,"--fixture",OLD_PY,"--output","<external>"),"engine":"CPython","version":py_ver,"platform":OS},
            "python-coverage":{"argv":command(PY_TEST,"--fixture",NEW_PY,"--output","<external>"),"engine":"CPython","version":py_ver,"platform":OS},
            "node-existing":{"argv":[TSX,OLD_NODE_TEST],"engine":"TypeScript","version":str(packages["typescript"]),"node":version,"platform":OS,"nativeAvailable":native_node},
            "node-coverage":{"argv":[TSX,NEW_NODE_TEST],"engine":"TypeScript","version":str(packages["typescript"]),"node":version,"platform":OS,"nativeAvailable":native_node},
            "mixed":{"argv":command(MIXED_TEST,"--output","<external>"),"engine":"whole-mixed-consumer","version":py_ver,"platform":OS,
                     "node":version,"packages":packages},
        }
        execution=IDENT["request"](tree,plans,artifacts)
        revision=artifacts["deltaSha256"] if artifacts else tree["contentSha256"]
        out.mkdir()
        registries=[]
        receipts=[]
        retired=[]
        controls=[]
        legacy_detail=None

        def record(name,entries,results,child_exit=None,checks=None):
            registries.append({"version":1,"scenarios":entries})
            run=plans[name]
            runtime={"engine":run["engine"],"version":run["version"] if run["version"]!="None" else "unavailable","platform":OS}
            if run.get("node"):
                runtime["version"]+=" / Node "+run["node"]
            envelope=dict(version=1,revision=revision,lane="native",runtime=runtime,results=sorted(results,key=lambda item:item["id"]))
            receipts.append({"cohort":name,"runSha256":execution["runSha256"],"processExit":child_exit,
                             "evidence":envelope,"evidenceSha256":IDENT["sha_bytes"](IDENT["canonical"](envelope)),
                             **({"checks":checks} if checks else {})})

        legacy_meta,legacy_rows=COHORT["legacy"](ROOT)
        record("legacy-python",legacy_meta,legacy_rows)
        old_meta=COHORT["py_metadata"](ROOT)
        new_meta=rows_for(NEW_PY,PY_TEST,"python",include_regressions=True)
        old_node=READ(ROOT/"scripts/fixtures/evidence-node-registry.json")["scenarios"]
        new_node=rows_for(NEW_NODE,NEW_NODE_TEST,"node")
        mixed=READ(ROOT/"scripts/fixtures/evidence-mixed-registry.json")["scenarios"]
        for name,fixture,entries in (("python-existing",OLD_PY,old_meta),("python-coverage",NEW_PY,new_meta)):
            raw_path=out/(name+".json")
            proc=child([sys.executable,*PY_ARGS,PY_TEST,"--fixture",fixture,"--output",str(raw_path)])
            data=read_doc(raw_path)
            require(set(data)=={"fidelity","runtime","workerSha256","results"} and
                    data["fidelity"]=="native-cpython-ast" and data["runtime"]==py_ver and
                    data["workerSha256"]==digest(ROOT/"src/lib/python-flow.py"),"stale Python worker receipt")
            for r in data["results"]:
                require(r.get("fixtureSha256")==digest(ROOT/fixture) and r.get("harnessSha256")==digest(ROOT/PY_TEST),
                        "missing or stale Python identities")
            measured=collect(entries,data["results"],proc.returncode,scope="python")
            controls.extend({**x,"exclusion":PY_OVERLAP[x["id"]]} for x in measured if x["id"] in PY_OVERLAP)
            record(name,[x for x in entries if x["id"] not in PY_OVERLAP],
                   [x for x in measured if x["id"] not in PY_OVERLAP],proc.returncode)

        for name,fixture,script,entries in (("node-existing",OLD_NODE,OLD_NODE_TEST,old_node),
                                            ("node-coverage",NEW_NODE,NEW_NODE_TEST,new_node)):
            chosen=[r for r in entries if r["id"]!="EVD-N06"]
            proc=None
            verdict=None
            try:
                if not native_node:
                    results=nonresults(chosen,"skipped","native Node/tsx/TypeScript unavailable")
                else:
                    proc=child([node,TSX,script])
                    raw_path=out/(name+".json")
                    raw_path.write_bytes(proc.stdout)
                    data=read_doc(raw_path)
                    # Node tools may include assertion labels, not source text.
                    expected_runtime={"node":version,"typescript":packages["typescript"]}
                    if name=="node-coverage":expected_runtime["platform"]=dict(windows="win32",linux="linux",darwin="darwin").get(sys.platform,sys.platform)
                    require(data["runtime"]==expected_runtime,"Node runtime mismatch")
                    required={"runtime","cases"}
                    if name=="node-coverage":required|={"version","fixtureSha256","harnessSha256"}
                    require(data.keys()==required,"wrong Node child envelope")
                    if name=="node-coverage":
                        require(data.get("version")==1 and data.get("fixtureSha256")==digest(ROOT/fixture) and data.get("harnessSha256")==digest(ROOT/script),
                                "missing or stale Node coverage identities")
                    if name=="node-existing":
                        verdict=collect_legacy_node(entries,data["cases"],proc.returncode)
                        results=verdict[0]
                        retired.append(verdict[2])
                    else:
                        results=collect(entries,data["cases"],proc.returncode,scope="node-new")
            except (ValueError,KeyError,TypeError,OSError,AttributeError):
                results=nonresults(chosen,"unusable","Node child emitted invalid, stale, inconsistent or missing evidence")
            record(name,chosen,results,proc.returncode if proc else None)
            if name=="node-existing":
                legacy_detail=legacy_summary(entries,receipts[-1]["evidence"]["runtime"],revision,execution["runSha256"],
                                             proc.returncode if proc else None,current="unavailable" if not native_node else None,
                                             verdict=verdict)

        proc=None
        checks=None
        try:
            raw_path=out/"mixed.json"
            proc=child([sys.executable,*PY_ARGS,MIXED_TEST,"--output",str(raw_path)],timeout=300)
            data=read_doc(raw_path)
            require(set(data)=={"version","scope","fixtureSha256","harnessSha256","runtime","results"} and
                    data["runtime"].get("engine")=="node+cpython+installed-consumers" and
                    data["runtime"].get("platform")==sys.platform and data["runtime"].get("version","").endswith("; Python "+py_ver) and
                    data["version"]==1 and data["scope"]=="whole-mixed-consumer" and
                    data["fixtureSha256"]==digest(ROOT/MIXED_FIXTURE) and data["harnessSha256"]==digest(ROOT/MIXED_TEST),
                    "mixed child identity mismatch")
            results=collect(mixed,data["results"],proc.returncode,skip_exit=2,scope="mixed")
            checks={r["id"]:r["checks"] for r in data["results"]}
        except (ValueError,KeyError,TypeError,OSError,AttributeError):
            results=nonresults(mixed,"unusable","mixed child emitted invalid, stale, inconsistent or missing evidence")
        record("mixed",mixed,results,proc.returncode if proc else None,checks)

        require(IDENT["scoped_tree"](ROOT)==tree,"scoped inputs changed during execution")
        expanded,roots=REG["validate"](registries,ROOT)
        observed=REG["ingest"]([r["evidence"] for r in receipts],expanded,roots,revision)
        report=REG["report"](expanded,roots,observed,revision)
        totals=report["totals"]
        current_fail=bool(totals["failed"] or totals["unusable"] or any(x["status"]!="pass" for x in controls) or legacy_detail["state"] in {"fail","unusable"})
        exit_code=1 if current_fail else 2 if totals["skipped"] or totals["notMeasured"] else 0
        controls.sort(key=lambda item:item['id'])
        grouped=Counter((x["language"],REG["outcome_type"](expanded[x["id"]]),x["status"]) for x in report["cases"])
        report["byExpectedOutcome"]=[{"language":lang,"class":category,"status":state,"cases":n}
                                     for (lang,category,state),n in sorted(grouped.items())]
        report.update(execution=execution,postVerifiedContentSha256=tree["contentSha256"],
            receipts=[{k:v for k,v in r.items() if k!="evidence"} for r in receipts],
            superseded=[{"id":"EVD-N06","replacement":"COV-K01","observations":retired,
                         "reason":"historical oracle conflated explicit property with effective scrypt policy"}],
            additionalRegressionControls=controls,
            additionalRegressionControlsSha256=IDENT["sha_bytes"](IDENT["canonical"](
              {"runSha256":execution["runSha256"],"results":controls})),
            legacyNodeControls=legacy_detail,processExit=exit_code)
        REG["write_report"](report,expanded,out/"results.json",out/"scenarios.csv")
        print(json.dumps({"totals":totals,"execution":execution["runSha256"],"exit":exit_code},sort_keys=True))
        return exit_code
    except (ValueError,KeyError,TypeError,OSError,AttributeError,subprocess.SubprocessError) as exc:
        print("Unusable coverage evidence:",type(exc).__name__,str(exc),file=sys.stderr)
        return 1

if __name__=="__main__":
    raise SystemExit(main())

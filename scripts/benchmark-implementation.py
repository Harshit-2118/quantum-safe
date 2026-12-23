"""Paired cold baseline/candidate measurement on original inert development strings."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

HERE=Path(__file__).resolve().parent
PY=[sys.executable,"-I","-S","-B"]
LEVELS=(("small",16),("medium",48),("near-cap",128),("over-cap",129))


def corpus(count,flag=False):
    files={
        "platform/__init__.py":"",
        "platform/client.py":"import requests\ndef request(url, verify=True):\n    return requests.get(url, verify=verify)\n",
        "platform/config.py":'def build(trust=True):\n    return {"verify": trust}\n',
        "catalog.py":"from platform.client import request\nrequest(endpoint, %s)\n" % ("True" if flag else "False"),
        "diag.py":"import requests\nrequests.get(fallback, verify=True)\n",
    }
    options="{"+", ".join(f'"unused{k}": {k}' for k in range(20))+' , "verify_exp": True, "verify_signature": True}'
    for n in range(count-len(files)):
        p=f"route_{n:03}.py"
        if n%4==0:
            files[p]="from platform.client import request as get\nget(primary, True)\nget(backup, False)\n"
        elif n%4==1:
            files[p]="import jwt\noptions = "+options+"\n"
            files[p]+="jwt.decode(item,key,options=options)\noptions[\"verify_signature\"] = False\n"
            files[p]+="jwt.decode(item,key,options=options)\n"
        elif n%4==2:
            files[p]="# original unrelated fixture, not executed\nPLACEHOLDER = None\n"*3
        else:
            files[p]="import hashlib as h\nh.pbkdf2_hmac('sha256', pw, salt, 240000)\n"
    return dict(sorted(files.items()))


def encoded(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()


def worker(root,lane):
    if lane=="tls-v1":return [*PY,str(root/"src/lib/python-tls-flow.py"),"--batch-v1"]
    return [*PY,str(Path(__file__).resolve()),"--measure-worker",str(root/"src/lib/python-flow.py")]


def payload(lane,sources):
    if lane=="project-flow":return encoded(sources)
    return encoded(dict(version=1,project=True,inputs=[{"path":k,"source":v} for k,v in sources.items()]))


def sample(cmd,data,timeout=45):
    with tempfile.TemporaryFile() as stdin,tempfile.TemporaryFile() as stdout,tempfile.TemporaryFile() as stderr:
        stdin.write(data)
        stdin.seek(0)
        t=time.perf_counter()
        child=subprocess.Popen(cmd,stdin=stdin,stdout=stdout,stderr=stderr)
        timeout_state=threading.Event()
        def stop():
            if child.poll() is None:
                timeout_state.set()
                child.kill()
        guard=threading.Timer(timeout,stop)
        guard.start()
        rss=None
        try:
            if hasattr(os,"wait4"):
                _,status,rusage=os.wait4(child.pid,0)
                child.returncode=os.waitstatus_to_exitcode(status)
                rss=rusage.ru_maxrss
                if sys.platform=="darwin":rss/=1024
            else:
                child.wait(timeout=timeout+3)
        finally:
            guard.cancel()
        ms=round(1000*(time.perf_counter()-t),3)
        stdout.seek(0)
        out=stdout.read(16*1024*1024+1)
        stderr.seek(0)
        result={"wallMs":ms,"rssKiB":rss,"exit":child.returncode,"timeout":timeout_state.is_set(),"stderrEmpty":not stderr.read(1)}
        try:
            if child.returncode or result["timeout"] or not result["stderrEmpty"] or not 0<len(out)<=16*1024*1024:
                raise ValueError("unusable")
            data=json.loads(out)
            result["resultSha256"]=hashlib.sha256(encoded(data)).hexdigest()
            if "counts" in data:
                result.update(status=data["status"],files=data["counts"]["returned"],limited=data["counts"]["limited"],
                    observations=sum(len(x["result"]["observations"]) for x in data["results"]),reasons=data["reasons"])
                named=next((x for x in data["results"] if x["file"]=="platform/client.py"),None)
                result["catalogPolicies"]=sorted({s["value"] for row in (named or {"result":{"observations":[]}})["result"]["observations"]
                    if row.get("callerFile")=="catalog.py" for s in row["settings"] if s["name"]=="trust-chain"})
            else:
                result.update(data)
        except (ValueError,KeyError,TypeError):
            result["status"]="unusable"
        return result


def child_measure(path):
    # Trusted scanner implementation only. Fixture strings never imported/executed.
    project=runpy.run_path(str(path))["ProjectFlow"](json.load(sys.stdin))
    result=project.analyze()
    warning_counts=Counter(w for x in result["calls"] for w in x.get("jwt",{}).get("warnings",[]))
    summary={"status":"partial" if result["limitReached"] else "ok","files":result["modules"],
             "observations":len(result["calls"]),"issues":len(result["issues"]),
             "warningCounts":dict(sorted(warning_counts.items())),
             "contentHash":hashlib.sha256(encoded(result)).hexdigest()}
    print(json.dumps(summary,sort_keys=True))


def installed(root,node):
    return node and (root/"node_modules/tsx/dist/cli.mjs").is_file() and all(
        (root/"node_modules"/m/"package.json").is_file() for m in ("typescript","ajv"))


def installed_comparison(baseline,candidate,reps):
    node=shutil.which("node")
    if not all(installed(r,node) for r in (baseline,candidate)):
        return {"status":"skipped","reason":"native tsx/TypeScript/Ajv not available in both trees",
                "comparisonTiming":None,"exportTiming":None}
    mini=runpy.run_path(str(HERE/"test-implementation-mini-apps-cli.py"))
    with tempfile.TemporaryDirectory(prefix="qs-implementation-report-bench-") as scratch:
        root=Path(scratch); project=root/"project"; project.mkdir()
        tsx=candidate/"node_modules/tsx/dist/cli.mjs"
        before,after=(root/"before.json",root/"after.json")
        times={k:[] for k in ("scanBaseline","scanCandidate","compareExisting","compareAndExport")}
        for n in range(reps):
            for flag,target in ((False,before),(True,after)):
                mini["stage"](project,corpus(96,flag))
                for label,scanner in (("scanBaseline",baseline),("scanCandidate",candidate)):
                    raw,report,code,ms=mini["scan"](node,scanner/"node_modules/tsx/dist/cli.mjs",scanner,project,True)
                    times[label].append({"elapsedMs":ms,"exit":code,"observations":report["summary"]["totalFindings"]})
                    if label=="scanCandidate":target.write_bytes(raw)
            result,ms=mini["run_compare"](node,tsx,candidate,before,after,None)
            exported,ms_with_output=mini["run_compare"](node,tsx,candidate,before,after,root/f"new-{n}.json")
            if exported!=result:raise ValueError("quiet export differs from comparator stdout")
            times["compareExisting"].append({"elapsedMs":ms,"counts":result["counts"]})
            times["compareAndExport"].append({"elapsedMs":ms_with_output,"counts":result["counts"]})
        return {"status":"measured","fidelity":"actual CLI and validator; export includes comparison overhead; cold outputs",
                "baselineComparator":"not present","timings":times,
                "mediansMs":{k:statistics.median(x["elapsedMs"] for x in v) for k,v in times.items()}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--candidate",type=Path,default=HERE.parent)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--reps",type=int,default=3,choices=range(3,8))
    a=p.parse_args()
    roots=(a.baseline.resolve(),a.candidate.resolve())
    if any(a.output.resolve().is_relative_to(r) for r in roots):
        p.error("keep evidence external to both scanner trees")
    records=[]
    for lane in ("project-flow","tls-v1"):
        for label,count in LEVELS:
            wire=payload(lane,corpus(count))
            row={"lane":lane,"profile":label,"inputFiles":count,"inputsBytes":len(wire),
                 "inputSha256":hashlib.sha256(wire).hexdigest(),"samples":{"baseline":[],"candidate":[]}}
            for i in range(a.reps):
                ordering=list(zip(("baseline","candidate"),roots))
                if i%2:ordering.reverse()
                for role,root in ordering:
                    row["samples"][role].append(sample(worker(root,lane),wire))
            row["mediansMs"]={r:statistics.median(x["wallMs"] for x in v) for r,v in row["samples"].items()}
            row["deterministic"]={r:len({x.get("resultSha256") for x in v})==1 and v[0]["status"]!="unusable" for r,v in row["samples"].items()}
            records.append(row)
            print(lane,label,row["mediansMs"],flush=True)
    tls=worker(roots[1],"tls-v1")
    malformed=sample(tls,b"\xff")
    first,second=(payload("tls-v1",corpus(16,flag)) for flag in (False,True))
    with ThreadPoolExecutor(max_workers=2) as pool:
        a0,a1=(pool.submit(sample,tls,data) for data in (first,second))
        concurrent=[a0.result(),a1.result()]
    recovery=sample(tls,first)
    safe=malformed["status"]=="rejected" and malformed.get("reasons")==["invalid-json"] and [
        x.get("catalogPolicies") for x in concurrent]==[["disabled"],["enabled"]] and recovery.get("catalogPolicies")==["disabled"]
    bounded=all(row["deterministic"]["baseline"] and row["deterministic"]["candidate"] for row in records) and all(
        x["status"]=="rejected" and x["reasons"]==["input-count"] and x["observations"]==0
        for row in records if row["lane"]=="tls-v1" and row["profile"]=="over-cap" for v in row["samples"].values() for x in v)
    output={"version":1,"runtime":{"python":sys.version.split()[0],"os":platform.system(),"architecture":platform.machine()},
            "fidelity":"native cold child/OS wall clock; peak RSS per child on wait4; shared host timings",
            "baselineAndCandidateSameInputs":True,"repetitions":a.reps,"retries":0,"rows":records,
            "concurrencyAndRecovery":{"pass":safe,"badRequest":malformed,"simultaneous":concurrent,"recovery":recovery},
            "deterministicAndBounded":bounded,"comparator":installed_comparison(*roots,a.reps)}
    with a.output.open("x",encoding="utf8") as f:json.dump(output,f,sort_keys=True,indent=2);f.write("\n")
    return 0 if bounded and safe else 1


if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="--measure-worker":
        child_measure(Path(sys.argv[2]))
    else: raise SystemExit(main())

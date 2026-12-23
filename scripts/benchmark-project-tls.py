"""Offline paired local corpus benchmark; Linux wait4 peak per child."""
import argparse
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

def inert(files):
    package=[{"path":"qsbench/__init__.py","source":""},
             {"path":"qsbench/net.py","source":"import requests as r\ndef send(flag=True):\n    return r.get('https://example.invalid', verify=flag)\n"}]
    for i in range(files-2):
        flag=i%2==0
        package.append({"path":f"qsbench/input{i}.py","source":
            f"from .net import send\nsend({flag!r})\nimport requests as r\nr.get('https://example.invalid',verify=True)\n"})
    return package

def measure(cmd,cwd,stdin=None):
    with tempfile.TemporaryFile() as req,tempfile.TemporaryFile() as out,tempfile.TemporaryFile() as err:
        if stdin is not None: req.write(json.dumps(stdin).encode())
        req.seek(0)
        start=time.perf_counter()
        with subprocess.Popen(cmd,cwd=cwd,stdin=req,stdout=out,stderr=err) as child:
            pid,st,usage=os.wait4(child.pid,os.WNOHANG)
            while pid==0:
                if time.perf_counter()-start>40:
                    child.kill()
                    _,st,_=os.wait4(child.pid,0)
                    child.returncode=os.waitstatus_to_exitcode(st)
                    raise RuntimeError("Benchmark exceeded the worker time budget.")
                time.sleep(0.002)
                pid,st,usage=os.wait4(child.pid,os.WNOHANG)
            child.returncode=os.waitstatus_to_exitcode(st)
        elapsed=round((time.perf_counter()-start)*1000,3)
        if child.returncode not in (0,2): raise RuntimeError(f"Benchmark process exit {child.returncode}")
        out.seek(0);data=json.load(out)
        return data,{"wallMs":elapsed,"rssKiB":usage.ru_maxrss,"exit":child.returncode}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-root",type=Path,required=True)
    p.add_argument("--candidate-root",type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument("--pairs",type=int,default=3,choices=range(3,11),metavar="3..10")
    p.add_argument("--cli-command",help="JSON argv for a trusted existing local CLI runner, including scripts/cli.ts; limits this group to small corpus")
    args=p.parse_args()
    assert sys.platform.startswith("linux")
    roots={k:v.resolve() for k,v in [("baseline",args.baseline_root),("candidate",args.candidate_root)]}
    groups=[]
    with tempfile.TemporaryDirectory(prefix="qs-projecttls-bench-") as tmp:
        for size in (6,24,80):
            inputs=inert(size)
            tests=[("baseline-same-file","baseline",False),("candidate-same-file","candidate",False),("candidate-project","candidate",True)]
            samples={name:[] for name,_,_ in tests}
            for trial in range(args.pairs):
                for name,which,mode in (tests if trial%2==0 else tests[::-1]):
                    worker=roots[which]/"src/lib/python-tls-flow.py"
                    out,item=measure([sys.executable,"-I","-S","-B",str(worker),"--batch"],tmp,
                        {"inputs":inputs,"localModules":["qsbench"],**({"project":True} if mode else {})})
                    assert isinstance(out,list) and len(out)==size
                    rows=[row for group in out for row in group["result"]["observations"]]
                    samples[name].append({**item,"rows":len(rows),"crossFile":sum("callerFile" in row for row in rows),
                        "partialFiles":sum(group["limited"] for group in out)})
            groups.append({"files":size,"stage":"worker","samples":samples})
        if args.cli_command:
            command=json.loads(args.cli_command)
            assert isinstance(command,list) and command and all(isinstance(x,str) for x in command)
            inputs=inert(6)
            for src in inputs:
                f=Path(tmp)/"cli"/src["path"];f.parent.mkdir(parents=True,exist_ok=True);f.write_text(src["source"])
            tests=[("baseline-default","baseline",[]),("candidate-default","candidate",[]),
                   ("candidate-project","candidate",["--source-tls","--source-tls-project","--python-syntax",sys.executable])]
            samples={name:[] for name,_,_ in tests}
            for trial in range(args.pairs):
                for name,which,flags in (tests if trial%2==0 else tests[::-1]):
                    out,item=measure(command+[str(Path(tmp)/"cli"),"--format","json",*flags],roots[which])
                    assert out["summary"]["totalFilesScanned"]==6 and ("sourceTls" in out)==bool(flags)
                    section=out.get("sourceTls",{})
                    rows=section.get("observations",[])
                    samples[name].append({**item,"rows":len(rows),"crossFile":sum(bool(row.get("invocation",{}).get("input")) for row in rows),
                        "incomplete":out["summary"]["incomplete"]})
            groups.append({"files":6,"stage":"cli","samples":samples})
    for group in groups:
        group["medians"]={name:{k:statistics.median(row[k] for row in rows) for k in ("wallMs","rssKiB","rows","crossFile")}
                          for name,rows in group["samples"].items()}
    print(json.dumps({"platform":sys.platform,"python":sys.version.split()[0],"pairedTrials":args.pairs,
                      "rss":"Linux wait4 peak KiB; not sum across process tree","groups":groups},indent=2))
if __name__=="__main__":
    main()

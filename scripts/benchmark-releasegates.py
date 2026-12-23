"""Matched, serial, cold development benchmark. No fixture code is run."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import runpy
import statistics
import sys
import tempfile

HERE=Path(__file__).resolve().parent
WORKER=Path("src/lib/python-tls-flow.py")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-root",required=True,type=Path)
    p.add_argument("--reps",type=int,default=3,choices=range(3,11))
    p.add_argument("--cli-command",help="Explicit argv JSON for a trusted installed scanner CLI; measures on Linux only")
    a=p.parse_args()
    roots=[("baseline",a.baseline_root.resolve()),("candidate",HERE.parent)]
    helpers=runpy.run_path(str(HERE/"benchmark-tls-reliability.py"))
    projects=helpers["projects"]
    worker_run=helpers["measure"]
    cli_run=runpy.run_path(str(HERE/"benchmark-project-tls.py"))["measure"]
    command=json.loads(a.cli_command) if a.cli_command else None
    if command is not None and (not sys.platform.startswith("linux") or not isinstance(command,list)
                                or not command or not all(isinstance(x,str) for x in command)):
        p.error("CLI analysis requires Linux and a nonempty trusted argv list")
    sparse=[{"path":f"unit{i:03}/entry.py","source":"# No TLS\n"} for i in range(69)]
    sparse.append({"path":"isolated.py","source":"import ssl\nssl.create_default_context()\n"})
    chain=[{"path":"main.py","source":"from a00 import configured\nconfigured(False)\n"}]
    chain += [{"path":f"a{i:02}.py","source":f"from a{i+1:02} import configured\n"} for i in range(16)]
    chain += [{"path":"a16.py","source":"import requests\ndef configured(flag):\n requests.get(url,verify=flag)\n"},
              {"path":"direct.py","source":"import ssl\nssl.create_default_context()\n"}]
    fixtures=(("small",projects(18)),("at-limit",projects(128)),("over-limit",projects(129)),
              ("deep-chain",chain),("sparse-disconnected",sparse))
    results=[]
    for key,inputs in fixtures:
        encoded=json.dumps({"version":1,"project":True,"localModules":[],"inputs":inputs},sort_keys=True,separators=(",",":")).encode()
        worker={k:[] for k,_ in roots}
        cli={k:[] for k,_ in roots} if command and key in ("small","at-limit","over-limit") else None
        with tempfile.TemporaryDirectory(prefix="qs-releasegate-perf-") as temp:
            if cli is not None:
                for f in inputs:
                    output=Path(temp)/f["path"]
                    output.parent.mkdir(exist_ok=True,parents=True)
                    output.write_text(f["source"],encoding="utf-8")
            for rep in range(a.reps):
                for name,root in (roots if rep%2==0 else roots[::-1]):
                    worker[name].append(worker_run(sys.executable,root/WORKER,"--batch-v1",encoded))
                    if cli is not None:
                        report, timing=cli_run(command+[temp,"--format","json","--source-tls","--source-tls-project",
                                                       "--python-syntax",sys.executable],root)
                        tls=report["sourceTls"]
                        cli[name].append({**timing,"partial":report["summary"]["incomplete"],
                           "observations":len(tls["observations"]),"crossFile":sum(bool(row.get("invocation",{}).get("input")) for row in tls["observations"])})
        def summarize(collection,time,rss):
            if collection is None:return None
            return {lane:{"samples":runs,"medianMs":statistics.median(row[time] for row in runs),
                          "medianRssKiB":statistics.median(x[rss] for x in runs if x[rss] is not None)
                              if any(x[rss] is not None for x in runs) else None} for lane,runs in collection.items()}
        results.append({"id":key,"files":len(inputs),"wireBytes":len(encoded),"fixtureSha256":hashlib.sha256(encoded).hexdigest(),
                        "worker":summarize(worker,"elapsedMs","peakRssKiB"),"cli":summarize(cli,"wallMs","rssKiB")})
    print(json.dumps({"runtime":{"platform":platform.system()+" "+platform.machine(),"python":sys.version.split()[0]},
      "reps":a.reps,"memory":"Linux wait4 per timed child, not aggregate across process tree; unavailable where unsupported",
      "cliFidelity":"Command-selected; installed stack or explicitly disclosed adapter.",
      "workerHashes":{name:hashlib.sha256((tree/WORKER).read_bytes()).hexdigest() for name,tree in roots},
      "corpora":results},indent=2,sort_keys=True))
if __name__=="__main__":
    main()

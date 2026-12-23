"""Same runtime, sources, and flags on clean baseline and candidate CLI copies."""
import argparse
import json
from pathlib import Path
import statistics
import sys
import tempfile
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader

HERE=Path(__file__).resolve().parent
def scanner_tool(name):
    loader=SourceFileLoader(name,str(HERE/(name+".py")))
    module=module_from_spec(spec_from_loader(name,loader))
    loader.exec_module(module)  # Scanner-owned benchmark helpers, never the inputs.
    return module

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-root",type=Path,required=True)
    p.add_argument("--cli-command",default='["node","node_modules/tsx/dist/cli.mjs","scripts/cli.ts"]')
    p.add_argument("--pairs",type=int,default=3,choices=range(3,11))
    p.add_argument("--extended",action="store_true")
    a=p.parse_args()
    command=json.loads(a.cli_command)
    assert isinstance(command,list) and command and all(isinstance(x,str) for x in command)
    projects=scanner_tool("benchmark-tls-reliability").projects
    measure=scanner_tool("benchmark-project-tls").measure
    results={}
    for n in ((18,128,129) if a.extended else (18,)):
        with tempfile.TemporaryDirectory(prefix="qs-local-cli-perf-") as tmp:
            for item in projects(n):
                dest=Path(tmp)/item["path"]
                dest.parent.mkdir(parents=True,exist_ok=True)
                dest.write_text(item["source"],encoding="utf-8")
            args=[tmp,"--format","json","--source-tls","--source-tls-project","--python-syntax",sys.executable]
            roots=[("baseline",a.baseline_root.resolve()),("candidate",HERE.parent)]
            samples={k:[] for k,_ in roots}
            for i in range(a.pairs):
                for name,root in (roots if i%2==0 else roots[::-1]):
                    report,timing=measure(command+args,root)
                    tls=report["sourceTls"]
                    samples[name].append({**timing,"files":report["summary"]["totalFilesScanned"],
                       "observations":len(tls["observations"]),"crossFile":sum(bool(row.get("invocation",{}).get("input")) for row in tls["observations"]),
                       "partial":report["summary"]["incomplete"],"admission":tls.get("admission")})
            results[n]={"samples":samples,"medians":{k:{key:statistics.median(r[key] for r in rows)
                for key in ("wallMs","rssKiB","files","observations","crossFile")} for k,rows in samples.items()}}
    print(json.dumps({"platform":sys.platform,"python":sys.version.split()[0],"pairs":a.pairs,
       "rss":"Linux wait4 peak KiB for child, not a sum across process tree",
       "fidelity":"Command-selected; dependency adapters are not native installed-stack evidence.","groups":results},indent=2))
if __name__=="__main__":
    main()

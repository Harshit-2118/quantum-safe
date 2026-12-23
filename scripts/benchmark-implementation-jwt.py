"""Serial paired cold measurement of native CPython static inventory; no source execution."""
import argparse
import ast
import json
from pathlib import Path
import platform
import runpy
import statistics
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]
WORKER="src/lib/python-flow.py"
SIZES=(8,64,128,160)
TEMPLATE='''import jwt as tokenlib
settings = {"verify_exp": False, "verify_aud": True}
'''
CALL='tokenlib.decode(token, key, algorithms=["RS256"], **{"options": settings, "audience": audience})\n'

def sample(worker,size):
    analyze=runpy.run_path(str(worker))["analyze_flow"]
    dense=TEMPLATE+''.join(CALL+f'settings["verify_exp"]={i%2==0}\n' for i in range(12))
    observations=resolved=partial=0
    before=time.perf_counter()
    for i in range(size):
        source=dense if i%4==0 else "# inert unrelated text\n"
        data=analyze(ast.parse(source),source,f"unit{i:03}.py")
        partial+=bool(data["limitReached"])
        observations+=len(data["calls"])
        resolved+=sum(c.get("jwt",{}).get("claimChecks",{}).get("exp") in ("enabled","disabled") for c in data["calls"])
    rss=None
    if sys.platform=="linux":
        import resource
        rss=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(parseMs=round((time.perf_counter()-before)*1000,3),rssKiB=rss,
                observations=observations,resolvedExpiration=resolved,partial=partial)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-root",type=Path)
    p.add_argument("--sample",type=int,choices=SIZES)
    p.add_argument("--worker",type=Path)
    a=p.parse_args()
    if a.sample and a.worker:
        print(json.dumps(sample(a.worker,a.sample),sort_keys=True))
        return 0
    if not a.baseline_root:
        p.error("supply --baseline-root")
    trees={"baseline":a.baseline_root.resolve(),"candidate":ROOT}
    output=[]
    for size in SIZES:
        timings={name:[] for name in trees}
        for rep in range(3):
            for name in (trees if rep%2==0 else reversed(trees)):
                cmd=[sys.executable,"-I","-S","-B",str(Path(__file__).resolve()),"--sample",str(size),
                     "--worker",str(trees[name]/WORKER)]
                start=time.perf_counter()
                raw=subprocess.run(cmd,check=True,timeout=45,capture_output=True)
                result=json.loads(raw.stdout.decode("utf8","strict"))
                timings[name].append({**result,"coldMs":round((time.perf_counter()-start)*1000,3)})
        output.append(dict(files=size,denseFiles=size//4,attempts=timings,
            medianColdMs={k:statistics.median(row["coldMs"] for row in v) for k,v in timings.items()},
            medianAnalysisMs={k:statistics.median(row["parseMs"] for row in v) for k,v in timings.items()}))
    print(json.dumps({"runtime":{"python":platform.python_version(),"platform":platform.system()},
                      "density":"12 JWT calls per dense file and 75 percent unrelated files",
                      "scope":"per-file static scanner, not project admission/budget; separate TLS worker exercises boundary",
                      "samples":output},sort_keys=True,indent=2))
    return 0

if __name__=="__main__":raise SystemExit(main())

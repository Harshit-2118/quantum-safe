"""Actual aggregate-only opt-in scans of all six approved real-source groups."""
from __future__ import annotations
import argparse
import os
from collections import defaultdict
from pathlib import Path
import runpy
import tempfile
import contextlib
import shutil

ROOT=Path(__file__).resolve().parents[1]
r=runpy.run_path(str(ROOT/"scripts/phase6-real-replay.py")); runner=r["runner"]; need=r["need"]
cmp=runpy.run_path(str(ROOT/"scripts/phase6-report-diff.py"))

@contextlib.contextmanager
def fixed_temp(parent,key):
    p=parent/key
    p.mkdir(mode=0o700)
    try:yield p
    finally:shutil.rmtree(p)

def capture(h,outer,root,tree,out,stage_base):
    root=root.resolve(strict=True); h=h.resolve(strict=True); outer=outer.resolve(strict=True)
    out=out.parent.resolve(strict=True)/out.name
    need(not out.exists() and not out.is_symlink() and all(not runner.within(out,p) for p in (root,h,outer,ROOT)),"external-fresh-output")
    before=r["outer_identity"](outer,root,tree)
    stage_base=Path(os.path.abspath(stage_base))
    need(all(not runner.within(stage_base,p) for p in (root,h,outer,ROOT)) and not stage_base.is_symlink(),"aggregate-external-stage")
    stage_base.mkdir(mode=0o700,exist_ok=True)
    need(stage_base.resolve(strict=True)==stage_base and stage_base.stat().st_mode&0o077==0,"aggregate-private-stage")
    manifest=r["provenance"].validate_manifest(h)
    groups=defaultdict(list)
    for row in manifest: groups[row["repo"]].append(row)
    with tempfile.TemporaryDirectory(prefix="phase6-aggregate-runtime-") as t:
        node,python,identity=runner.local_tools(root,root,Path(t))
    identity.update(runner.kit_identity(h,root))
    receipts=[]
    for repo,rows in sorted(groups.items()):
        for explicit in (False,True):
            key=runner.sha(runner.canonical([repo,explicit]))[:24]
            with fixed_temp(stage_base,key) as temp:
                stage=temp/"stage";stage.mkdir(mode=0o700)
                specs=r["scaled"]["specs_for"](rows,"project")
                for row in specs:
                    data=runner.safe_read(h,row["path"])
                    need(runner.sha(data)==row["sha256"] and len(data)==row["bytes"],"stale-input")
                    p=stage/row["stagePath"];p.parent.mkdir(parents=True,exist_ok=True)
                    with p.open("xb") as f:f.write(data)
                fixture=runner.stage_identity(specs,stage)
                argv=[str(node),*r["scaled"]["LOADER"],"scripts/cli.ts",str(stage),"--format","json","--scale-project","--scale-summary"]
                if explicit:argv+=["--python-syntax",str(python)]
                result=runner.run_bounded(argv,cwd=root,env=runner.safe_env(root,root,node,python,temp),timeout=120)
                need(not result["spawnFailed"] and not result["overflow"] and not result["timedOut"] and result["exit"] in (0,2) and result["streamComplete"],"aggregate-unavailable")
                x,volatile=cmp["normalize"](result["stdout"],"aggregate",schema_root=ROOT/"schemas")
                need(not volatile and fixture==runner.stage_identity(specs,stage),"aggregate-invalid")
                need(x["totals"]["withheld"]==(x["totals"]["read"] if x["privacyWithheld"] else 0),"aggregate-privacy-count")
                def strings(v):
                    if isinstance(v,str):yield v
                    elif isinstance(v,dict):
                        for child in v.values():yield from strings(child)
                    elif isinstance(v,list):
                        for child in v:yield from strings(child)
                need(set(strings(x))=={"scale-coverage","opt-in-bounded-static"},"aggregate-private-string")
                receipts.append({"id":repo+":"+("explicit" if explicit else "automatic"),"tree":tree,"fixture":fixture,"runtime":identity,
                    "manifestSha256":runner.sha(runner.canonical(manifest)),"sourceHashes":before,
                    "stageRootSha256":runner.sha(str(stage_base).encode()),
                    "argv":["node",*r["scaled"]["LOADER"],"scripts/cli.ts","<stage>","--format","json","--scale-project","--scale-summary"]+(["--python-syntax","<python>"] if explicit else []),
                    "exit":result["exit"],"stdoutSha256":runner.sha(result["stdout"]),"stderrSha256":runner.sha(result["stderr"]),
                    "payload":x,"semanticSha256":runner.sha(runner.canonical(x))})
    need(r["outer_identity"](outer,root,tree)==before,"source-change")
    r["write_rows"](out,receipts)
    print("aggregate",len(receipts),"accepted")
    return 0

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("handoff","outer","source","output","stage-root"):p.add_argument("--"+k,required=True,type=Path)
    p.add_argument("--tree",required=True)
    a=p.parse_args()
    return capture(a.handoff,a.outer,a.source,a.tree,a.output,a.stage_root)
if __name__=="__main__":raise SystemExit(main())

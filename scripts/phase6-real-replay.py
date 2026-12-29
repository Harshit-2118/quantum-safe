"""Fresh Phase 6 development replay, using unmodified Phase 3/4 staging/projection.

Run receipts and private raw JSON are kept outside scanner roots. Only digest and
taxonomy receipts, not raw artifacts, are appropriate for the review bundle.
"""
from __future__ import annotations
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import types
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import parity_runner as runner
import parity_matching as matching
import parity_provenance as provenance
# Filename contains a hyphen; import exact scanner-owned path, not target code.
scaled = runpy.run_path(str(ROOT / "scripts/scale-real-replay.py"))
BASE_TREE = "dcd41a3957378200b68c7c63195e0f26a5967a2ab7bd2c24e8fd29fd7fe056fd"
PINNED = ("scripts/parity_runner.py", "scripts/parity_matching.py",
          "scripts/parity_provenance.py", "scripts/scale-real-replay.py",
          "scripts/parity-crosswalk-v1.json", "scripts/test-phase1-writer-loader.mjs")
SOURCE_PATHS = tuple("src/lib/"+p for p in (
    "javascript-flow.ts", "javascript-project.ts", "javascript-project-resolver.ts",
    "javascript-project-graph.ts", "javascript-scale-project.ts", "javascript-aes-web.ts",
    "javascript-tls.ts", "recovery-javascript.mjs", "recovery-authority.mjs",
    "configproof-analyzer.mjs", "pq-node.ts", "pq-node-roots.ts", "python-flow.py",
    "python-source-context.ts", "recovery-python.py", "recovery-inventory.mjs",
    "project-scale-report.mjs"))+("scripts/cli.ts", "scripts/recovery-inventory.mjs")
def need(ok, name):
    if not ok: raise ValueError(name)
def write_private(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600), "wb") as f:
        f.write(data)
def write_rows(path, rows):
    write_private(path, b"".join(runner.canonical(r)+b"\n" for r in rows))
def rows(path):
    return [runner.unique_json(line) for line in path.read_bytes().splitlines() if line]
def read_obj(path):
    return runner.unique_json(path.read_bytes())
def sha_path(path):
    return runner.sha(path.read_bytes())
def outer_identity(outer, source, tree):
    # Do not touch any content outside the explicit handoff and scanner scope.
    cp=subprocess.run([sys.executable,"-I","-B",str(outer/"tools/accuracy.py"),"tree",str(source)],
        cwd=outer, stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120)
    need(cp.returncode==0 and cp.stdout.decode("ascii").strip()==tree,"source-tree")
    base=read_obj(outer/"base.json")["files"]
    for p in PINNED:
        need(sha_path(source/p)==base[p]==sha_path(ROOT/p),"runner-pin-"+p)
    return {p:sha_path(source/p) for p in SOURCE_PATHS}
def staged_jobs(manifest, sample):
    grouped=defaultdict(list)
    for r in manifest: grouped[r["repo"]].append(r)
    jobs=[]
    for cmd in runner.COMMANDS:
        for mode in runner.MODES:
            for group in ([v] for v in manifest) if mode=="isolated" else (grouped[k] for k in sorted(grouped)):
                jobs.append((False,cmd,mode,group))
    for cmd in scaled["SCALE_COMMANDS"]:
        for mode in runner.MODES:
            for group in ([v] for v in manifest) if mode=="isolated" else (grouped[k] for k in sorted(grouped)):
                jobs.append((True,cmd,mode,group))
    # Predeclared repeat slice: every project group for both full Python-capable
    # lanes and explicit scale; plus one isolated source per repo per lane.
    if sample:
        representatives={next(r["id"] for r in manifest if r["repo"]==repo) for repo in grouped}
        jobs=[j for j in jobs if j[2]=="project" or j[3][0]["id"] in representatives]
    return jobs
def path_key(job):
    scale,cmd,mode,group=job
    return ("scale" if scale else "ordinary")+"--"+cmd+"--"+mode+"--"+(group[0]["id"] if mode=="isolated" else runner.sha(group[0]["repo"].encode())[:16])
def run_capture(args):
    h=args.handoff.resolve(strict=True)
    outer=args.outer.resolve(strict=True)
    src=args.source.resolve(strict=True)
    out=args.output.parent.resolve(strict=True)/args.output.name
    need(not out.exists() and not out.is_symlink() and all(not runner.within(out,p) for p in (h,outer,src,ROOT)),"fresh-external-output")
    before=outer_identity(outer,src,args.tree)
    stage_base=None
    if args.stage_root is not None:
        stage_base=Path(os.path.abspath(args.stage_root))
        need(not stage_base.is_symlink() and all(not runner.within(stage_base,p) for p in (h,outer,src,ROOT)),
             "external-stage-root")
        stage_base.mkdir(mode=0o700,exist_ok=True)
        need(stage_base.resolve(strict=True)==stage_base and stage_base.stat().st_mode&0o077==0,
             "private-real-stage-root")
    manifest=provenance.validate_manifest(h)
    need(len(manifest)==31 and len({r["repo"] for r in manifest})==6,"manifest-count")
    manifest_sha=runner.sha(runner.canonical(manifest))
    with tempfile.TemporaryDirectory(prefix="phase6-runtime-") as t:
        node,python,identity=runner.local_tools(src,src,Path(t))
    kit=runner.kit_identity(h,src)
    need(all(identity[k]==kit[k] for k in ("typescript","ajv")),"kit-mismatch")
    identity.update(kit)
    jobs=staged_jobs(manifest,args.sample)
    commands=[path_key(j) for j in jobs]
    cache_id=runner.sha(runner.canonical({"sourceTree":args.tree,"fixtureDigest":manifest_sha,
                    "runtime":identity,"sourcePathRole":src.name,"runnerHashes":{p:sha_path(ROOT/p) for p in PINNED},
                    "workingRootRole":"external-private-unique","stageRootSha256":runner.sha(str(stage_base).encode()) if stage_base else None,"sourceRootSha256":runner.sha(str(src).encode()),"commandKeys":commands,"timeout":args.timeout,
                    "sanitizedEnvironment":"parity-runner-safe-env-v1","platform":platform.platform()}))
    out.mkdir(mode=0o700); (out/"private").mkdir(mode=0o700)
    local=threading.local()
    actual=runner.run_bounded
    real_temp=runner.tempfile
    scale_temp=scaled["run_scaled"].__globals__["tempfile"]
    class StableTemporary:
        """Exclusive per-command scratch directory; same name only on later runs."""
        def __init__(self,*,prefix):
            need(stage_base is not None and prefix in ("qs-parity-stage-","qs-scale-stage-") and getattr(local,"key",None), "stable-stage-request")
            self.path=stage_base/local.key
        def __enter__(self):
            # No existing directory is reused or deleted. On failure inspect
            # and use a new run ID; do not silently adopt unknown stale files.
            self.path.mkdir(mode=0o700)
            return str(self.path)
        def __exit__(self,*exc):
            shutil.rmtree(self.path)
    if stage_base is not None:
        proxy=types.SimpleNamespace(TemporaryDirectory=StableTemporary)
        runner.tempfile=proxy
        scaled["run_scaled"].__globals__["tempfile"]=proxy
    def capture(argv, **kwargs):
        if getattr(local,"key",None):
            need(kwargs["cwd"]==src and kwargs["env"]["QS_PHASE1_RUNTIME"]==str(src) and kwargs["env"]["QS_PHASE1_SOURCE_ROOT"]==str(src),"actual-roots")
            # Verify exact selected path externally at invocation boundaries.
            local.pre={p:sha_path(src/p) for p in SOURCE_PATHS}
            need(local.pre==before,"changed-worker-source")
        raw=actual(argv,**kwargs)
        if getattr(local,"key",None):
            local.raw=raw
            if stage_base is not None and raw["exit"] in (0,2) and "scripts/cli.ts" in argv:
                doc=runner.unique_json(raw["stdout"])
                expected=runner.sha(str(stage_base/local.key/"stage").encode())
                # projectIdentity is review-significant. Never label it volatile.
                need(doc["provenance"]["projectIdentity"]==expected,"root-identity-mismatch")
                local.project_identity=expected
        return raw
    runner.run_bounded=capture
    def one(job):
        scale,cmd,mode,group=job
        local.key=path_key(job);local.raw=None;local.project_identity=None
        kw=dict(source_root=src,node=node,python=python,identity=identity,manifest_sha=manifest_sha,tree=args.tree,timeout=args.timeout)
        if scale: result=scaled["run_scaled"](h,group,cmd,mode,**kw)
        else: result=runner.run_one(h,group,cmd,mode,runtime_root=src,**kw)
        need(local.raw is not None,"uncaptured")
        r=local.raw
        worker_after={p:sha_path(src/p) for p in SOURCE_PATHS}
        need(local.pre==worker_after==before,"worker-mutated")
        result["phase6Key"]=local.key
        result["actualSourceHashes"]=worker_after
        result["projectIdentityWitness"]=local.project_identity
        result["rawStdoutSha256"]=runner.sha(r["stdout"])
        result["rawStderrSha256"]=runner.sha(r["stderr"])
        need(result["rawStdoutSha256"]==result["stdoutSha256"] and result["rawStderrSha256"]==result["stderrSha256"],"raw-digest")
        write_private(out/"private"/(local.key+".json"),r["stdout"])
        local.raw=None;local.key=None
        return result
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            result=list(pool.map(one,jobs))
    finally:
        runner.run_bounded=actual
        runner.tempfile=real_temp
        scaled["run_scaled"].__globals__["tempfile"]=scale_temp
    ordinary=[r for r in result if not r.get("scaleEnabled")]
    opt=[r for r in result if r.get("scaleEnabled")]
    # Strip Phase6 additions for validators which deliberately enforce old schemas.
    added={"phase6Key","actualSourceHashes","rawStdoutSha256","rawStderrSha256","projectIdentityWitness"}
    pure=lambda rr:[{k:v for k,v in r.items() if k not in added} for r in rr]
    if not args.sample:
        runner.validate_receipts(h,pure(ordinary),tree=args.tree)
        scaled["validate_scaled"](pure(opt),manifest,tree=args.tree,identity=identity)
        analysis={"ordinary":matching.build_report(h,pure(ordinary)),"scale":scaled["summarize_scale"](h,pure(opt))}
        write_private(out/"analysis.json",runner.canonical(analysis))
    write_rows(out/"receipts.jsonl",result)
    need(outer_identity(outer,src,args.tree)==before,"source-tree-after")
    summary={"id":"phase6-capture","tree":args.tree,"cacheIdentity":cache_id,"manifestSha256":manifest_sha,
            "runtime":identity,"sourceHashes":before,"commands":commands,
            "stageRootSha256":runner.sha(str(stage_base).encode()) if stage_base else None,
            "sourceRootSha256":runner.sha(str(src).encode()),
            "ordinary":len(ordinary),"optIn":len(opt),"sample":args.sample,
            "exits":dict(Counter(str(r["exit"]) for r in result)),
            "failures":{r["phase6Key"]:r["failure"] for r in result if r["failure"]},
            "receiptSha256":sha_path(out/"receipts.jsonl")}
    write_private(out/"summary.json",runner.canonical(summary))
    print(json.dumps(summary|{"commands":len(commands)},sort_keys=True))
    if summary["failures"]: return 2
    return 0
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handoff",type=Path,required=True)
    p.add_argument("--outer",type=Path,required=True)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--tree",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--workers",type=int,default=2)
    p.add_argument("--timeout",type=float,default=120)
    p.add_argument("--sample",action="store_true")
    p.add_argument("--stage-root",type=Path,help="Private external stable parent; use identical parent for sequential compared runs")
    a=p.parse_args()
    need(1<=a.workers<=4 and 0<a.timeout<=600,"bounded-options")
    return run_capture(a)
if __name__=="__main__":raise SystemExit(main())

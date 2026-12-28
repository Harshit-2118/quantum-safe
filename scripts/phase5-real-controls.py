"""Presealed independent mixed fixture and external worker program witness.

Interpreter shim is diagnostic only. Actual comparison uses the unmodified
interpreter and scanners; the shim matches scanner-owned program bytes before
forwarding exactly unchanged bootstrap input to the real interpreter. No scanned
source is executed, imported, printed or copied into receipts.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
replay=runpy.run_path(str(ROOT/"scripts/phase5-real-replay.py"))
runner=replay["runner"]; need=replay["need"]
cmp=runpy.run_path(str(ROOT/"scripts/phase5-differential.py"))
SEAL="eb9f31134911d9ca4d6ea14b004cdff7dac0eef3842beb0ce1dd3f3deeb760f6"
CONTROL=ROOT/"tests/xxl/phase5-real-controls.json"
BOOTSTRAP='import io,json,sys\npayload=json.load(sys.stdin.buffer)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\nexec(compile(payload["program"], "<quantum-safe-worker>", "exec"))'
SPLIT_BOOT = 'import io,json,sys\npayload=json.load(sys.stdin.buffer)\nsys.stdin=io.StringIO(json.dumps(payload["request"]))\ncut=payload["program"].find("\\ndef analyze_flow(")\nif cut < 0:\n    exec(compile(payload["program"], "<quantum-safe-worker>", "exec"))\nelse:\n    exec(compile(payload["program"][:cut], "<quantum-safe-worker>", "exec"))\n    exec(compile("\\n"*payload["program"].count("\\n",0,cut)+payload["program"][cut:], "<quantum-safe-worker>", "exec"))'

def worker_boot(root):
    # Accept the two exact reviewed launchers. Do not infer a successful
    # bootstrap from a substring of arbitrary code.
    ts=(root/"src/lib/python-source-context.ts").read_text(encoding="utf-8")
    for program in (BOOTSTRAP, SPLIT_BOOT):
        if "const BOOTSTRAP = "+repr(program)+";" in ts.splitlines():
            return program
    raise ValueError("unrecognized scanner bootstrap")

SHIM=r'''
import hashlib,json,os,subprocess,sys
from pathlib import Path
cfg=json.loads(Path(__file__).with_suffix('.json').read_text())
args=sys.argv[1:]
# No target program path or target source appears in this allowlist.
if args==["--version"]:
    raise SystemExit(subprocess.call([cfg["python"], *args]))
data=sys.stdin.buffer.read(16*1024**2+1)
if len(data)>16*1024**2: raise SystemExit(2)
if args == ["-I","-S","-c",cfg["bootstrap"]]:
    request=json.loads(data)
    raw=Path(cfg["source"]+"/src/lib/python-flow.py").read_bytes()
    program=request["program"].encode("utf-8")
    match=program.startswith(raw+b"\n")
    suffix=program[len(raw)+1:] if match else b""
    family=("flow-project" if suffix.startswith(b"import json, sys\nprint(json.dumps(ProjectFlow") else
            "flow-index" if b"def " in suffix and suffix.startswith(b'"""') else
            "flow-batch" if b'items' in suffix and b'requestJson' in suffix else "flow-single")
    row={"worker":family,"match":match,"workerSha256":hashlib.sha256(raw).hexdigest(),
         "programSha256":hashlib.sha256(program).hexdigest(),"flags":["-I","-S","-c"]}
elif args==["-I","-S","-B",cfg["source"]+"/src/lib/recovery-python.py"]:
    raw=Path(args[3]).read_bytes()
    match=True
    row={"worker":"optional-recovery","match":True,"workerSha256":hashlib.sha256(raw).hexdigest(),
         "programSha256":hashlib.sha256(raw).hexdigest(),"flags":["-I","-S","-B"]}
else:
    match=False
    row={"worker":"not-admitted","match":False}
with open(cfg["log"],"a",encoding="utf-8") as f:
    f.write(json.dumps(row,sort_keys=True)+"\n")
if not match: raise SystemExit(41)
proc=subprocess.run([cfg["python"],*args],input=data,timeout=60)
raise SystemExit(proc.returncode)
'''

def stage(root, files):
    root.mkdir(mode=0o700)
    for rel,source in files.items():
        p=root/runner.safe_rel(rel)
        p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f:f.write(source.encode("utf8"))

def cases(root, expect_root, fixture, target, role):
    # expect_root independently supplied; intentionally wrong roots are tested
    # only with a changed flow hash (and kept out of normal equivalence runs).
    root=root.resolve(strict=True); expect_root=expect_root.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="phase5-controls-") as tmp:
        temp=Path(tmp); stage(target,fixture["files"])
        with tempfile.TemporaryDirectory(prefix="phase5-controls-runtime-") as t:
            node,python,identity=runner.local_tools(root,root,Path(t))
        shim=temp/"python-witness"
        cfg=shim.with_suffix(".json")
        log=temp/"external.jsonl"
        cfg.write_text(json.dumps({"python":str(python),"source":str(expect_root),
                     "bootstrap":worker_boot(root),"log":str(log)}))
        shim.write_text("#!"+str(python)+"\n"+SHIM)
        shim.chmod(0o700)
        env=runner.safe_env(root,root,node,python,temp)
        loader=[str(node),*replay["scaled"]["LOADER"],"scripts/cli.ts",str(target),"--format","json"]
        inventory=[str(node),"scripts/recovery-inventory.mjs","--root",str(target),"--mode","project",
                   "--file","entry.py","--file","decoy.py","--file","keep.js","--python"]
        taskcmd={
            "automatic":loader,
            "explicit":loader+["--python-syntax",str(python)],
            "scale":loader+["--scale-project","--python-syntax",str(python)],
            "aggregate":loader+["--scale-project","--scale-summary","--python-syntax",str(python)],
            "optional":inventory+[str(python)],
            "witness-explicit":loader+["--python-syntax",str(shim)],
            "witness-scale":loader+["--scale-project","--python-syntax",str(shim)],
            "witness-optional":inventory+[str(shim)]
        }
        if role=="wrong-root":
            taskcmd={"wrong-root":loader+["--python-syntax",str(shim)]}
        result={}; payloads={}
        for n,cmd in taskcmd.items():
            raw=runner.run_bounded(cmd,cwd=root,env=env,timeout=120)
            need(not raw["spawnFailed"] and not raw["overflow"] and not raw["timedOut"] and raw["exit"] in (0,2),"control-child")
            payload=cmp["strict_json"](raw["stdout"])
            lane="scale-summary" if n=="aggregate" else "source-inventory" if "optional" in n else "inventory"
            semantic=cmp["compare_payloads"](lane,payload,payload,schema_root=ROOT/"schemas")
            need(semantic["exit"]==0,"control-schema")
            payloads[n]=payload
            result[n]={"exit":raw["exit"],"stdoutSha256":runner.sha(raw["stdout"]),"stderrSha256":runner.sha(raw["stderr"]),
                "semanticSha256":semantic["baselineSemanticSha256"],"volatileSha256":semantic["baselineVolatileSha256"]}
        witness=replay["rows"](log)
        if role=="wrong-root":
            need(any(not r["match"] and r["worker"]!="not-admitted" for r in witness),"cross-root-not-rejected")
            need(result["wrong-root"]["exit"]==2,"wrong-root-not-partial")
            return {"role":role,"runs":result,"externalWitness":witness}
        need(all(r["match"] for r in witness),"worker-program-not-matched")
        flow_rows=[r for r in witness if r["worker"].startswith("flow-")]
        recovery_rows=[r for r in witness if r["worker"]=="optional-recovery"]
        need(flow_rows and recovery_rows,"missing-worker-routes")
        for r in flow_rows:
            need(r["workerSha256"]==replay["sha_path"](root/"src/lib/python-flow.py"),"flow-prefix-digest")
        for r in recovery_rows:
            need(r["workerSha256"]==replay["sha_path"](root/"src/lib/recovery-python.py"),"optional-worker-digest")
        need({"flow-project","flow-batch"}<={r["worker"] for r in flow_rows},"project-batch-not-witnessed")
        for n in ("explicit","scale","optional"):
            lane="source-inventory" if n=="optional" else "inventory"
            eq=cmp["compare_payloads"](lane,payloads[n],payloads["witness-"+n],schema_root=ROOT/"schemas")
            need(eq["exit"]==0 and result[n]["exit"]==result["witness-"+n]["exit"],"witness-changed-public-report")
        # Optional evidence is a distinct worker, so source anchors are independently
        # counted at the known fixture call, not inferred from opaque default report.
        optional=payloads["optional"]
        source_rows={row["path"]:row for row in optional["files"]}
        check=fixture["checks"]["optionalPython"]
        negative=fixture["checks"]["optionalNearestNegative"]
        def same_fact(f,c):
            return all(f.get(k)==v for k,v in c.items() if k!="file")
        positives=[f for f in source_rows[check["file"]]["facts"] if same_fact(f,check)]
        negatives=[f for f in source_rows[negative["file"]]["facts"] if same_fact(f,negative)]
        need(len(positives)==1 and not negatives,"presealed-source-control")
        # Compute the expected selector span independently from the fixture
        # text, before looking at the output geometry (all ASCII fixture).
        prefix="digest_api.sha256"
        expected_start=fixture["files"]["entry.py"].index(prefix)
        expected_end=expected_start+len(prefix)
        hit=positives[0]
        need((hit["anchorStart"],hit["anchorEnd"])==(expected_start,expected_end),"independent-selector-span")
        # Independent raw fact census from admitted source records.
        family_counts={k:len(row["facts"]) for k,row in source_rows.items()}
        need(all(family_counts[k]>=v for k,v in fixture["checks"]["minimumRequiredSourceCounts"].items()),"independent-fact-census")
        aggregate=payloads["aggregate"]
        expected=fixture["checks"]["aggregate"]
        need(aggregate["languages"]["python"]["read"]==expected["python"] and aggregate["languages"]["javascript"]["read"]==expected["javascript"] and aggregate["totals"]["read"]==expected["total"],"default-excluded-read-count")
        need(aggregate["resources"]["skippedDirectories"]>=len(fixture["checks"]["defaultExclusions"]),"default-excluded-directory-count")
        for report_name in ("automatic","explicit","scale"):
            report=payloads[report_name]
            need(report["summary"]["totalFilesScanned"]==expected["total"],"legacy-exclusion-count")
            families={g["algorithm"] for g in report["inventory"]}
            need("MD5" not in families and "SHA-1" not in families,"excluded-decoy-family")
        return {"role":role,"runs":result,"externalWitness":witness,
                "familyCounts":family_counts,"positiveMatches":len(positives),"negativeMatches":len(negatives),
                "positiveSelector":[hit["anchorStart"],hit["anchorEnd"]],
                "aggregate":aggregate,"legacyScanned":{k:payloads[k]["summary"]["totalFilesScanned"] for k in ("automatic","explicit","scale")}}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--candidate",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    need(replay["sha_path"](CONTROL)==SEAL,"fixture-seal")
    fixture=replay["read_obj"](CONTROL)
    # Stable absolute target path is part of the review identity. Sequential
    # byte-exact restaging at that same private path, not arbitrary masking.
    with tempfile.TemporaryDirectory(prefix="phase5-controls-shared-stage-") as shared:
        target=Path(shared)/"stage"
        baseline=cases(a.baseline,a.baseline,fixture,target,"baseline")
        shutil.rmtree(target)
        candidate=cases(a.candidate,a.candidate,fixture,target,"candidate")
        shutil.rmtree(target)
        fields={"positiveMatches","negativeMatches","familyCounts","positiveSelector","aggregate","legacyScanned"}
        need(all(runner.canonical(baseline[k])==runner.canonical(candidate[k]) for k in fields),"control-assertion-delta")
        need(all(baseline["runs"][k]["exit"]==candidate["runs"][k]["exit"] and
             baseline["runs"][k]["semanticSha256"]==candidate["runs"][k]["semanticSha256"] for k in baseline["runs"]),"control-output-delta")
        if replay["sha_path"](a.baseline/"src/lib/python-flow.py")!=replay["sha_path"](a.candidate/"src/lib/python-flow.py"):
            wrong=cases(a.candidate,a.baseline,fixture,target,"wrong-root")
        else:wrong={"role":"wrong-root","state":"same-worker-bytes-not-discriminable"}
    replay["write_rows"](a.output,[baseline,candidate,wrong])
    print("presealed mixed controls exact",len(baseline["runs"]),len(candidate["runs"]), "witness",len(baseline["externalWitness"]),len(candidate["externalWitness"]))
    return 0
if __name__=="__main__":raise SystemExit(main())

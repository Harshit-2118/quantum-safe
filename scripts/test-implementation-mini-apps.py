"""Score two snapshots of 12 original inert apps with real local scanners only."""
import argparse
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import platform
import re
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
FIXTURE = HERE/"fixtures/implementation-mini-apps.json"
FIXTURE_SHA = "1e678040b8cd3367f54e990fba7e723a8e7202044708f042935b6da5c0b26f83"
MAX_BYTES = 4 * 1024 * 1024
PHASES = ("before", "after")
LANES = ("python-flow", "python-tls", "node-flow", "node-tls")
DIAGS = ("missed", "duplicate", "wrongCaller", "incorrectPolicy", "unmodeledInput",
         "unexpectedDefinite", "unexpectedUnknown", "falseRecommendation")


def object_pairs(items):
    d = {}
    for key, value in items:
        if key in d:
            raise ValueError("duplicate key")
        d[key] = value
    return d


def decode(data):
    def bad(_): raise ValueError("nonfinite JSON")
    if not 0 < len(data) <= MAX_BYTES:
        raise ValueError("invalid response size")
    return json.loads(data.decode("utf-8", "strict"), object_pairs_hook=object_pairs, parse_constant=bad)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_name(name):
    path = PurePosixPath(name)
    return str(path) == name and not path.is_absolute() and not ({"..", ".git", "holdout", "evaluation", "node_modules"} & set(path.parts)) and bool(
        re.fullmatch(r"[A-Za-z0-9_./-]{1,120}", name))


def load():
    raw = FIXTURE.read_bytes()
    if digest(raw) != FIXTURE_SHA: raise ValueError("mini-app preregistration identity changed")
    value = decode(raw)
    if value["version"] != 1 or len(value["projects"]) != 12: raise ValueError("invalid truth")
    all_ids = set()
    for p in value["projects"]:
        for snapshot in PHASES:
            if not 2 <= len(p[snapshot]) <= 8 or any(not safe_name(k) or not isinstance(v,str) for k,v in p[snapshot].items()):
                raise ValueError("invalid fixture paths")
        if not all(p[k] for k in ("change","boundary","rationale")) or len(p["units"]) != 5:
            raise ValueError("invalid fixture declarations")
        for unit in p["units"]:
            if unit["id"] in all_ids or unit["lane"] not in LANES or not safe_name(unit["file"]) or (
                    "afterFile" in unit and not safe_name(unit["afterFile"])):
                raise ValueError("invalid unit membership")
            all_ids.add(unit["id"])
    return value["projects"]


def nested(obj,key):
    for part in key.split("."):
        if type(obj) is not dict or part not in obj:
            return None
        obj = obj[part]
    return obj


def py_flow(analyze, sources):
    rows, coverage = [], {}
    for file,source in sources.items():
        if not file.endswith(".py"): continue
        try: tree = ast.parse(source)
        except SyntaxError:
            coverage[file] = "partial"
            continue
        result = analyze(tree,source,file)
        coverage[file] = "partial" if result["limitReached"] else "complete"
        for r in result["calls"]:
            row = dict(file=file, line=r["start"]["line"], column=r["start"]["column"], callee=r["resolvedCallee"], values={})
            for field in ("jwt","aes"):
                if field in r: row["values"][field] = r[field]
            if "kdfParameters" in r: row["values"]["kdf"] = {"parameters": r["kdfParameters"]}
            rows.append(row)
    return rows,coverage


def py_tls(root,sources):
    inputs = [dict(path=k,source=v) for k,v in sorted(sources.items()) if k.endswith(".py")]
    request=dict(version=1,project=True,inputs=inputs)
    p=subprocess.run([sys.executable,"-I","-S","-B",str(root/"src/lib/python-tls-flow.py"),"--batch-v1"],
                     input=json.dumps(request).encode(),capture_output=True, timeout=30)
    if p.returncode or p.stderr: raise ValueError("Python TLS worker failed")
    r=decode(p.stdout)
    if set(r)!={"version","status","reasons","counts","results"} or type(r["version"]) is not int or r["version"]!=1 or r["status"] not in ("ok","partial"):
        raise ValueError("unexpected Python TLS worker envelope")
    if [x["file"] for x in r["results"]]!=[i["path"] for i in inputs] or r["counts"]["returned"]!=len(inputs):
        raise ValueError("missing Python TLS file coverage")
    coverage = {x["file"]: "partial" if x["limited"] else "complete" for x in r["results"]}
    rows = []
    for record in r["results"]:
        for row in record["result"]["observations"]:
            values = {s["name"]:s["value"] for s in row["settings"]}
            if len(values)!=len(row["settings"]): raise ValueError("duplicate worker setting")
            inv = row.get("invocation")
            rows.append(dict(file=record["file"],callee=row["consumer"],line=(inv or row)["line"],column=(inv or row)["column"],
                             caller=(row.get("callerFile") or record["file"]) if inv else None,values=values))
    return rows,coverage


def node_probe(root,projects):
    node=shutil.which("node")
    tsx=root/"node_modules/tsx/dist/cli.mjs"
    if not node or not tsx.is_file() or not (root/"node_modules/typescript/package.json").is_file():
        return None,"native TypeScript/tsx unavailable"
    # The companion is scanner-owned tracked code, never an input file.
    companion=HERE/"test-implementation-mini-apps-node.ts"
    if not companion.is_file(): return None,"native Mini-app TS companion unavailable in this tree"
    p=subprocess.run([node,str(tsx),str(companion),str(FIXTURE),str(root)],cwd=root,capture_output=True,timeout=90)
    if p.returncode or p.stderr: raise ValueError("native companion failed")
    result=decode(p.stdout)
    if set(result)!={"version","node","typescript","evidence"} or result["version"]!=1:
        raise ValueError("unexpected Node companion envelope")
    indexed={(x["project"],x["snapshot"]):x for x in result["evidence"]}
    expected={(x["id"],phase) for x in projects for phase in PHASES}
    if len(indexed)!=len(result["evidence"]) or set(indexed)!=expected:
        raise ValueError("unexpected Node snapshot membership")
    return indexed,{"node":result["node"],"typescript":result["typescript"]}


def selected(unit,row,phase,ignore_caller=False):
    file=unit.get("afterFile",unit["file"]) if phase=="after" else unit["file"]
    line=unit.get("afterLine",unit["line"]) if phase=="after" else unit["line"]
    return row["file"]==file and row["line"]==line and row["callee"]==unit.get("callee") and (
        ignore_caller or row.get("caller")==unit.get("caller"))


def score(unit,phase,rows,coverage):
    tally={k:0 for k in DIAGS}
    out={"id":unit["id"],"snapshot":phase,"lane":unit["lane"],"expected":unit[phase],"diagnostics":tally}
    expected=unit[phase]
    field=unit["field"]
    file=unit.get("afterFile",unit["file"]) if phase=="after" else unit["file"]
    completion=coverage.get(file,"not-input")
    matches=[r for r in rows if selected(unit,r,phase)]
    if field=="coverage":
        value=completion
    elif field=="present":
        value=bool(matches)
    elif len(matches)>1:
        tally["duplicate"]=len(matches)-1
        value=None
    elif not matches:
        value=None
        if any(selected(unit,r,phase,True) for r in rows):
            tally["wrongCaller"]=1
        elif expected is not None:
            tally["missed"]=1
    else:
        value=nested(matches[0]["values"],field) if not field.startswith("dataFlow.") else matches[0]["values"].get(field)
    # A missing field at a recognized site differs from a missing observation.
    match_required=field not in ("present","coverage") and not (
        unit["id"]=="SKIP-LOST" and phase=="after" and completion=="partial")
    if match_required and not matches and not (tally["wrongCaller"] or tally["missed"]):
        tally["missed"]=1
    if type(value) is not type(expected) or value!=expected:
        if field=="present":
            tally["missed" if expected else "unexpectedDefinite"]=1
        elif tally["missed"] or tally["duplicate"] or tally["wrongCaller"]:
            pass
        elif value=="unknown" or value is None:
            tally["unexpectedUnknown"]=1
        elif expected=="unknown" or expected is None:
            tally["unexpectedDefinite"]=1
        else:
            tally["incorrectPolicy"]=1
    elif field=="present" and len(matches)>1:
        tally["duplicate"]=len(matches)-1
    if field=="jwt.verifySignature" and len(matches)==1:
        warnings=nested(matches[0]["values"],"jwt.warnings")
        if isinstance(warnings,list):
            signature_warning="signature-verification-disabled" in warnings
            if signature_warning and expected!="disabled":
                tally["falseRecommendation"]=1
            elif value==expected=="disabled" and not signature_warning:
                tally["missed"]=1
    boundary = ("expected-unmodeled-source" if unit["id"]=="SKIP-LOST" and phase=="after" else None)
    out.update(status="fail" if any(tally.values()) else "pass",observed=value,coverage=completion,boundary=boundary)
    return out


def perturbations():
    u=dict(id="PERTURB",lane="python-tls",file="app.py",line=2,callee="provider.request",
           caller="a.py",field="trust-chain",before="enabled")
    base=dict(file="app.py",line=2,column=1,callee="provider.request",caller="a.py",values={"trust-chain":"enabled"})
    base=decode(json.dumps(base).encode())
    checks={
        "baseline-unperturbed":score(u,"before",[base],{})["status"]=="pass",
        "injected-opposite-caller":score(u,"before",[{**base,"caller":"b.py"}],{})["diagnostics"]["wrongCaller"]==1,
        "injected-duplicate":score(u,"before",[base,base],{})["diagnostics"]["duplicate"]==1,
        "removed-real-finding":score(u,"before",[],{})["diagnostics"]["missed"]==1,
        "injected-opposite-policy":score(u,"before",[{**base,"values":{"trust-chain":"disabled"}}],{})["diagnostics"]["incorrectPolicy"]==1,
        "erased-definite-property":score(u,"before",[{**base,"values":{"trust-chain":"unknown"}}],{})["diagnostics"]["unexpectedUnknown"]==1,
        "forged-configuration":score({**u,"before":"unknown"},"before",[base],{})["diagnostics"]["unexpectedDefinite"]==1,
    }
    if not all(checks.values()): raise ValueError("mini-app scorer perturbation escaped")
    return checks


def compare(root,projects):
    worker=root/"src/lib/python-flow.py"
    analyze=runpy.run_path(str(worker))["analyze_flow"]
    node, node_runtime=node_probe(root,projects)
    results=[]
    for app in projects:
        for phase in PHASES:
            sources=app[phase]
            cache={"python-flow":py_flow(analyze,sources),"python-tls":py_tls(root,sources)}
            if node is not None:
                n=node[app["id"],phase]
                cache.update({"node-flow":(n["flow"],{p:"complete" for p in sources if p.endswith((".js",".ts"))}),
                    "node-tls":(n["tls"],{p:"partial" if n["limited"] else "complete" for p in sources if p.endswith((".js",".ts"))})})
            for unit in app["units"]:
                lane=unit["lane"]
                if lane not in cache or unit["field"]=="kdf.purpose":
                    reason = ("Python raw scanner emits operation and numeric parameters, not projected KDF purpose"
                              if unit["field"]=="kdf.purpose" else node_runtime)
                    evidence={"id":unit["id"],"snapshot":phase,"lane":lane,"status":"skipped","reason":reason,
                              "expected":unit[phase],"diagnostics":None}
                else:
                    evidence=score(unit,phase,*cache[lane])
                results.append(dict(project=app["id"],**evidence))
    return {"runtime":{"python":sys.version.split()[0],"platform":platform.system(),"node":node_runtime},
            "workerSha256":digest(worker.read_bytes()),"tlsWorkerSha256":digest((root/"src/lib/python-tls-flow.py").read_bytes()),
            "counts":dict(Counter(r["status"] for r in results)),
            "diagnostics":{k:sum(x["diagnostics"][k] for x in results if x["diagnostics"] is not None) for k in DIAGS},
            "results":results}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--candidate",type=Path,default=HERE.parent)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    baseline,candidate=a.baseline.resolve(),a.candidate.resolve()
    if a.output.resolve().is_relative_to(baseline) or a.output.resolve().is_relative_to(candidate):
        p.error("keep evidence outside scanner roots")
    projects=load()
    checks=perturbations()
    measured={k:compare(root,projects) for k,root in (("baseline",baseline),("candidate",candidate))}
    exit_code=1 if measured["candidate"]["counts"].get("fail") else 2 if measured["candidate"]["counts"].get("skipped") else 0
    summary={"version":1,"fixtureSha256":FIXTURE_SHA,"harnessSha256":digest(Path(__file__).read_bytes()),
             "projects":len(projects),"pairedUnits":sum(len(x["units"]) for x in projects),"measurements":measured,
             "fidelity":{"python-flow":"native CPython AST scanner","python-tls":"native CPython v1 project worker",
                         "node":"native scanner if installed; never replaced by a parser adapter"},
             "notMeasured":["consumer recommendation or readiness","protected export or CLI comparator (independent consumer gate)"],
             "perturbations":checks,"exit":exit_code}
    with a.output.open("x",encoding="utf-8") as out:
        json.dump(summary,out,sort_keys=True,indent=2);out.write("\n")
    print(json.dumps({k:v["counts"] for k,v in measured.items()},sort_keys=True))
    return exit_code


if __name__=="__main__": raise SystemExit(main())

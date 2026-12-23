"""Run predefined Python development cohorts and produce registry-native results."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import runpy
import subprocess
import sys

LEGACY_HARNESS="scripts/test-reliability-dev.py"
LEGACY_FIXTURE="scripts/reliability-oracle.py"
PY_HARNESS="scripts/test-python-evidence-truth.py"
PY_FIXTURE="scripts/fixtures/python-evidence-truth.json"
# These original independent cases intentionally compare or overlap namespace
# policy, so their outcomes remain in frozen historical reporting, not this count.
LEGACY_DISPUTED={"RNA19","RNA20"}

def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def identity(root, file):return dict(path=file,sha256=digest(root/file))

def row(root, id, language, provider, operation, scope, prop, policy, expected, capability, fixture, harness, disputed=None):
    return dict(id=id,language=language,provider=provider,operation=operation,scope=scope,
                sourceProperty=prop,callerPolicy=policy,expected=expected,capability=capability,
                fixture=identity(root,fixture),harness=identity(root,harness),testCase=id,
                review="disputed" if disputed else "pending",**({"reason":disputed} if disputed else {}))

def measured(r,status,missed,extra,reason=None):
    return dict(id=r["id"],status=status,missed=missed,unexpectedDefinite=extra,
                fixtureSha256=r["fixture"]["sha256"],harnessSha256=r["harness"]["sha256"],
                **({"reason":reason} if reason else {}))

def legacy(root, metadata_only=False):
    helper=runpy.run_path(str(root/LEGACY_HARNESS))
    cases=runpy.run_path(str(root/LEGACY_FIXTURE))["cases"]
    out=[];results=[]
    for c in cases:
        key=c["id"]
        rec=row(root,key,"python","Python TLS AST","source-policy","bounded Python project",c["description"],
                "exact caller and location" if c["truth"] else "no unsupported authority",
                {"coverage": "partial" if c["partial"] else "complete","labeled":len(c["truth"]),"description":c["description"]},
                "tls-project-authority" if key.startswith(("RNA","RAP")) else "tls-admission-resilience",
                LEGACY_FIXTURE,LEGACY_HARNESS,
                disputed="overlap with namespace policy variants; not in verified lower bound" if key in LEGACY_DISPUTED else None)
        out.append(rec)
        if metadata_only:continue
        verdict,_,score=helper["run"](root/"src/lib/python-tls-flow.py","v1",c)
        results.append(measured(rec,verdict,score["missed"] if verdict in ("pass","fail") else None,
                    score["unexpectedDefinite"] if verdict in ("pass","fail") else None,
                    None if verdict=="pass" else "legacy development case did not pass"))
    return out,results

def py_metadata(root):
    rows=[]
    for c in json.loads((root/PY_FIXTURE).read_text(encoding="utf-8")):
        id=c["id"]; selector=c["selector"]
        capability={"J":"jwt-static","K":"kdf-static","P":"password-static","A":"aes-static","M":"binding-static"}.get(id[2],"defensive-static-evidence")
        op=selector.get("resolvedCallee") or selector.get("aes.role") or selector.get("operation") or capability
        if not isinstance(op,str):raise ValueError("invalid operation in original predeclared Python truth")
        rows.append(row(root,id,"python",c["provider"],op,"static Python AST",c["sourceProperty"],
                    {"PYK06":"forwarded settings","PYM04":"uncalled declaration"}.get(id,"direct configuration"),
                    c["expected"],capability,PY_FIXTURE,PY_HARNESS))
    return rows

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("revision")
    p.add_argument("registry",type=Path)
    p.add_argument("evidence",type=Path)
    p.add_argument("--python-results",type=Path,help="fresh structured results; exact worker and fixture validated")
    a=p.parse_args();root=a.root.resolve()
    if any(x.resolve().is_relative_to(root) for x in (a.registry,a.evidence)):
        p.error("output outside source root required")
    rows,out=legacy(root)
    if a.python_results:
        proc=json.loads(a.python_results.read_text(encoding="utf-8"))
        if (proc["workerSha256"]!=digest(root/"src/lib/python-flow.py") or proc["fidelity"]!="native-cpython-ast"
            or proc["runtime"]!=platform.python_version()):p.error("stale or non-native Python worker output")
        metadata=py_metadata(root)
        if {r["id"] for r in metadata}!={r["id"] for r in proc["results"]} or len(proc["results"])!=len(metadata):
            p.error("absent or extra Python result")
        rows+=metadata;out+=proc["results"]
    runtime=dict(engine="CPython",version=platform.python_version(),platform=platform.system()+"-"+platform.machine())
    def write(path,data):
        path.write_text(json.dumps(data,sort_keys=True,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    write(a.registry,dict(version=1,scenarios=rows))
    write(a.evidence,dict(version=1,revision=a.revision,runtime=runtime,lane="native",results=out))
    print(f"{len(rows)} scoped Python scenario rows recorded")

if __name__=="__main__":main()

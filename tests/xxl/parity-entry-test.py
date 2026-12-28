"""Independent command-envelope controls. No target fixture is executed."""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import hashlib
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("entry", ROOT/"scripts/benchmark-parity.py")
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)

def rejected(f):
    try: f()
    except (ValueError, OSError, KeyError): return
    raise AssertionError("negative control accepted")

def main():
    p=argparse.ArgumentParser();p.add_argument("--handoff",required=True,type=Path);p.add_argument("--report",type=Path);p.add_argument("--out",type=Path);p.add_argument("--receipts",type=Path);a=p.parse_args()
    cases={}
    def case(name, func):
        func();cases[name]="pass"
    identity=entry.identity(a.handoff.resolve())
    case("pinned-product-and-tree",lambda: entry.require(identity["sourceTree"] and identity["handoffBase"]==entry.BASE_ID,"identity"))
    digest=hashlib.sha256(b'{"id":"I"}\n').hexdigest()
    seal={"schemaVersion":1,**identity,"receiptDigest":digest,"scanModes":list(entry.MODES),"commands":list(entry.COMMANDS)}
    case("seal-roundtrip",lambda: entry.verify_seal(seal,identity,digest,entry.MODES))
    for key in ["sourceTree","manifestDigest","receiptDigest","handoffBase","splitDigest","handoffDigest","commands","scanModes"]:
        changed={**seal,key:"changed"}
        case("seal-reject-"+key,lambda changed=changed:rejected(lambda:entry.verify_seal(changed,identity,digest,entry.MODES)))
    case("duplicate-fields",lambda:rejected(lambda:entry.receipt_rows(b'{"id":"a","id":"b"}\n')))
    case("nonfinite-value",lambda:rejected(lambda:entry.receipt_rows(b'{"x":NaN}\n')))
    case("blank-line",lambda:rejected(lambda:entry.receipt_rows(b'{"id":"a"}\n\n')))
    case("wrong-type",lambda:rejected(lambda:entry.receipt_rows(b'[]\n')))
    case("receipt-count-bound",lambda:rejected(lambda:entry.receipt_rows(b'{}\n'*151)))
    with tempfile.TemporaryDirectory() as tmp:
        parent=Path(tmp).resolve(); path=parent/"out"
        case("fresh-private-output",lambda:entry.separate_output(path,a.handoff,ROOT))
        assert path.is_dir()
        case("existing-output-rejected",lambda:rejected(lambda:entry.separate_output(path,a.handoff,ROOT)))
        case("source-child-rejected",lambda:rejected(lambda:entry.separate_output(ROOT/"bad-output",a.handoff,ROOT)))
        case("handoff-child-rejected",lambda:rejected(lambda:entry.separate_output(a.handoff/"bad-output",a.handoff,ROOT)))
        entry.atomic_new(path/"receipt",b"previous")
        case("exclusive-output",lambda:rejected(lambda:entry.atomic_new(path/"receipt",b"new")))
        assert (path/"receipt").read_bytes()==b"previous"
        if sys.platform!="win32":
            assert path.stat().st_mode & 0o077 == 0
            assert (path/"receipt").stat().st_mode & 0o077 == 0
            (parent/"link").symlink_to(path,target_is_directory=True)
            case("linked-output-rejected",lambda:rejected(lambda:entry.separate_output(parent/"link"/"new",a.handoff,ROOT)))
            case("linked-input-rejected",lambda:rejected(lambda:entry.read_local(parent/"link"/"receipt")))
    if a.receipts:
        from parity_runner import validate_receipts
        rows=entry.receipt_rows(a.receipts.read_bytes())
        def verify(rows):return validate_receipts(a.handoff.resolve(),rows,tree=identity["sourceTree"],commands=entry.COMMANDS,modes=entry.MODES)
        case("actual-invocations-validated",lambda:verify(rows))
        def mutate(reason):
            bad=copy.deepcopy(rows)
            if reason=="reason":bad[0]["files"][0]["reasons"]=["synthetic-secret-word"]
            elif reason=="failure":bad[0]["failure"]="synthetic-secret-word"
            elif reason=="loader":bad[0]["runtime"]["loaderSha256"]="0"*64
            elif reason=="kit":bad[0]["runtime"]["kitSha256"]="0"*64
            elif reason=="coordinate":
                target=next(p for r in bad if r["command"]!="source-inventory" for f in r["files"] for p in f["predictions"])
                target["coordinateStatus"]="synthetic-secret-word"
            elif reason=="stale":bad[0]["benchmarkTree"]="0"*64
            return bad
        for reason in ("reason","failure","loader","kit","coordinate","stale"):
            case("receipt-reject-"+reason,lambda reason=reason:rejected(lambda:verify(mutate(reason))))
    if a.report:
        report=entry.decode(a.report.read_bytes())
        # Actual supplied Ajv is tested, not a claim of installed tsx.
        js='const fs=require("fs"),Ajv=require("ajv");const a=new Ajv({allErrors:true}); if(!a.validate(JSON.parse(fs.readFileSync(process.argv[1],"utf8")),JSON.parse(fs.readFileSync(process.argv[2],"utf8")))){process.exit(1)}'
        result=subprocess.run(["node","-e",js,str(ROOT/"schemas/development-parity-1.0.schema.json"),str(a.report.resolve())],cwd=ROOT,capture_output=True)
        case("actual-ajv-report-schema",lambda:entry.require(result.returncode==0,"schema"))
        case("html-rendering",lambda:entry.require(b"<h1>Development command parity</h1>" in entry.render_report(report),"HTML"))
    # Case names are stable and do not reflect private paths.
    if a.out: a.out.write_text(json.dumps(cases,sort_keys=True)+"\n")
    print(json.dumps(cases,sort_keys=True))
if __name__=="__main__":main()

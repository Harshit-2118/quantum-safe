"""Two-minute inert local scan/change/compare demonstration. Never executes source."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
SYNTHETIC="LocalDemoFictionalKeyCanary"
BEFORE='''import jwt as tokenlib

OPTIONS = {"verify_exp": False, "verify_aud": False}
tokenlib.decode(token, key, algorithms=["RS256"], options=OPTIONS)
'''
AFTER=BEFORE.replace('"verify_exp": False','"verify_exp": True')
CACHE='''from cryptography.hazmat.primitives.ciphers.aead import AESGCM
AESGCM(b'LocalDemoFictionalKeyCanary').encrypt(nonce, payload, None)
'''
SESSION='''import { scryptSync } from "node:crypto";
scryptSync(password,salt,32,{ ...runtimeSettings, N: 16384 });
'''
EXPECTED={"format":"quantumsafe-comparison","mode":"aggregate"}

def document(raw):
    if not 0<len(raw)<=4*1024*1024:
        raise ValueError("missing or oversized report")
    return json.loads(raw.decode("utf-8","strict"))

def invoke(prefix, script, *args, allowed=(0,)):
    run=subprocess.run([*prefix,script,*map(str,args)],cwd=ROOT,capture_output=True,timeout=60)
    if run.returncode not in allowed or SYNTHETIC.encode() in run.stdout+run.stderr:
        raise ValueError("unexpected consumer exit or disclosure")
    return run.returncode,document(run.stdout)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir",type=Path,required=True)
    p.add_argument("--adapter-runner",help="JSON argv prefix for Python-only compatibility verification, not native mixed")
    a=p.parse_args()
    destination=a.output_dir.resolve()
    if destination.is_relative_to(ROOT) or destination.exists() or not destination.parent.is_dir():
        p.error("use a fresh output directory outside this checkout")
    node=shutil.which("node")
    local="node_modules/tsx/dist/cli.mjs"
    if a.adapter_runner:
        prefix=json.loads(a.adapter_runner)
        if not isinstance(prefix,list) or not prefix or not all(type(x) is str and x for x in prefix):
            p.error("adapter must be a nonempty argv list")
    elif not node or not (ROOT/local).is_file() or not all(
            (ROOT/"node_modules"/name/"package.json").is_file() for name in ("ajv","typescript")):
        print(json.dumps({"status":"skipped","reason":"local Node/tsx/TypeScript/Ajv unavailable"}))
        return 2
    else:
        prefix=[node,local]
    try:
        with tempfile.TemporaryDirectory(prefix="qs-demo-") as tmp:
            outside=Path(tmp)
            project=outside/"application"
            project.mkdir()
            auth=project/"auth.py"
            auth.write_bytes(BEFORE.encode("utf-8"))
            (project/"cache.py").write_bytes(CACHE.encode("utf-8"))
            if not a.adapter_runner:
                (project/"session.ts").write_bytes(SESSION.encode("utf-8"))
            scan=lambda:invoke(prefix,"scripts/cli.ts",project,"--format","json","--redact",
                               "--python-syntax",sys.executable,allowed=(0,2))
            start,original=scan()
            auth.write_bytes(AFTER.encode("utf-8"))
            end,updated=scan()
            # Add one invalid source input and retain the other project files.
            (project/"unmodeled.py").write_bytes(b"def broken(\n")
            partial_exit,partial=scan()
            def write(path,data):
                path.write_bytes((json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+"\n").encode("utf-8"))
            for name,data in (("before",original),("after",updated),("partial",partial)):
                write(outside/(name+".json"),data)
            code,result=invoke(prefix,"scripts/compare-reports.ts",outside/"before.json",outside/"after.json")
            code2,incomplete=invoke(prefix,"scripts/compare-reports.ts",outside/"after.json",outside/"partial.json")
            if any(result[k]!=v for k,v in EXPECTED.items()) or any(incomplete[k]!=v for k,v in EXPECTED.items()):
                raise ValueError("wrong comparison mode or format")
            if start!=0 or end!=0 or partial_exit!=2 or "partial-after" not in incomplete["reasons"] or incomplete["counts"]["noLongerObserved"]:
                raise ValueError("complete-to-incomplete scope was not preserved")
            # Separate source-bound projection, no literal/secret-like canary,
            # to show exact-site evidence change rather than infer private identity.
            reviewable=outside/"reviewable"
            reviewable.mkdir()
            review_auth=reviewable/"auth.py"
            for label,text in (("start",BEFORE),("end",AFTER)):
                review_auth.write_bytes(text.encode("utf-8"))
                _,ordinary=invoke(prefix,"scripts/cli.ts",reviewable,"--format","json","--python-syntax",sys.executable)
                write(outside/(label+".json"),ordinary)
            _,sitewise=invoke(prefix,"scripts/compare-reports.ts",outside/"start.json",outside/"end.json")
            if sitewise["mode"]!="sites" or sitewise["counts"]["changedEvidence"]<1:
                raise ValueError("ordinary review did not observe the intended evidence change")
            destination.mkdir()
            for name,data in (("before",original),("after",updated),("partial",partial),("comparison",result),
                              ("partial-comparison",incomplete),("site-comparison",sitewise)):
                write(destination/(name+".json"),data)
            print(json.dumps({"status":"pass","fidelity":"python-only-adapter" if a.adapter_runner else "native-mixed",
                              "scanExit":[start,end,partial_exit],"compareExit":[code,code2],
                              "partialReasons":incomplete["reasons"],"comparison":result,"siteComparison":sitewise},sort_keys=True))
        return 0
    except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
        print("Synthetic demonstration did not complete; use a fresh destination to retry.",file=sys.stderr)
        return 1

if __name__=="__main__":raise SystemExit(main())

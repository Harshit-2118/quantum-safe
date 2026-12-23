"""Offline saved-report PolicyDiff walkthrough; temporary fixture source is never executed."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
CANARY="LocalPolicyDemoSourceCanary"
START='''import jwt

jwt.decode(value, key, algorithms=["RS256"], options={"verify_signature": False, "verify_exp": True})
'''
END=START.replace('"verify_signature": False','"verify_signature": True')
HOST='''import requests
requests.get("https://LocalPolicyDemoSourceCanary.invalid", verify=False)
'''
ARGS=("--format","json","--python-syntax",sys.executable)
MAX=8*1024*1024

def run(prefix,script,*args,allowed=(0,),protected=False):
    result=subprocess.run([*prefix,"scripts/"+script,*map(str,args)],cwd=ROOT,capture_output=True,timeout=60)
    if (result.returncode not in allowed or not 0<len(result.stdout)<MAX or
        protected and CANARY.encode() in result.stdout+result.stderr):
        raise ValueError("invalid exit, output or disclosure")
    return result.returncode,json.loads(result.stdout.decode("utf-8","strict"))

def write(path,data):
    path.write_bytes((json.dumps(data,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode("utf-8"))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir",type=Path,required=True)
    p.add_argument("--adapter-runner",help="JSON argv prefix, alternate validation only; never reports installed success")
    a=p.parse_args()
    out=a.output_dir.resolve()
    if out.is_relative_to(ROOT) or out.exists() or not out.parent.is_dir():
        p.error("choose a fresh destination outside the checkout")
    node=shutil.which("node")
    tsx="node_modules/tsx/dist/cli.mjs"
    if a.adapter_runner:
        prefix=json.loads(a.adapter_runner)
        if not isinstance(prefix,list) or not prefix or not all(type(x) is str and x for x in prefix):
            p.error("adapter runner must be an explicit argv list")
    elif not node or not (ROOT/tsx).is_file() or not all((ROOT/"node_modules"/n/"package.json").is_file() for n in ("typescript","ajv")):
        print(json.dumps({"state":"skipped","reason":"installed Node/tsx/TypeScript/Ajv unavailable"}))
        return 2
    else:
        prefix=[node,tsx]
    with tempfile.TemporaryDirectory(prefix="qs-policy-demo-") as temp:
        try:
            tmp=Path(temp)
            project=tmp/"Inert synthetic app 🧪"
            project.mkdir()
            source=project/"auth.py"
            source.write_bytes(START.encode("utf-8"))
            (project/(CANARY+".py")).write_bytes(HOST.encode("utf-8"))
            saved={}
            def scan(label,*extra,allowed=(0,)):
                code,payload=run(prefix,"cli.ts",project,*ARGS,*extra,allowed=allowed,protected="--redact" in extra)
                dest=tmp/(label+".json")
                write(dest,payload)
                saved[label]=(dest,code)
            scan("before")
            scan("restricted-before","--redact")
            source.write_bytes(END.encode("utf-8"))
            scan("after")
            scan("restricted-after","--redact")
            (project/"unmodeled.py").write_bytes(b"def incomplete(\n")
            scan("partial",allowed=(2,))
            projected={}
            for label,left,right in (("detailed","before","after"),("incomplete","after","partial"),
                                     ("restricted","restricted-before","restricted-after")):
                _,result=run(prefix,"compare-reports.ts",saved[left][0],saved[right][0],"--policy-diff",protected=True)
                if result["format"]!="quantumsafe-policy-diff":
                    raise ValueError("wrong output version")
                projected[label]=result
            details={item["family"]:item for item in projected["detailed"]["sections"]}
            if projected["detailed"]["inventory"]["observationDelta"]!=0 or details["python-jwt"]["status"]!="observed-distribution-changed":
                raise ValueError("equal-count JWT change not detected")
            if projected["incomplete"]["inventory"]["counts"]["noLongerObserved"] or not projected["incomplete"]["inventory"]["after"]["incomplete"]:
                raise ValueError("lost coverage looked resolved")
            if any(s["rows"] or s["siteChanges"] for s in projected["restricted"]["sections"]):
                raise ValueError("restricted projection disclosed details")
            out.mkdir()
            for label,data in projected.items():write(out/(label+".json"),data)
            receipt={"state":"pass","fidelity":"alternate-validator" if a.adapter_runner else "installed",
                     "scanExits":{key:value[1] for key,value in saved.items()},"detailed":projected["detailed"],
                     "incomplete":projected["incomplete"],"restricted":projected["restricted"]}
            print(json.dumps(receipt,sort_keys=True))
            return 0
        except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError):
            print("PolicyDiff demonstration did not complete; retry with a fresh destination.",file=sys.stderr)
            return 1

if __name__=="__main__":raise SystemExit(main())

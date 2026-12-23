"""Cold paired synthetic CLI timing; inputs are inert text and never executed."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT=Path(__file__).resolve().parents[1]
FILES={
    "app.py":"import jwt\njwt.decode(token, key, algorithms=['RS256'], options={'verify_exp': False})\n",
    "derive.ts":"import { scryptSync } from 'node:crypto';\nscryptSync(password,salt,32,{ N: 16384 });\n",
    "setup.py":"import ssl\nssl.create_default_context()\n",
}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline-root",type=Path,required=True)
    p.add_argument("--runner",help="JSON argv; any override is labeled a compatibility adapter")
    a=p.parse_args()
    node=shutil.which("node")
    local="node_modules/tsx/dist/cli.mjs"
    roots={"baseline":a.baseline_root.resolve(),"candidate":ROOT}
    if a.runner is None and (not node or not all((r/local).is_file() for r in roots.values())):
        print(json.dumps({"state":"skipped","reason":"native local tsx unavailable in both trees"},sort_keys=True))
        return 2
    command=json.loads(a.runner) if a.runner else [node,local]
    if not isinstance(command,list) or not command or not all(isinstance(x,str) and x for x in command):
        p.error("invalid runner argv")
    rows=[]
    with tempfile.TemporaryDirectory(prefix="qs-coverage-bench-") as scratch:
        fixture=Path(scratch)/"project"
        fixture.mkdir()
        for name,text in FILES.items():(fixture/name).write_bytes(text.encode("utf-8"))
        for report_mode in ("inventory","restricted"):
            samples={k:[] for k in roots}
            for i in range(3):
                for label,r in (list(roots.items()) if i%2==0 else list(roots.items())[::-1]):
                    argv=[*command,"scripts/cli.ts",str(fixture),"--format","json","--source-tls","--python-syntax",sys.executable]
                    if report_mode=="restricted":argv.append("--redact")
                    start=time.perf_counter()
                    proc=subprocess.run(argv,cwd=r,timeout=60,capture_output=True)
                    state=round((time.perf_counter()-start)*1000,3)
                    report=json.loads(proc.stdout.decode("utf-8","strict"))
                    summary=report["summary"]
                    if proc.returncode not in (0,2) or type(summary["incomplete"]) is not bool:
                        raise ValueError("invalid timed report")
                    samples[label].append({"wallMs":state,"exit":proc.returncode,"findings":summary["totalFindings"],
                                           "partial":summary["incomplete"]})
            rows.append({"mode":report_mode,"samples":samples,
                         "medianMs":{k:statistics.median(x["wallMs"] for x in v) for k,v in samples.items()}})
    print(json.dumps({"state":"measured","fidelity":"compatibility-adapter" if a.runner else "local-tsx-CLI",
                      "fixtureSha256":hashlib.sha256(json.dumps(FILES,sort_keys=True).encode()).hexdigest(),
                      "measurements":rows},sort_keys=True))
    return 0

if __name__=="__main__":raise SystemExit(main())

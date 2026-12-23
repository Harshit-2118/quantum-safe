"""Current authorized CLI revision guard. Prior PQC-W-01 byte oracle is unchanged."""
import hashlib,json,shutil,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PRIOR="99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67"
CURRENT="279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b"
actual=hashlib.sha256((R/"scripts/cli.ts").read_bytes()).hexdigest()
node=shutil.which("node")
if not node:
    result={"id":"CLOSURE-ENTRYPOINT-01","state":"skip","reason":"Node loader unavailable","priorSha256":PRIOR,"currentSha256":actual}
    code=2
else:
    q=subprocess.run([node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(R/"scripts/pq-test-register.mjs").as_uri(),str(R/"scripts/pq-inventory.ts"),"--help"],cwd=R,capture_output=True,text=True,timeout=60)
    ok=(actual==CURRENT and actual!=PRIOR and q.returncode==0 and "scan <project>" in q.stdout and "opt-in" in (R/"scripts/pq-inventory.ts").read_text())
    result={"id":"CLOSURE-ENTRYPOINT-01","state":"pass" if ok else "fail","priorSha256":PRIOR,"currentSha256":actual,"optInHelpExit":q.returncode,"optInHelpPresent":"scan <project>" in q.stdout,"nativeGeneralCli":"not-asserted","scope":"approved changed CLI revision and actual separate opt-in command help; not the old byte-equality invariant"}
    code=0 if ok else 1
print(json.dumps({"results":[result]}))
sys.exit(code)

"""Actual scanner and comparator against inert, local source data."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CANARY = "PrivatePolicyCanary"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", default='["node","node_modules/tsx/dist/cli.mjs"]')
    opts=parser.parse_args()
    runner=json.loads(opts.runner)
    if not isinstance(runner,list) or not runner or not all(isinstance(x,str) and x for x in runner):
        parser.error("expected explicit argument prefix")

    def run(script,*args,expect=0):
        result=subprocess.run([*runner,"scripts/"+script,*map(str,args)],cwd=ROOT,
                              capture_output=True,encoding="utf-8",timeout=60)
        assert result.returncode==expect,(result.returncode,result.stderr[:500])
        return result

    with tempfile.TemporaryDirectory(prefix="qs-policy-diff-") as tmp:
        base=Path(tmp)
        root=base/"scanned"
        root.mkdir()
        sample=root/(CANARY+" 🧪.py")
        before,after,empty=([base/(n+".json") for n in ("before","after","partial")])
        def save(path,*args,expect=0):
            command=run("cli.ts",root,"--format","json","--python-syntax",sys.executable,*args,expect=expect)
            path.write_text(command.stdout,encoding="utf-8")
            return json.loads(command.stdout)
        def cmp(a,b,*args,expect=0):
            command=run("compare-reports.ts",a,b,*args,expect=expect)
            assert CANARY not in command.stdout+command.stderr
            return command.stdout
        def lane(report,family):
            return next(x for x in report["sections"] if x["family"]==family)
        # Two identical inventory counts; static trust settings remain distinct.
        sample.write_bytes(("import requests\r\n"
                            "requests.get('https://"+CANARY+".invalid/?token="+CANARY+"',verify=False)\r\n").encode())
        save(before,"--source-tls")
        sample.write_bytes(sample.read_bytes().replace(b"False",b"True"))
        save(after,"--source-tls")
        v1=json.loads(cmp(before,after))
        full=json.loads(cmp(before,after,"--policy-diff"))
        assert full["inventory"]==v1 and v1["observationDelta"]==0
        observed=lane(full,"python-tls")
        assert observed["status"]=="observed-distribution-changed",observed
        trust={r["value"]:(r["before"],r["after"],r["delta"]) for r in observed["rows"] if r["setting"]=="trust-chain"}
        assert trust==dict(disabled=(1,0,-1),enabled=(0,1,1)),trust
        assert not observed["siteChanges"]
        reverse=lane(json.loads(cmp(after,before,"--policy-diff")),"python-tls")
        assert [r["delta"] for r in reverse["rows"]]==[-r["delta"] for r in observed["rows"]]
        human=cmp(before,after,"--policy-diff","--text")
        assert "disabled: 1 before, 0 after, decreased" in human
        assert "enabled: 0 before, 1 after, increased" in human
        result_path=base/"detailed output 🧪.json"
        assert cmp(before,after,"--policy-diff","--output",result_path)==""
        run("test-policy-diff-schema.ts",result_path)
        assert not cmp(before,after,"--policy-diff","--output",result_path,expect=2)
        assert json.loads(result_path.read_text(encoding="utf-8"))==full
        assert not list(base.glob(".qs-compare-*"))
        # Restricted still strips these inventory-only facts.
        redafter=base/"red-after.json"
        save(redafter,"--source-tls","--redact")
        restricted=json.loads(cmp(redafter,redafter,"--policy-diff"))
        assert all(s["status"]=="insufficient-evidence" and not s["rows"] for s in restricted["sections"])
        assert not cmp(before,redafter,"--policy-diff",expect=2)
        # Loss of coverage cannot present a completed or reversed policy.
        broken=root/"incomplete.py"
        broken.write_bytes(b"def bad(\r\n")
        save(empty,"--source-tls",expect=2)
        lost=lane(json.loads(cmp(after,empty,"--policy-diff")),"python-tls")
        assert lost["status"]=="coverage-changed" and all(r["delta"] is None for r in lost["rows"])
        broken.unlink()
        # Stable source-bound call text keeps its existing identity. The
        # options dict changes on a different line; no path or ID is returned.
        sample.write_text("import jwt\nuse={'verify_signature': False}\n"
                          "value=jwt.decode(token,key,algorithms=['HS256'],options=use)\n",encoding="utf-8")
        save(before)
        sample.write_bytes(sample.read_bytes().replace(b"False",b"True"))
        save(after)
        full=json.loads(cmp(before,after,"--policy-diff"))
        jwt=lane(full,"python-jwt")
        assert jwt["status"]=="observed-distribution-changed",jwt
        assert any(x["setting"]=="verify-signature" and x["beforeValue"]=="disabled" and
                   x["afterValue"]=="enabled" and x["count"]==1 for x in jwt["siteChanges"]),jwt
        # Opaque malformed inputs fail without echoing strings or writing output.
        bad=base/(CANARY+".json")
        for raw in (b"\xff",b'{"inventory":[],"inventory":[]}',b'{"inventory":[],"nested":{"__proto__":{} }}',
                    b"["*55+b"]"*55):
            bad.write_bytes(raw)
            missing=base/"not-written.json"
            assert not cmp(before,bad,"--policy-diff","--output",missing,expect=2)
            assert not missing.exists()
    print("Detailed CLI passed static equal-count TLS, source-bound JWT, parser loss, restricted/schema and atomic privacy checks.")

if __name__=="__main__":
    main()

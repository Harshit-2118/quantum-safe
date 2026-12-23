"""Timed inert-synthetic workflow comparison. No source is executed.
The legacy CLI and opt-in sidecar produce different contracts; elapsed costs
are not detection-speed ratios. The optional explicitly reviewed alternate
argv prefix is not installed-stack evidence.
"""
import argparse, hashlib, json, pathlib, subprocess, sys, tempfile, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser();p.add_argument("--baseline",type=pathlib.Path,required=True)
    p.add_argument("--alternate-runner",help="Explicit reviewed alternate CLI argv prefix JSON")
    a=p.parse_args();base=a.baseline.resolve()
    if base==ROOT or not (base/"scripts/cli.ts").is_file():p.error("separate trusted baseline required")
    if a.alternate_runner:
        prefix=json.loads(a.alternate_runner)
        if not isinstance(prefix,list) or not prefix or not all(type(x)is str and x for x in prefix):p.error("explicit argv required")
        fidelity="actual CPython plus alternate Draft7 CLI; native opt-in sidecar"
    else:
        if not all((base/"node_modules"/n/"package.json").is_file() for n in ("tsx","typescript","ajv")):
            print(json.dumps({"status":"unavailable","reason":"installed baseline scanner stack unavailable"}));return 2
        prefix=["node",str(base/"node_modules/tsx/dist/cli.mjs")];fidelity="installed legacy CLI and native opt-in sidecar"
    cmd=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(ROOT/"scripts/review-desk-register.mjs").as_uri(),str(ROOT/"scripts/pq-inventory.ts")]
    records=[]
    with tempfile.TemporaryDirectory(prefix="qs-inert-pq-bench-") as tmp:
        for size in (2,24):
            snapshot=pathlib.Path(tmp)/str(size);snapshot.mkdir()
            for n in range(size):
                (snapshot/f"fixture_{n:02}.py").write_text("from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\nk=K.generate()\np=k.public_key()\np.encapsulate()\n",encoding="utf8")
            reference=None
            for repeat in range(3):
                measurements={}
                order=("baseline","candidate") if repeat%2==0 else ("candidate","baseline")
                for lane in order:
                    if lane=="baseline":argv=[*prefix,"scripts/cli.ts",str(snapshot),"--format","json","--python-syntax",sys.executable];cwd=base
                    else:argv=[*cmd,"scan",str(snapshot),"--python-syntax",sys.executable,"--format","json"];cwd=ROOT
                    t=time.monotonic();out=subprocess.run(argv,cwd=cwd,capture_output=True,timeout=180)
                    elapsed=round((time.monotonic()-t)*1000,3)
                    if out.returncode not in (0,2) or not out.stdout:raise ValueError("benchmark child unavailable")
                    result=json.loads(out.stdout)
                    entry={"exit":out.returncode,"wallMs":elapsed,"outputBytes":len(out.stdout)}
                    if lane=="baseline":
                        entry["inventoryCount"]=result["summary"]["totalFindings"];entry["weakTextFiles"]=len(result["pqcSignals"])
                    else:
                        entry["documentedResolved"]=result["totals"]["resolved"];entry["records"]=result["totals"]["records"]
                        entry["coverage"]=[x["status"] for x in result["receipts"]];digest=hashlib.sha256(out.stdout).hexdigest()
                        if reference is not None and reference!=digest:raise ValueError("sidecar determinism failed")
                        reference=digest;entry["outputSha256"]=digest
                    measurements[lane]=entry
                records.append({"files":size,"repeat":repeat,"order":order,"measurements":measurements})
    print(json.dumps({"status":"pass","fidelity":fidelity,"records":records,"method":"three cold launches per lane per corpus, order alternated; distinct contract costs, no speed claim","topLevelCommandInvocations":12},indent=2))
    return 0
if __name__=="__main__":
    try:sys.exit(main())
    except (OSError,ValueError,KeyError,subprocess.SubprocessError):print('{"status":"failed","reason":"benchmark refused"}');sys.exit(1)

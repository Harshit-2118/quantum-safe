"""Execute only the trusted random inventory worker; fixture text is inert."""
import json,os,pathlib,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
PLAN=json.loads((ROOT/"scripts/depth-random-plan.json").read_bytes())
worker=pathlib.Path(os.environ.get("RANDOM_WORKER",str(ROOT/"src/lib/python-random-inventory.py")))
rows=[]
for c in PLAN["cases"]:
    if not worker.is_file():
        rows.append({"id":c["id"],"state":"skip","reason":"sidecar-not-present","fidelity":"unavailable"})
        continue
    payload={"version":1,"files":[{"input":i+1,"path":f[0],"source":f[1]} for i,f in enumerate(c["files"])]}
    r=subprocess.run([sys.executable,"-I","-S","-B",str(worker)],input=json.dumps(payload).encode(),capture_output=True,timeout=10,env={**os.environ,"PYTHONPATH":"","PYTHONHOME":""})
    try:
        out=json.loads(r.stdout);assert r.returncode in (0,2)
        got=sorted([x["provider"],x["role"],x["line"],x["column"]] for x in out["facts"] if x["state"]=="resolved")
        unresolved=sum(x["state"]=="unresolved" for x in out["facts"])
        assert got==sorted(c["resolved"]), (got,c["resolved"])
        assert unresolved==c["unresolved"],(unresolved,c["unresolved"])
        if c.get("status"):assert out["status"]==c["status"]
        if c.get("conditional"):assert all(x["conditional"] for x in out["facts"])
        assert all(set(x)=={"input","line","column","family","provider","role","state","reason","conditional"} for x in out["facts"])
        rows.append({"id":c["id"],"state":"pass","fidelity":"native-python-ast","resolved":len(got),"unresolved":unresolved,"status":out["status"]})
    except (ValueError,AssertionError,KeyError,TypeError) as e:
        rows.append({"id":c["id"],"state":"fail","fidelity":"native-python-ast","reason":"safe-control-mismatch","detail":str(e)[:150]})
summary={s:sum(r["state"]==s for r in rows) for s in ("pass","fail","skip")}
print(json.dumps({"version":PLAN["version"],"summary":summary,"rows":rows},sort_keys=True))
sys.exit(1 if summary["fail"] else 0)

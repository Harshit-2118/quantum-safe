"""Actual trusted native Node/TS and installed Ajv report controls; no target execution."""
import pathlib,tempfile,subprocess,sys,json
R=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[1];rows=[]
N=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(R/"scripts/pq-test-register.mjs").as_uri(),str(R/"scripts/fieldproof-native-cli.mjs")]
def record(id,ok,detail):rows.append({"id":id,"state":"pass" if ok else "fail","detail":detail})
with tempfile.TemporaryDirectory(prefix="fp-python-typed-") as tmp:
 p=pathlib.Path(tmp);(p/"sample.py").write_text('import hashlib as h, hmac as m\nh.sha384(data)\nm.new(key,b"PRIVATE_SHA384_CANARY",digestmod=h.sha256)\n')
 for mode,flags in [("local",[]),("restricted",["--redact"])]:
  q=subprocess.run(N+[str(p),"--format","json","--python-syntax",sys.executable,*flags],cwd=R,capture_output=True,timeout=60)
  try:x=json.loads(q.stdout)
  except ValueError:x={}
  summary=x.get("summary",{});inventory=x.get("inventory",[])
  if mode=="local":
   # SHA-256 is the legacy lexical selector reference, never a second bound operation.
   bound=sorted((v["algorithm"],loc.get("dataFlow",{}).get("resolvedCallee")) for v in inventory for loc in v["locations"] if loc.get("dataFlow"))
   selectors=[loc for v in inventory if v["algorithm"]=="SHA-256" for loc in v["locations"]]
   ok=q.returncode==0 and summary.get("inventoryOnly")==summary.get("totalFindings")==3 and bound==[("HMAC-SHA256","hmac.new"),("SHA-384","hashlib.sha384")] and len(selectors)==1 and not selectors[0].get("dataFlow")
  else:
   ok=q.returncode==0 and b"PRIVATE_SHA384_CANARY" not in q.stdout and str(p).encode() not in q.stdout and sorted(v["algorithm"] for v in inventory)==["HMAC-SHA256","SHA-256","SHA-384"]
  record("FP03-PYTYPED-CLI-"+mode,ok,{"exit":q.returncode,"findings":summary.get("totalFindings"),"inventoryOnly":summary.get("inventoryOnly"),"legacyRuleSetVersion":x.get("provenance",{}).get("ruleSetVersion"),"privateCanaryAbsent":b"PRIVATE_SHA384_CANARY" not in q.stdout})
  verdict=subprocess.run(["node",str(R/"scripts/fieldproof08-schema-check.mjs"),mode],input=q.stdout,cwd=R,capture_output=True,timeout=30)
  try:detail=json.loads(verdict.stdout)
  except ValueError:detail={"exit":verdict.returncode}
  record("FP03-PYTYPED-AJV-"+mode,verdict.returncode==0,detail)
print(json.dumps({"mode":"native-Node-TS5.9.3-and-installed-Ajv6.15.0","summary":{s:sum(r["state"]==s for r in rows) for s in ("pass","fail")},"rows":rows},sort_keys=True))
raise SystemExit(any(r["state"]=="fail" for r in rows))

"""Post-blind adversarial additions from reading the project worker; fixtures stay AST data."""
import json
import runpy
import subprocess
import sys
from pathlib import Path

WORKER=Path(sys.argv[1])
root=runpy.run_path(str(WORKER))
base="import requests as rq\ndef send(u,v):\n return rq.get(u,verify=v)\n"
u="'https://owner:PROJECT_TLS_HOSTILE_CANARY@example.invalid'"
direct=f"import requests\nrequests.get({u},verify=True)\n"

def request(files):
    return {"project":True,"inputs":[dict(path=path,source=source) for path,source in files.items()],"localModules":[]}
def run(files):
    return root["batch"](request(files))
def flatten(out):
    return [(f["file"],r) for f in out for r in f["result"]["observations"]]
def value(row,name):
    return next((k["value"] for k in row["settings"] if k["name"]==name),None)
def forbidden(out):
    assert "PROJECT_TLS_HOSTILE_CANARY" not in json.dumps(out)
    return [r for _,r in flatten(out) if r["role"]=="client" and value(r,"trust-chain")=="disabled"]

cases={
 "PHA01-repeated-error-ordered-imports":{
   "main.py":f"from opaque import x\nfrom unsafe import send\nsend({u},False)\n",
   "opaque.py":"whatever()\n","unsafe.py":base+"send = replacement()\n"},
 "PHA02-qualified-namespace-member-write":{
   "main.py":f"import pkg.helper\npkg.helper.send=replacement\npkg.helper.send({u},False)\n",
   "pkg/__init__.py":"","pkg/helper.py":base},
 "PHA03-special-name-rebound-main-guard":{
   "main.py":f"from helper import send\nsend({u},False)\n",
   "helper.py":base+'__name__="__main__"\nif __name__ == "__main__":\n    send=replacement\n'},
 "PHA04-definition-default-provider-escape":{
   "main.py":f"from helper import send\nsend({u},False)\n",
   "helper.py":base+"def trigger(x=opaque(rq)):\n    pass\n"},
}
failed=[]
for tag,case in cases.items():
    out=run(case)
    ok=not forbidden(out)
    print(tag,"PASS" if ok else "FAIL",sum(len(f["result"]["observations"]) for f in out),"safe observation count" if ok else "producer attested disallowed policy")
    if not ok:failed.append(tag)
with_helper={"entry.py":f"from h import send\nsend({u},False)\n","h.py":base}
without_helper={"entry.py":with_helper["entry.py"]}
one=run(with_helper); isolated=run(without_helper); again=run(dict(reversed(list(with_helper.items()))))
sorted_t=lambda x:sorted(x,key=lambda r:r["file"])
if not forbidden(one) or forbidden(isolated) or sorted_t(again)!=sorted_t(one):failed.append("PHA05")
print("PHA05","FAIL" if "PHA05" in failed else "PASS","same-process isolation/reset and input reversal")
bounded=run({"independent.py":direct,**{f"z{n:03}.py":"x=1\n" for n in range(72)}})
ok=bool(bounded) and any("graph-budget" in f.get("projectReasons",[]) for f in bounded) and any(
 f=="independent.py" and value(r,"trust-chain")=="enabled" for f,r in flatten(bounded))
if not ok:failed.append("PHA06")
print("PHA06","PASS" if ok else "FAIL","within worker cap, above graph cap, unrelated direct retained")
print(6-len(failed),"/ 6 targeted/offline project controls")
sys.exit(bool(failed))

"""Fail closed on missing, swapped, duplicated and contradictory gate receipts."""
import json
from pathlib import Path
import runpy
import hashlib
R=runpy.run_path(str(Path(__file__).with_name("projectroots-receipts.py")))
expected=R["EXPECTED"]["config"]
good={"results":[{"id":i,"status":"pass"} for i in expected]}
tests=[]
def check(id,fn):
    fn()
    tests.append(id)
def fail(fn):
    try:fn()
    except (ValueError,TypeError,KeyError):return
    raise AssertionError("contradiction accepted")
def validate(d,code=0):return R["validate"]("config",json.dumps(d),code)
check("complete",lambda:validate(good))
check("missing-id-zero-exit",lambda:fail(lambda:validate({"results":good["results"][:-1]})))
check("duplicate-id-zero-exit",lambda:fail(lambda:validate({"results":good["results"][:-1]+good["results"][:1]})))
check("swapped-id",lambda:fail(lambda:validate({"results":good["results"][:-1]+[{"id":"alien","status":"pass"}]})))
check("malformed",lambda:fail(lambda:R["validate"]("config","{",0)))
check("duplicate-key",lambda:fail(lambda:R["validate"]("config",'{"results":[],"results":[]}',0)))
check("skip-zero-exit",lambda:fail(lambda:validate({"results":good["results"][:-1]+[{"id":expected[-1],"status":"skip"}]})))
check("skip-correct-exit",lambda:validate({"results":good["results"][:-1]+[{"id":expected[-1],"status":"skip"}]},2))
check("fail-zero-exit",lambda:fail(lambda:validate({"results":good["results"][:-1]+[{"id":expected[-1],"status":"fail"}]})))
check("extension-missing-no-pass",lambda:fail(lambda:R["extensions"]({"extensionChecks":[]},{"skip":0})))
check("extension-parser-unavailable",lambda:R["extensions"]({"extensionChecks":[]},{"skip":32}))
check("extension-partial-skip-rejected",lambda:fail(lambda:R["extensions"]({"extensionChecks":[]},{"skip":1})))
check("extension-six-valid",lambda:R["extensions"]({"extensionChecks":[{"id":i,"state":"pass"} for i in R["EXTENSION_IDS"]]},{"skip":0}))
p=Path(__file__).with_name("projectroots-challenge-plan.json")
plan=json.loads(p.read_bytes())
rows=[{"id":v["id"],"state":"skip","fidelity":"unavailable"} for v in plan["decision_units"]]
mini=[{"id":v["id"],"state":"skip","fidelity":"unavailable"} for v in plan["mini_projects"]]
receipt={"planSha256":hashlib.sha256(p.read_bytes()).hexdigest(),"results":rows,"counts":{"skip":120},"miniProjects":mini,"miniCounts":{"skip":18}}
check("independent-explicit-unavailable",lambda:R["validate"]("independent",json.dumps(receipt),2))
check("independent-zero-unavailable",lambda:fail(lambda:R["validate"]("independent",json.dumps(receipt),0)))
check("independent-stale-plan",lambda:fail(lambda:R["validate"]("independent",json.dumps({**receipt,"planSha256":"0"*64}),2)))
check("independent-mini-missing",lambda:fail(lambda:R["validate"]("independent",json.dumps({**receipt,"miniProjects":mini[:-1]}),2)))
check("independent-false-pass-lane",lambda:fail(lambda:R["validate"]("independent",json.dumps({**receipt,"results":[{**rows[0],"state":"pass"}]+rows[1:],"counts":{"skip":119,"pass":1}}),2)))
print(json.dumps({"passed":len(tests),"ids":tests}))

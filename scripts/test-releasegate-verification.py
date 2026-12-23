"""Adversarial regression checks for nested installed gate decisions."""
from copy import deepcopy
from pathlib import Path
import runpy

H=runpy.run_path(str(Path(__file__).with_name("releasegate-verification.py")))
ids=H["LEGACY_IDS"];known=H["KNOWN"]
hist=[dict(id=i,language="python",status="pass") if i!="RWT11" else
      dict(known,language="python") for i in sorted(ids)]
identity={"historicalPythonSha256":H["HISTORICAL_ORACLE"],"mixedSha256":"a"*64,"nodeSha256":"b"*64}
units={("Q1","python"):("complete",1),("Q2","node"):("partial",0)}
py=dict(id="Q1",language="python",coverage="complete",status="pass",tally={"labeled":1,"matchedDefinite":1})
node=dict(id="Q2",language="node",coverage="partial",status="pass",tally={"labeled":0})
def summary(units, skip=False):
    return {"authoredProjects":1,"executedAndUsableProjects":0 if skip else 1,
            "counts":{"skipped" if skip else "pass":1},"scopedLabeledUnits":None if skip else units}
ok={"version":"releasegate-development-1","matchingVersion":"strict-unit-matching-2","fixtureIdentities":identity,"cases":hist+[py,node],
    "originalPython":{"protocol":"v1","exit":1,"oracleSha256":H["HISTORICAL_ORACLE"],"cases":hist,"counts":{"pass":48,"fail":1}},
    "toolVersions":{"python":"3.12.16","nodeRuntime":{"status":"native","exit":0,"node":"24","typescript":"5.9"}},
    "scopedDevelopment":{"python":summary(1),"node":summary(0)}}
def check(value,code=1,stdout=True):
    return H["validate_combined"](value,code,identities=identity,units=units,python_version="3.12.16",stdout_present=stdout)
assert check(deepcopy(ok))["state"]=="historical-disagreement"
skip=deepcopy(ok)
skip["cases"][-1].update(status="skipped",coverage="runtime-unavailable",tally=None)
skip["toolVersions"]["nodeRuntime"]={"status":"runtime-unavailable","reason":"missing-node-or-local-tsx"}
skip["scopedDevelopment"]["node"]=summary(0,True)
assert check(skip)["state"]=="skipped"
bad=[]
def change(fn):
    row=deepcopy(ok);fn(row);bad.append((row,1,True))
change(lambda d:d.pop("matchingVersion"))
for failure in ("wrongSetting","wrongConsumer","wrongRole","wrongSite","duplicateActual","unexpectedUnknown"):
    change(lambda d:d["cases"][-2]["tally"].update({failure:1}))
change(lambda d:d["cases"].pop())
change(lambda d:d["cases"].__setitem__(-1,d["cases"][-2]))
change(lambda d:d["cases"][-1].update(status="fail"))
change(lambda d:d["cases"][-1].update(status="unusable",tally=None))
change(lambda d:d["cases"][-1].update(status="skipped",tally=None))
change(lambda d:d["cases"][-1]["tally"].update(extra=1))
change(lambda d:d["cases"][-1]["tally"].update(unsupportedExplicitReviewTriggers=1))
change(lambda d:d["cases"][-2]["tally"].update(matchedDefinite=0))
change(lambda d:d["scopedDevelopment"]["node"].update(scopedLabeledUnits=5))
change(lambda d:d["scopedDevelopment"].update(node=None))
change(lambda d:d["fixtureIdentities"].update(mixedSha256="c"*64))
change(lambda d:d["toolVersions"]["nodeRuntime"].update(status="runtime-unavailable",reason="missing-local-typescript"))
change(lambda d:d["originalPython"]["counts"].update(pass_=47))
change(lambda d:d["originalPython"]["cases"][0].update(status="fail"))
change(lambda d:d["cases"][-1]["tally"].update(labeled=True))
bad.extend([(None,1,True),(ok,None,False),(ok,0,True),(ok,1,False)])
for index,(value,code,stdout) in enumerate(bad,1):
    try:check(value,code,stdout)
    except ValueError:pass
    else:raise AssertionError("invalid nested result accepted "+str(index))
print(f"Strict evidence verification: {len(bad)+2} direct nested outcomes.")

# Full runner output must validate, even for controls excluded from the count.
L=runpy.run_path(str(Path(__file__).with_name("run-development-evidence.py")))
registered=L["READ"](L["ROOT"]/"scripts/fixtures/evidence-node-registry.json")["scenarios"]
all_rows=[dict(id=c["id"],language="node",status="pass",missed=0,unexpectedDefinite=0)
          for c in L["cases"](L["OLD_NODE"])]
next(r for r in all_rows if r["id"]=="EVD-N06").update(status="fail",missed=1)
collect_old=L["collect_legacy_node"]
current,control,retired,reason=collect_old(registered,list(reversed(all_rows)),1)
assert len(current)==11 and len(control)==14 and retired["id"]=="EVD-N06" and reason is None
raw_cases=L["cases"](L["OLD_NODE"])
runtime={"engine":"TypeScript","version":"5.9 / Node 24","platform":"test"}
rev="a"*64; runsha="b"*64
known=L["legacy_summary"](registered,runtime,rev,runsha,1,verdict=(current,control,retired,reason))
actual={r["id"]:r for r in current}
actual["COV-K01"]={"status":"pass"}
shadow=[{"id":"EVD-N06","replacement":"COV-K01","observations":[retired]}]
I=L["IDENT"]
def inspect(detail,superseded=shadow,cohort=actual,exit=1):
    return H["validate_legacy_node_controls"](detail,superseded,cohort,{"processExit":exit},
        {"runtime":runtime,"revision":rev,"runSha256":runsha,"unavailable":False},
        {k:retired[k] for k in ("fixtureSha256","harnessSha256")},{f["id"]:f["description"] for f in raw_cases},
        I["canonical"],I["sha_bytes"])
assert inspect(known)=="known-historical-disagreement"
def rejects(fn):
    try: fn()
    except ValueError:return
    raise AssertionError("bad legacy outcome passed")
for wrong in (all_rows[:-1],all_rows[:-1]+[all_rows[0]],all_rows+[dict(all_rows[0],id="extra")],
              [dict(all_rows[0],language="python"),*all_rows[1:]],
              [dict(all_rows[0],missed=True),*all_rows[1:]]):
    rejects(lambda:collect_old(registered,wrong,1))
rejects(lambda:collect_old(registered,all_rows,0))
for row_id in ("EVD-N01","EVD-N26"):
    failed=deepcopy(all_rows)
    next(x for x in failed if x["id"]==row_id).update(status="fail",missed=1)
    assert collect_old(registered,failed,1)[3]
changed=deepcopy(all_rows)
next(r for r in changed if r["id"]=="EVD-N06").update(status="pass",missed=0)
assert collect_old(registered,changed,0)[3]
for edit in (
    lambda d:d["retired"].update(replacement="COV-K02"),
    lambda d:d["retired"].update(historicalStatus="pass"),
    lambda d:d["retired"]["observation"].update(status="pass",missed=0),
    lambda d:d["controls"].pop(),
    lambda d:d["controls"][0].update(status="fail",missed=1),
    lambda d:d["controls"][0].update(fixtureSha256="0"*64),
    lambda d:d["controls"][0].update(testIdentity="wrong control"),
    lambda d:d["runtime"].update(version="not the current parser"),
):
    altered=deepcopy(known)
    edit(altered)
    del altered["sha256"]
    altered["sha256"]=I["sha_bytes"](I["canonical"](altered))
    rejects(lambda:inspect(altered))
rejects(lambda:inspect(known,exit=0))
rejects(lambda:inspect(known,superseded=[]))
print("Closed legacy Node membership, controls, supersession, and contradictory exit checks passed")

# If a child returns zero and all current/regression assertions pass, a changed
# historical assertion still needs a deliberate versioned decision, not a waiver.
all_green=deepcopy(all_rows)
next(x for x in all_green if x["id"]=="EVD-N06").update(status="pass",missed=0)
v=L["collect_legacy_node"](registered,all_green,0)
green=L["legacy_summary"](registered,runtime,rev,runsha,0,verdict=v)
green_obs=green["retired"]["observation"]
assert inspect(green,superseded=[{**shadow[0],"observations":[green_obs]}],exit=0)=="fail"
skip_rt={"engine":"TypeScript","version":"unavailable","platform":"test"}
unavailable=L["legacy_summary"](registered,skip_rt,rev,runsha,None,current="unavailable")
skip_rows={k:dict(x,status="skipped") if k!="COV-K01" else x for k,x in actual.items()}
func=H["validate_legacy_node_controls"]
args=(unavailable,[{**shadow[0],"observations":[]}],skip_rows,{"processExit":None},
      {"runtime":skip_rt,"revision":rev,"runSha256":runsha,"unavailable":True},
      {k:retired[k] for k in ("fixtureSha256","harnessSha256")},
      {f["id"]:f["description"] for f in raw_cases},I["canonical"],I["sha_bytes"])
assert func(*args)=="skipped"
rejects(lambda:func(*args[:4],{**args[4],"unavailable":False},*args[5:]))
print("Changed retired observation remains fatal; missing runtime stays distinct")

# These are verifier-only receipts, never credited as scanner or installed evidence.
import hashlib
import json
root=Path(__file__).resolve().parents[1]
v2_cases=[]
for name,f in (("semantic","policy-semantic-matrix.json"),("independent","policy-independent-matrix.json")):
    data=(root/"scripts/fixtures"/f).read_bytes()
    v2_cases.append({"suite":name,"fixtureSha256":hashlib.sha256(data).hexdigest(),
        "cases":[{"id":x["id"],"baseline":"aggregate","checks":[],
                  "candidate":"blocked-native-input" if x["id"] in {"PD-A22","PD-H07"} else "pass",
                  **({} if x["id"] in {"PD-A22","PD-H07"} or x["expect"]["state"]=="reject" else
                     {"missed":False,"falsePositive":False,"unsupportedRemediation":False})}
                 for x in json.loads(data)]})
synthetic={"fidelity":"test-only pure-module","runtime":"v-test","artificialControls":4,"rows":v2_cases}
boundary={"fidelity":"installed-native","policyDiff":True,"cases":[
    {"id":x,"validExit":0,"invalidExit":2,"leaked":False,"wroteOutput":False,"status":"pass"} for x in ("PD-A22","PD-H07")]}
def verify_policy(value=synthetic,proof=boundary,exit=0,version="v-test"):
    return H["validate_policy_challenge"](root,value,child_exit=exit,node_version=version,input_boundary=proof)
assert verify_policy()=={"pass":52,"installedInputBoundary":2}
for mutation in (
    lambda x:x["rows"][0]["cases"].pop(),
    lambda x:x["rows"][0]["cases"].append(x["rows"][0]["cases"][0]),
    lambda x:x["rows"][1].update(fixtureSha256="0"*64),
    lambda x:x["rows"][0]["cases"][0].update(candidate="fail"),
    lambda x:x["rows"][0]["cases"][0].update(extra="unknown"),
    lambda x:x.update(artificialControls=3),
    lambda x:x.update(runtime="copied-runtime"),
):
    malformed=deepcopy(synthetic);mutation(malformed)
    rejects(lambda:verify_policy(malformed))
rejects(lambda:verify_policy(exit=1))
rejects(lambda:verify_policy(proof={**boundary,"fidelity":"alternate-draft7"}))
rejects(lambda:verify_policy(proof={**boundary,"cases":[]}))
print("PolicyDiff challenge receipt and two native-input controls: ten adverse controls passed")

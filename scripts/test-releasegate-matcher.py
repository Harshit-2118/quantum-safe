"""Perturb development-only observations; never run fixture source."""
from pathlib import Path
import runpy

loaded=runpy.run_path(str(Path(__file__).with_name("evaluate-releasegate.py")))
match=loaded["match"]
score_case=loaded["score_case"]
facts=loaded["facts"]
case_map=loaded["case_map"]
exact_json=loaded["exact_json"]
row=dict(provider="provider.py",caller="call.py",line=3,column=5,consumer="python.requests.request",
         role="client",setting="trust-chain",value="disabled")
def changed(**update):return {**row,**update}
def v(truth,actual,**expect):
    got=match(truth,actual)
    assert all(got.get(key,0)==value for key,value in expect.items()),(expect,got)
def rejected(action):
    try: action()
    except ValueError:return
    raise AssertionError("perturbed input accepted")

cases=[]
def case(name):
    def wrapped(func):cases.append((name,func));return func
    return wrapped

@case("RG-MATCH01 exact reservation before plausible alternative")
def _():v([row,changed(caller="other.py")],[row],matchedDefinite=1,wrongCaller=0,missing=1)
@case("RG-MATCH02 both expected sites compete for one result")
def _():v([row,changed(caller="other.py")],[changed(caller="third.py")],matchedDefinite=0,wrongCaller=0,missing=2,extra=1)
@case("RG-MATCH03 one expected site competes for two observations")
def _():v([row],[changed(caller="other.py"),changed(caller="third.py")],wrongCaller=0,missing=1,extra=2)
@case("RG-MATCH04 wrong caller may have its own location")
def _():v([row],[changed(caller="third.py",line=9)],wrongCaller=1,missing=0,extra=0)
@case("RG-MATCH05 same caller wrong position")
def _():v([row],[changed(column=12)],wrongSite=1,wrongCaller=0)
@case("RG-MATCH06 wrong provider at same caller coordinate")
def _():v([row],[changed(provider="other.py")],wrongProvider=1)
@case("RG-MATCH07 substituted consumer")
def _():v([row],[changed(consumer="python.httpx.request")],wrongConsumer=1)
@case("RG-MATCH08 substituted role")
def _():v([row],[changed(role="server")],wrongRole=1)
@case("RG-MATCH09 substituted setting")
def _():v([row],[changed(setting="hostname-check")],wrongSetting=1)
@case("RG-MATCH10 exact site wrong value")
def _():v([row],[changed(value="unknown")],wrongValue=1,matchedUnknown=0)
@case("RG-MATCH11 explicitly labeled unknown")
def _():v([changed(value="unknown")],[changed(value="unknown")],matchedUnknown=1,matchedDefinite=0)
@case("RG-MATCH12 unlabeled unknown not discarded")
def _():v([], [changed(value="unknown")],unexpectedUnknown=1,extra=0,labeled=0)
@case("RG-MATCH13 auxiliary reported settings stay outside labeled denominator")
def _():v([row],[row,changed(setting="ca-source",value="custom")],labeled=1,actualUnits=2,outOfTruthSettings=1)
@case("RG-MATCH14 repeated output is not a passing native fact")
def _():
 spec={"coverage":"complete","truth":[row]}
 hit=score_case("fixture","python",spec,{"coverage":"complete","facts":[row,row]})
 assert hit["status"]=="fail" and hit["tally"]["duplicateActual"]==1
@case("RG-MATCH15 conflicting expected site not also counted missing")
def _():v([row],[row,changed(value="enabled")],conflicting=1,conflictingAtExpected=1,missing=0,extra=0)
@case("RG-MATCH16 conflicting extra site not also counted definite")
def _():v([],[row,changed(value="enabled")],conflicting=1,conflictingExtra=1,extra=0)
@case("RG-MATCH17 empty truth and observed is zero denominator")
def _():v([],[],labeled=0,actualUnits=0,matchedDefinite=0,matchedUnknown=0)
@case("RG-MATCH18 closed skip forbids observations")
def _():
 out=score_case("fixture","python",{"coverage":"complete","truth":[]},{"coverage":"runtime-unavailable","facts":[]})
 assert out["status"]=="unusable" and out["tally"] is None
@case("RG-MATCH19 malformed exact unit cannot pass")
def _():
 out=score_case("fixture","python",{"coverage":"complete","truth":[]},{"coverage":"complete","facts":[changed(line=True)]})
 assert out["status"]=="unusable" and out["tally"] is None
@case("RG-MATCH20 comparison cannot overwrite repeated ids")
def _():
 entry={"id":"fixture","language":"python","status":"pass"}
 rejected(lambda:case_map({"cases":[entry,{**entry,"status":"fail"}]}))
@case("RG-MATCH21 strict object rejects forgotten or duplicate properties")
def _():
 rejected(lambda:exact_json('{"cases":[],"cases":[]}'))
 rejected(lambda:exact_json('{"cases":NaN}'))
 rejected(lambda:exact_json(b'{"cases":"\xff"}'))
@case("RG-MATCH22 lexical labels not chosen by expected answer")
def _():
 item={"file":"f.ts","line":1,"column":9,"role":"client","consumer":"node.tls.connect","confidence":"conditional",
       "settings":[{"name":"trust-chain","value":"unknown"}]}
 assert not facts([{**item,"siteKind":"declaration"}],"node")
 for scope in ("direct","guarded-direct"):
  observed=facts([{**item,"siteKind":scope}],"node")
  assert observed and observed[0]["value"]=="unknown" and observed[0]["caller"] is None
 rejected(lambda:facts([{**item,"siteKind":"direct","confidence":"invented"}],"node"))
 rejected(lambda:facts([{**item,"siteKind":"direct","unexpectedMetadata":"marker"}],"node"))
@case("RG-MATCH23 sorted or shuffled outputs produce same classification")
def _():
 truth=[row,changed(provider="other.py",caller="other.py",line=9)]
 actual=[changed(column=7),changed(caller="new.py",provider="other.py",line=9)]
 assert match(truth,actual)==match(truth[::-1],actual[::-1])
@case("RG-MATCH24 no empty output is a measured negative")
def _():
 out=score_case("fixture","python",{"coverage":"complete","truth":[]},None)
 assert out["status"]=="unusable" and out["tally"] is None
@case("RG-MATCH25 coverage remains independently required")
def _():
 out=score_case("fixture","python",{"coverage":"complete","truth":[row]},{"coverage":"partial","facts":[row]})
 assert out["status"]=="fail" and out["reason"]=="coverage-mismatch"
@case("RG-MATCH26 unsupported trigger is not report recommendation")
def _():v([],[row,changed(setting="hostname-check")],unsupportedExplicitReviewTriggers=1,extra=1,outOfTruthSettings=1)

for name,test in cases:
    try:test()
    except (ValueError,AssertionError) as error:raise AssertionError(name) from error
print(f"{len(cases)} independent matcher perturbations passed.")

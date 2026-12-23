"""Adversarial measurement controls; all observations here are artificial."""
from pathlib import Path
import runpy

ev=runpy.run_path(str(Path(__file__).with_name("evaluate-releasegate.py")))
facts,match,score=ev["facts"],ev["match"],ev["score_case"]
base={"file":"provider.ts","line":2,"column":3,"consumer":"node.tls.connect","role":"client",
      "confidence":"conditional","siteKind":"direct","settings":[{"name":"trust-chain","value":"unknown"}]}
want=facts([base],"node")
assert len(want)==1 and want[0]["value"]=="unknown"
print("EV-N01 explicit unknown direct fact")
assert facts([{**base,"confidence":"high"}],"node")==want
print("EV-N02 confidence cannot remove a direct fact")
assert facts([{**base,"siteKind":"declaration","confidence":"high"}],"node")==[]
print("EV-N03 confident uncalled declaration is not a caller")
inv={**base,"callerFile":"caller.ts","invocation":{"line":8,"column":4},"siteKind":"declaration"}
assert facts([inv],"node")[0]["caller"]=="caller.ts"
print("EV-N04 binding requires actual invocation metadata")
assert match(want,[])["missing"]==1
print("EV-N05 omitted unknown is a miss")
assert match([],want)["outOfTruthUnknown"]==1 and not match([],want)["extra"]
print("EV-N06 extra unknown remains visible but not a false definite")
alt=facts([{**base,"settings":[{"name":"ca-source","value":"custom"},*base["settings"]]}],"node")
assert len(alt)==2 and match(want,alt)["outOfTruthSettings"]==1
print("EV-N07 unlabeled setting not erased from actual observations")
assert match(want,want+want)["duplicateActual"]==1 and match(want,want+want)["matchedUnknown"]==1
print("EV-N08 duplicate equal evidence never multiplies credit")
ctx={**facts([inv],"node")[0],"value":"disabled"}
assert match([ctx],[{**ctx,"caller":"wrong.ts"}])["wrongCaller"]==1
print("EV-N09 wrong caller cannot match")
assert match([ctx],[ctx,{**ctx,"value":"enabled"}])["conflicting"]==1
print("EV-N10 duplicate contradictory observations fail")

def rejected(row,fragment):
    try: facts([row],"node")
    except ValueError as e: assert fragment in str(e),str(e)
    else: raise AssertionError("malformed metadata accepted")
rejected({k:v for k,v in base.items() if k!="consumer"},"invalid observation")
print("EV-N11 no missing consumer")
rejected({**base,"callerFile":"foreign.ts"},"invocation metadata")
print("EV-N12 caller without invocation rejected")
rejected({**inv,"callerFile":"provider.ts"},"invocation metadata")
print("EV-N13 same-file coordinate is not a cross-file reference")
rejected({**base,"settings":base["settings"]+[{"name":"trust-chain","value":"enabled"}]},"contradictory")
print("EV-N14 contradictory settings in one wire row rejected")
assert score("synthetic","node",{"coverage":"complete","truth":[]},{"coverage":"complete","facts":[ctx]})["status"]=="fail"
print("EV-N15 a false definite cannot yield a passing case")
assert score("synthetic","node",{"coverage":"complete","truth":[]},{"coverage":"unusable"})["tally"] is None
print("EV-N16 unusable is not a clean negative")

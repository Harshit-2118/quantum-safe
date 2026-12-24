"""Validate actual projected metadata and mutated semantic/privacy twins."""
import copy,json,runpy,sys
from pathlib import Path
m=runpy.run_path(str(Path(__file__).resolve().with_name("protocol_detail.py")))
valid=m["valid_protocol_detail"]
values=json.load(sys.stdin)
rows=[]
def check(id,condition):rows.append({"id":id,"state":"pass" if condition else "fail"})
check("PT-DETAIL01-actual",bool(values) and all(valid(v) for v in values))
policy=next(v for v in values if v["kind"]=="policy-declaration" and v["state"]=="declared" and v["configuredGroups"]==["X25519MLKEM768","X25519"])
hop=next(v for v in values if v["kind"]=="hop-declaration" and v["transport"]=="HTTP")
cert=next(v for v in values if v["kind"]=="certificate-declaration")
def rejected(id,value,mutate):
 x=copy.deepcopy(value);mutate(x);check(id,not valid(x))
x=copy.deepcopy(policy);x["configuredGroups"].reverse();check("PT-DETAIL02-order",valid(x) and x!=policy)
rejected("PT-DETAIL03-known-duplicate",policy,lambda x:x["configuredGroups"].append("X25519"))
rejected("PT-DETAIL04-inconsistent-conflict",policy,lambda x:x["disabledGroups"].append("X25519"))
rejected("PT-DETAIL05-negotiated",policy,lambda x:x.update(negotiatedGroup="X25519MLKEM768"))
rejected("PT-DETAIL06-observed",hop,lambda x:x.update(observed=True))
rejected("PT-DETAIL07-private-reference",cert,lambda x:x.update(reference="PRIVATE_REVIEW_CANARY"))
rejected("PT-DETAIL08-hostname-claim",cert,lambda x:x.update(hostnameValidation="valid"))
rejected("PT-DETAIL09-invalid-usage",cert,lambda x:x["usage"].append("opaque"))
rejected("PT-DETAIL10-private-path",policy,lambda x:x.update(path="PRIVATE_REVIEW_CANARY"))
print(json.dumps({"pass":sum(r["state"]=="pass" for r in rows),"fail":sum(r["state"]=="fail" for r in rows),"rows":rows},sort_keys=True))
sys.exit(any(r["state"]!="pass" for r in rows))

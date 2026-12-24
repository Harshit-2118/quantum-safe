"""Validate real protocol worker facts with the scanner-owned advanced model."""
import json
import runpy
import sys

m=runpy.run_path(sys.argv[1])
wire=json.load(sys.stdin)
rows=[]
try:
    report=m["build"](wire["facts"],wire["coverage"])
    restricted=m["restrict"](report)
    cbom=m["cbom"](restricted)
    parsed=m["read_cbom"](json.loads(m["canonical"](cbom)))
    checks={
        "canonical-roundtrip":m["canonical"](parsed)==m["canonical"](cbom),
        "no-endpoint-leak":not any(s in m["canonical"](parsed) for s in ("PRIVATE_CERT_CANARY","same-private-ref","example.invalid")),
        "restricted-site-redacted":all(x.get("position") is None for x in restricted["components"] if "position" in x),
        "policy-preserved":any(x["kind"]=="operation" and x.get("policy",{} ) and x["policy"].get("value")=="disabled" for x in restricted["components"]),
        "certificate-preserved":any(x["kind"]=="certificate" and x["role"]=="leaf" for x in restricted["components"]),
        "source-only-no-runtime":restricted["deploymentEvidence"]=="not-collected" and restricted["score"] is None and restricted["humanReview"]=="pending",
    }
    rows=[{"id":k,"state":"pass" if v else "fail"} for k,v in checks.items()]
except (ValueError,KeyError,TypeError,AssertionError):
    rows=[{"id":"advanced-model-rejects-inventory","state":"fail"}]
print(json.dumps({"pass":sum(r["state"]=="pass" for r in rows),"fail":sum(r["state"]=="fail" for r in rows),"results":rows},sort_keys=True))
sys.exit(1 if any(r["state"]!="pass" for r in rows) else 0)

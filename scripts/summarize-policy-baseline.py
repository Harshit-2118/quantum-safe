"""Join supplied historical evidence to the immutable mini-app truth without treating it as current."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=Path("scripts/fixtures/implementation-mini-apps.json")
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text(encoding="utf-8-sig"))
def keyed(rows, key):
    out={key(x):x for x in rows}
    if len(out)!=len(rows):raise ValueError("duplicate historical evidence")
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    if a.output.resolve().is_relative_to(ROOT):p.error("write outside the scanner tree")
    audit=read(a.input/"windows-audit.json")
    registry=read(a.input/"windows-results.json")
    if (audit["baselinePatchSha256"]!=sha(a.input/"implementation-base.patch") or
        audit["evidenceSha256"]!=sha(a.input/"windows-results.json") or
        audit["scopedIdentity"]!=registry["execution"]["contentSha256"]):
        raise ValueError("historical identity mismatch")
    fixtures=read(ROOT/FIXTURE)["projects"]
    observed=read(a.input/"windows-measurement.json")
    consumer=read(a.input/"windows-mini-apps.json")
    if observed["fixtureSha256"]!=sha(ROOT/FIXTURE) or consumer["fixtureSha256"]!=sha(ROOT/FIXTURE):
        raise ValueError("changed fixture membership")
    expected={(app["id"],u["id"],phase):u[phase] for app in fixtures for u in app["units"] for phase in ("before","after")}
    measured={}
    for lane,evidence in observed["measurements"].items():
        rows=keyed(evidence["results"],lambda row:(row["project"],row["id"],row["snapshot"]))
        if len(rows)!=120 or set(rows)!=expected.keys() or any(v["expected"]!=expected[k] for k,v in rows.items()):
            raise ValueError("historical result does not match frozen truth")
        counts=dict(Counter(r["status"] for r in rows.values()))
        if counts!=evidence["counts"]:raise ValueError("historical per-snapshot totals corrupt")
        measured[lane]=(rows,counts)
    clients=keyed(consumer["rows"],lambda x:x["project"])
    if len(clients)!=12 or set(clients)!={app["id"] for app in fixtures}:
        raise ValueError("historical consumer result incomplete")
    summary=[]
    for app in fixtures:
        code=app["id"]
        c=clients[code]
        baseline=c["comparisons"]["inventory"]["result"]
        changed=[]
        for unit in app["units"]:
            if unit["before"]==unit["after"]:continue
            changed.append({"id":unit["id"],"setting":unit["field"],"lane":unit["lane"],
              **{phase:{k:measured["candidate"][0][code,unit["id"],phase].get(k)
                        for k in ("expected","observed","coverage","status")} for phase in ("before","after")}})
        summary.append({"project":code,"historicalCoverage":{"before":baseline["before"]["incomplete"],
                         "after":baseline["after"]["incomplete"]},
                        "inventoryMode":baseline["mode"],"inventoryCountDelta":baseline["observationDelta"],
                        "inventoryReasons":baseline["reasons"],"expectedPolicyChanges":changed})
    report={"version":1,"provenance":"supplied historical Windows result; not counted as current",
            "registryNativeHistorical":registry["verifiedDistinctNativeLowerBound"],
            "pairedUnits":len(expected)//2,"statuses":{k:v[1] for k,v in measured.items()},
            "consumerCount":len(summary),"allAggregate":all(x["inventoryMode"]=="aggregate" for x in summary),
            "equalInventoryCounts":sum(x["inventoryCountDelta"]==0 for x in summary),"projects":summary,
            "separateManualKdfScope":read(a.input/"windows-kdf.json")}
    with a.output.open("x",encoding="utf-8",newline="\n") as o:
        json.dump(report,o,sort_keys=True,indent=2);o.write("\n")
    print(json.dumps({k:report[k] for k in ("pairedUnits","consumerCount","allAggregate","equalInventoryCounts","statuses")}))
    return 0
if __name__=="__main__":raise SystemExit(main())

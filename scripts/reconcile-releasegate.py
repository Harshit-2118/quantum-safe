"""Reconcile exactly the supplied development history; no frozen data or network."""
import argparse
import csv
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

# Reasoned comparison across fixture implementations, not filename similarity.
# Contract layers differ (request vs response), so only same-layer rows merge.
MERGES = {
 "PYN01": ("RAP01", "regular package relative binding to owned callable"),
 "PYN05": ("RAP03", "regular package public re-export to owned callable"),
 "PYN06": ("RNA03", "competing module and package deny imported authority"),
 "PYN08": ("RNA02", "relative import past virtual root denies authority"),
 "PYN11": ("RNA12", "import authority preserves case-sensitive names"),
 "PYN16": ("RNA16", "conditional package initializer export is not authoritative"),
 "PYN17": ("RNA10", "cyclic local import chain cannot authorize an invocation"),
 "PWR06": ("PWR05", "same v1 raw input-count rejection, different over-limit distance"),
 "PWR41": ("RAD04", "direct-only/project modes share negative over-size file and retained unrelated direct evidence"),
 "PWR24": ("RAD04", "over-size Python file cannot suppress unrelated direct evidence"),
 "WRK-R02": ("PWR07", "invalid UTF-8 request is rejected without source echo"),
 "WRK-R04": ("PWR13", "future v1 version is rejected, never guessed"),
 "WRK-R08": ("PWR26", "invalid Python syntax among valid strings preserves unrelated direct evidence"),
 "WRK-R09": ("PWR01", "versioned valid zero-input success, never transport rejection"),
 "PJC11-V1": ("PYN02", "same namespace-only authority exclusion under v1, legacy remains separate"),
 "PJC27-V1": ("PWR05", "same v1 raw count rejection, legacy remains separate"),
}
# Possible overlaps: deliberately do not certify these additional scenarios.
UNCERTAIN = {
 "RNA19": "Partial overlap with PYN02/PYN03; original corpus includes legacy comparison.",
 "RNA20": "Possible overlap with concrete parent exclusion PYN07.",
 "PYN02": "Partial overlap with RNA19; exact relative namespace authority boundary.",
 "PYN07": "Possible overlap with RNA20; concrete parent blocks child without authority.",
 "PYN12": "Possible overlap with RNA11; skip hint is not an admitted provider lookalike.",
 "PYN15": "Possible overlap with RNA09; proof must separate escaping provider and its exact trigger.",
 "PWR42": "Normalization overlap with RNA04; distinct direct-only unrelated-evidence check not verified as the same scenario.",
 "WRK-R01": "Malformed payload near PWR10, recovery and exact invalid shape not identical.",
 "WRK-R07": "Possible overlap with RAD06; reverse admission assertion uses a different fixture.",
}
HEADER = ["ID","language","category","expected","baseline","candidate","status","test reference"]

def load_prior(path):
    with path.open(encoding="utf-8",newline="") as f:
        reader=csv.DictReader(f)
        rows=list(reader)
        if reader.fieldnames!=HEADER: raise ValueError("historical columns changed")
    ids=[x["ID"] for x in rows]
    if len(ids)!=257 or len(set(ids))!=257 or any(not x or not re.fullmatch(r"[A-Z0-9-]+",x) for x in ids):
        raise ValueError("expected 257 distinct historical IDs")
    if not set(MERGES)|set(UNCERTAIN) <= set(ids) or any(rep not in ids or rep in MERGES for rep,_ in MERGES.values()):
        raise ValueError("unresolved or chained semantic reference")
    if any(not x["expected"] or not x["test reference"] or not x["status"] or None in x for x in rows):
        raise ValueError("incomplete historical record")
    return rows

def semantic(row):
    id=row["ID"]
    if id in MERGES: return "duplicate",MERGES[id][0],MERGES[id][1]
    if id in UNCERTAIN: return "uncertain",id,UNCERTAIN[id]
    if id.startswith("GATE"): return "environment-gate",None,"Whole stack command or availability control, not a unique project."
    if id.startswith("REV"): return "metric-assertion",None,"Artificial evaluator scoring check, not a scanner scenario."
    if id.startswith(("REL-R","RA","RT","PWR","WRK-R")) and not id.startswith(("RAP","RAD")):
        return "contract-check",id,"Explicit admission, worker, or consumer contract check, not counted as an end-to-end attribution scenario."
    if id.startswith("RC"): return "adapter-scenario",id,"CLI behavior through historical adapter; not a verified native development scenario."
    if id in ("RWT11","PJC11","PJC27"): return "frozen-historical",id,"Frozen historical behavior and outcome retained; not a new verified pass."
    if id.startswith(("RAP","RNA","RAD","PYN","TLS-NR")):
        return "scenario",id,"Distinct scoped provider, binding, authority, setting or negative control."
    raise ValueError(f"unclassified historical ID {id}")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("prior",type=Path)
    p.add_argument("rerun",type=Path,help="local-dev JSON from a full independent Python development run")
    p.add_argument("mapping",type=Path)
    p.add_argument("groups",type=Path)
    p.add_argument("--current",type=Path,help="optional full current releasegate benchmark JSON")
    p.add_argument("--gate-status",type=Path,help="optional explicit per-ID statuses from checked current gates")
    a=p.parse_args()
    rows=load_prior(a.prior)
    prior={x["ID"]:x for x in rows}
    def evidence(path):
        obj=json.loads(path.read_text(encoding="utf-8"))
        runs=obj.get("originalPython",obj)["cases"]
        if any(not isinstance(x,dict) or not isinstance(x.get("id"),str) or not isinstance(x.get("status"),str) for x in runs):
            raise ValueError("malformed rerun evidence")
        if any(x["id"] not in prior and not re.fullmatch(r"RWT(?:0[1-9]|1[0-7])",x["id"]) for x in runs):
            raise ValueError("unknown rerun evidence ID")
        ids=[x["id"] for x in runs]
        if len(ids)!=len(set(ids)): raise ValueError("duplicate rerun evidence ID")
        return {x["id"]:x["status"] for x in runs}
    local=evidence(a.rerun)
    if (set(local)&set(prior))!={x for x in prior if x.startswith(("RAP","RNA","RAD")) or x=="RWT11"}:
        raise ValueError("input rerun missing attributed core or historical disagreement")
    if local["RWT11"]!="fail":raise ValueError("supplied historical rerun disagreement absent")
    current=evidence(a.current) if a.current else {}
    if a.gate_status:
        recorded=json.loads(a.gate_status.read_text(encoding="utf-8"))
        if not isinstance(recorded,list):raise ValueError("gate status must be a list of ID/status records")
        seen=set()
        for item in recorded:
            allowed={"pass","pass-adapter","fail","deferred","skipped","unusable"}
            if (not isinstance(item,dict) or set(item)!={"id","status"} or not isinstance(item["id"],str) or
                item["id"] not in prior or item["id"] in seen or not isinstance(item["status"],str) or item["status"] not in allowed):
                raise ValueError("duplicate, unknown, or invalid current gate record")
            key,status=item["id"],item["status"]
            if key in current and current[key]!=status:raise ValueError("current gate conflicts with evaluator outcome")
            seen.add(key)
            current[key]=status
    out=[]
    groups=defaultdict(list)
    for row in rows:
        role,rep,reason=semantic(row)
        sid=f"QS-DEV1:{rep}" if rep else ""
        r=dict(historical_id=row["ID"],scenario_id=sid,representative_id=rep or "",
            classification=role,reason=reason,language=row["language"],expected=row["expected"],
            historical_baseline=row["baseline"],historical_candidate=row["candidate"],
            historical_status=row["status"],historical_local_status=local.get(row["ID"],"not-in-rerun"),
            current_status=current.get(row["ID"],"not-measured"),test_reference=row["test reference"])
        out.append(r)
        if rep: groups[rep].append(r)
    assert len(out)==257 and {r["historical_id"] for r in out}==prior.keys()
    assert all(r["historical_status"]==prior[r["historical_id"]]["status"] for r in out)
    verified=[r["scenario_id"] for r in out if r["classification"]=="scenario" and r["historical_local_status"]=="pass"]
    with a.mapping.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(out[0]),lineterminator="\n");w.writeheader();w.writerows(out)
    report=dict(inputSha256=hashlib.sha256(a.prior.read_bytes()).hexdigest(),rows=len(out),
        classifications=dict(Counter(r["classification"] for r in out)),
        historical=dict(Counter(r["historical_status"] for r in out)),
        current=dict(Counter(r["current_status"] for r in out)),
        independentlyReviewedByHuman=None,
        verifiedHistoricalNativeLowerBound=len(verified),verifiedHistoricalNativeScenarioIds=verified,
        duplicates=[dict(id=f"QS-DEV1:{rep}",representative=rep,
            members=[{"id":r["historical_id"],"reason":r["reason"]} for r in members])
            for rep,members in sorted(groups.items()) if len(members)>1],
        uncertain=[dict(id=r["historical_id"],reason=r["reason"]) for r in out if r["classification"]=="uncertain"])
    a.groups.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(f"{len(out)} historical records; {len(report['duplicates'])} duplicate groups; conservative supplied-native lower bound {len(verified)}")
if __name__=="__main__":main()

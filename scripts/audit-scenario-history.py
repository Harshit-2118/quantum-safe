"""Reconcile supplied historical evidence without converting it to current native credit."""
import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path
import re

def csv_rows(path,key,count):
    with path.open(encoding="utf-8-sig",newline="") as f:rows=list(csv.DictReader(f))
    mapping={r[key]:r for r in rows}
    if len(rows)!=count or len(mapping)!=count or "" in mapping:raise ValueError("invalid count or duplicate historical ID")
    return mapping

def audit(root,directory):
    previous=csv_rows(directory/"prior-cases.csv","ID",257)
    recent=csv_rows(directory/"cases.csv","ID",156)
    old=csv_rows(directory/"reconciliation.csv","historical_id",257)
    if previous.keys()!=old.keys():raise ValueError("historical ID coverage changed")
    columns={"language":"language","expected":"expected","baseline":"historical_baseline","candidate":"historical_candidate",
             "status":"historical_status","test reference":"test_reference"}
    window=json.loads((directory/"windows-eval.json").read_text(encoding="utf-8-sig"))
    win={}
    for row in window["cases"]:
        k=row["id"],row["language"]
        if k in win:raise ValueError("duplicate historical platform results")
        win[k]=dict(status=row["status"],tally=row.get("tally"))
    windows_used=set()
    rows=[]
    duplicate=defaultdict(list)
    def get_ref(r):
        reference=r["test reference"]
        location=reference.partition("#")[0]
        return reference,location.startswith("scripts/") and (root/location).is_file()
    for k,r in previous.items():
        m=old[k]
        if any(r[a]!=m[b] for a,b in columns.items()):raise ValueError("previous reconciliation overwrote historical data")
        kind,rep=m["classification"],m["representative_id"]
        if kind=="duplicate":
            if rep not in old or old[rep]["classification"]=="duplicate" or m["scenario_id"]!=old[rep]["scenario_id"]:
                raise ValueError("dangling or inconsistent duplicate group")
            duplicate[rep].append(dict(id=k,reason=m["reason"]))
        ref,exists=get_ref(r)
        result=win.get((k,r["language"]))
        if result:windows_used.add((k,r["language"]))
        disposition=("case-addressable-awaiting-current-exact-proof" if exists and "#" in ref else
                     "aggregate-member-needs-machine-readable-exact-proof") if kind=="scenario" else "excluded:"+kind
        if kind=="scenario" and not exists:disposition="excluded:missing-executable-reference"
        rows.append(dict(generation="prior",id=k,priorDisposition=kind,classification=disposition,representative=rep or None,
                         testReference=ref,currentNativeCredit=False,sourceExists=exists,windowsHistorical=result,
                         historical={title:r[title] for title in ("language","expected","baseline","candidate","status")}))
    for k,r in recent.items():
        ref,exists=get_ref(r)
        native=r["language"]
        case=k.removesuffix("-"+native.upper())
        platform=win.get((case,native))
        if platform:windows_used.add((case,native))
        cat=r["category"]
        if k in previous:
            category="repeated-member-of-prior-ledger"
            if k=="RWT11":category="persistent-historical-disagreement"
        elif cat in {"worker-transport","portable-ipc","v1-conformance","availability-gate","cli-boundary"} or k.startswith("RG-D"):
            category="contract-or-availability-not-attribution"
        elif cat=="native-binder":category="aggregate-member-needs-machine-readable-exact-proof"
        elif case.startswith(("RGM","RGN")) and exists:category="case-addressable-awaiting-current-exact-proof"
        else:category="unclassified"
        if category=="unclassified":raise ValueError("unclassified recent row")
        rows.append(dict(generation="releasegate",id=k,priorDisposition=None,classification=category,representative=k if k in previous else None,
                         testReference=ref,currentNativeCredit=False,sourceExists=exists,windowsHistorical=platform,
                         historical={title:r[title] for title in ("language","expected","baseline","candidate","status")}))
    if len(duplicate)!=14:raise ValueError("historical duplicate group count changed")
    groups=[dict(representative=k,members=sorted(v,key=lambda x:x["id"])) for k,v in sorted(duplicate.items())]
    return dict(version=1,counts=dict(prior=len(previous),recent=len(recent),windowsExactResults=len(win),windowsMapped=len(windows_used),
           windowsUnmapped=len(set(win)-windows_used),historicLowerBound=30,currentLowerBoundFromImportedHistory=0),
           priorClassificationCounts=dict(Counter(x["classification"] for x in old.values())),
           nativeHistoricalOnly=True,classificationCounts=dict(Counter(x["classification"] for x in rows)),
           duplicateGroups=groups,corrections=[
            {"id":"RWT11","rule":"Preserve fail as historical independent disagreement; v1 conformance is a separate contract."},
            {"id":"RAD04/PWR24/PWR41","rule":"Keep historical group. RAD04 checks multibyte sizing, PWR24 checks ASCII, and PWR41 uses direct-only transport. Treat as boundary controls instead of evidence of three distinct attribution scenarios."},
            {"id":"RGC03","rule":"Windows OS-specific skip cannot be replaced by the portable symlink-policy test."},
            {"id":"TLS-NR/TLS-NG","rule":"Historical suite-level aggregate prints are not exact member results."},
            {"id":"PJC11/PJC27","rule":"Historical and v1 outcomes remain separate."}],
           inputSha256={f.name:hashlib.sha256(f.read_bytes()).hexdigest() for f in (directory/"prior-cases.csv",
             directory/"cases.csv",directory/"reconciliation.csv",directory/"windows-eval.json")},rows=rows)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path);p.add_argument("input",type=Path);p.add_argument("output",type=Path)
    a=p.parse_args()
    if a.output.resolve().is_relative_to(a.root.resolve()):p.error("audit output must be outside scanner sources")
    report=audit(a.root,a.input)
    a.output.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report["counts"],sort_keys=True))

if __name__=="__main__":main()

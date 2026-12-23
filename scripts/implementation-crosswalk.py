"""Offline historian: corroborate the supplied 186-case input, audit canonical overlaps,
and join optional measured current states without carrying historical credit forward."""
import argparse
import csv
import hashlib
import json
from collections import Counter,defaultdict
from pathlib import Path

def read(p):return json.loads(p.read_text(encoding="utf-8-sig"))
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def csvread(p):
    with p.open(encoding="utf-8-sig",newline="") as f:return list(csv.DictReader(f))
def keyed(rows, key):
    out={r[key]:r for r in rows}
    if len(rows)!=len(out) or "" in out:raise ValueError("duplicate or invalid member ID")
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path)
    p.add_argument("root",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("--current",type=Path)
    p.add_argument("--delta",type=Path)
    p.add_argument("--summary",type=Path)
    p.add_argument("--challenge",type=Path,help="optional exact current separate challenge receipt")
    a=p.parse_args()
    d=a.input
    if a.output.resolve().is_relative_to(a.root.resolve()):p.error("output outside scanner root required")
    if bool(a.current)!=bool(a.delta):p.error("provide both current results and actual delta bytes")
    prior=csvread(d/"historical-crosswalk.csv")
    prior_ix={(r["cohort"],r["id"]):r for r in prior}
    groups=Counter(r["cohort"] for r in prior)
    if len(prior_ix)!=502 or groups!={"baseline-registry":89,"prior-ledger":257,"release-gate":156}:
        raise ValueError("legacy crosswalk membership changed")
    audit=read(d/"windows-audit.json")
    measured_file=d/"windows-results.json"
    measured=read(measured_file)
    if (sha(d/"coverage-base.patch")!=audit["inputPatchSha256"] or sha(measured_file)!=audit["windowsResultsSha256"]
        or measured["execution"]["contentSha256"]!=audit["scopedSourceSha256"]):
        raise ValueError("historical scoped source or supplied evidence digest mismatch")
    started=keyed(csvread(d/"windows-scenarios.csv"),"id")
    legacy=keyed(measured["cases"],"id")
    if len(started)!=186 or started.keys()!=legacy.keys():raise ValueError("historic registry missing or repeated inputs")
    for key,r in started.items():
        for property in ("language","status","representative"):
            if r[property]!=legacy[key][property]:raise ValueError("supplied CSV contradicts exact historical result")
        if r["representative"] not in started:raise ValueError("missing prior representative")
    controls=keyed(measured["additionalRegressionControls"],"id")
    if set(controls)!={"COV-P24","COV-P28","COV-P46"}:raise ValueError("historic Python control population mismatch")
    node=read(a.root/"scripts/fixtures/evidence-node.json")
    node=node["cases"] if isinstance(node,dict) else node
    node_aux={r["id"]:r for r in node if int(r["id"].removeprefix("EVD-N"))>=13}
    if len(node_aux)!=14:raise ValueError("expected fourteen supplementary Node controls")
    original_ch=keyed(read(d/"jwt-challenge.json")["cases"],"id")
    independent=keyed(read(Path(__file__).with_name("fixtures")/"implementation-independent-python.json"),"id")
    pairs=read(Path(__file__).with_name("fixtures")/"implementation-overlap-review.json")
    if len(pairs)<24:raise ValueError("insufficient audit pair decisions")
    ids={r["id"] for r in prior}|started.keys()|controls.keys()|node_aux.keys()|original_ch.keys()|independent.keys()|{"C07"}
    pair_notes=defaultdict(list)
    for x,y,kind,reason in pairs:
        if x==y or x not in ids or y not in ids:raise ValueError("unknown overlapping pair member")
        pair_notes[x].append((y,kind,reason));pair_notes[y].append((x,kind,reason))
    if not {f"EMX{x:02}" for x in range(1,9)}<=pair_notes.keys():raise ValueError("missing mixed component audit")
    final={}
    auxiliary={}
    if a.current:
        final_doc=read(a.current)
        bound=final_doc["execution"]["artifacts"]["deltaSha256"]
        if sha(a.delta)!=bound or final_doc["revision"]!=bound:raise ValueError("stale current result")
        final=keyed(final_doc["cases"],"id")
        more=[*final_doc.get("additionalRegressionControls",[]),
              *final_doc.get("legacyNodeControls",{}).get("controls",[])]
        auxiliary=keyed(more,"id")
        if "legacyNodeControls" in final_doc and not node_aux.keys()<=auxiliary.keys():
            raise ValueError("current legacy auxiliary controls absent")
        if not controls.keys()<=auxiliary.keys():raise ValueError("current Python overlap controls absent")
        if final_doc["totals"]["passed"]!=sum(r["status"]=="pass" for r in final.values()):
            raise ValueError("current totals do not match member states")
    challenges={}
    if a.challenge:
        source=read(a.challenge)
        if not a.current or source.get("version")!=1 or {s["name"] for s in source["suites"]}!={"first","second"}:
            raise ValueError("separate challenge needs exact current revision")
        for suite in source["suites"]:
            ids=original_ch.keys() if suite["name"]=="first" else independent.keys()
            fixture="coverage-independent-python.json" if suite["name"]=="first" else "implementation-independent-python.json"
            latest=suite["candidate"]
            if (latest["workerSha256"]!=sha(a.root/"src/lib/python-flow.py") or
                latest["fixtureSha256"]!=sha(a.root/"scripts/fixtures"/fixture) or
                latest["harnessSha256"]!=sha(a.root/"scripts/test-coverage-independent-python.py") or
                latest["fidelity"]!="native-cpython-ast"):
                raise ValueError("stale separate challenge observation")
            observed=keyed(latest["cases"],"id")
            if observed.keys()!=ids:raise ValueError("separate challenge identities disagree")
            challenges.update(observed)
    records=[]
    def append(cohort,id,reference,rowstate,why,metadata=None,credit=False,map_id=None,aux=False,challenge=False):
        m=metadata or {}
        cur=challenges if challenge else auxiliary if aux else final
        k=map_id if map_id is not None else id
        status=cur.get(k,{}).get("status","not-measured-current")
        canonical=reference
        for target,decision,_ in pair_notes[id]:
            if (id,target) in {("IMP-CH03","COV-CH08"),("IMP-CH02","IMP-CH01"),("COV-P46","C07")}:
                canonical="QS-DEV1:"+target
        records.append(dict(cohort=cohort,priorId=id,currentId=k if status!="not-measured-current" else "",
            canonicalId=canonical,language=m.get("language",""),provider=m.get("provider",""),
            operation=m.get("operation",""),scope=m.get("scope",""),sourceProperty=m.get("sourceProperty",""),
            outcomeClass=m.get("outcomeClass",""),capability=m.get("capability",""),
            expected=m.get("expected",""),fixture=m.get("fixture",m.get("sourceReference","")),
            historicalStatus=rowstate,currentStatus=status,currentCredited="yes" if credit and status=="pass" else "no",
            exclusionReason=why,reviewStatus=m.get("review","internal-audit"),pairs=json.dumps(pair_notes[id],ensure_ascii=False,separators=(",",":"))))
    for r in sorted(prior,key=lambda r:(r["cohort"],r["id"])):
        append("prior:"+r["cohort"],r["id"],r["canonicalId"],r["historicalStatus"],
               r["reason"]+" Supplied earlier crosswalk; never separately counted.",r,
               map_id="COV-K01" if r["id"]=="EVD-N06" else r["id"])
    for id,r in sorted(started.items()):
        rep=r["representative"]
        append("installed-historical-186",id,"QS-DEV1:"+rep,r["status"],
               "Prior dispute retained." if r["status"]=="disputed" else "Prior installed run stored separately; only exact current representative pass can count.",r,
               credit=id==rep and r["status"]!="disputed")
    for id,r in sorted(controls.items()):
        append("python-overlap-control",id,"",r["status"],r["exclusion"],{"language":"python","fixture":"scripts/fixtures/coverage-python-truth.json"},aux=True)
    for id,c in sorted(node_aux.items()):
        append("node-supplementary-control",id,"","not-per-case-exported",
               "Required legacy assertion only; verify current exact receipt. No distinct scanner case.",
               {"language":"node","fixture":"scripts/fixtures/evidence-node.json","sourceProperty":c["description"]},aux=True)
    for id,r in sorted(original_ch.items()):
        append("first-independent-challenge",id,"QS-DEV1:"+id,r["status"],
               "Separate internal challenge, never pooled into registry measurement.",{"language":"python","fixture":"scripts/fixtures/coverage-independent-python.json"},challenge=True)
    for id,r in sorted(independent.items()):
        append("second-independent-challenge",id,"QS-DEV1:"+id,"not-in-Windows-run","Separate internal challenge; current results carry no registry credit; see challenge.json for measured facts.",
               {"language":"python","provider":r["provider"],"fixture":"scripts/fixtures/implementation-independent-python.json",
                "sourceProperty":r["sourceProperty"],"expected":json.dumps(r["expected"],sort_keys=True)},challenge=True)
    for id,r in sorted(final.items()):
        if id not in started:
            append("current-added",id,"QS-DEV1:"+r["representative"],"not-in-starting-registry",
                   "No current credit unless an exact native representative pass.",r,credit=id==r["representative"])
    with a.output.open("w",encoding="utf-8",newline="") as f:
        w=csv.DictWriter(f,fieldnames=list(records[0]),lineterminator="\n");w.writeheader();w.writerows(records)
    counts=dict(crosswalkRows=len(records),pairsReviewed=len(pairs),historicalWindowsPasses=measured["verifiedDistinctNativeLowerBound"],
                historicalWindowsStatuses=dict(Counter(x["status"] for x in legacy.values())),
                historicalCreditedToCurrent=0,currentComparable=len(final.keys()&started.keys()),
                currentCredits=sum(x["currentCredited"]=="yes" for x in records))
    if a.current:
        counts["currentComparableTransitions"]=dict(Counter(
            f'{legacy[i]["status"]}->{final[i]["status"]}' for i in sorted(final.keys()&started.keys())))
        counts["currentRegistryStatuses"]=dict(Counter(r["status"] for r in final.values()))
        counts["currentOutcomeClasses"]=final_doc.get("byExpectedOutcome",[])
        counts["currentByLanguageCapability"]=final_doc.get("byLanguageCapability",[])
        counts["currentIndependentlyReviewed"]=final_doc["totals"]["independentlyReviewed"]
    if a.summary:a.summary.write_text(json.dumps(counts,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps(counts,sort_keys=True))

if __name__=="__main__":main()

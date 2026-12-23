"""Merge already scoped baseline/candidate evidence without promoting an alternate validator."""
import argparse
import json
from collections import Counter
from pathlib import Path

EXPECTED={"semantic":("6d4a3914493290ace2353fa89a5e88496ea967ad0ed9f23f7f589a636c7d5fc8",42),
          "independent":("51b0fdad7179a5a7d90c1f5563d1f8f6cc4f56ab7f347ecd4b769802c2bef5cc",12)}
IDENT={"PD-A22","PD-H07"}
def read(p):return json.loads(Path(p).read_text(encoding="utf-8"))
def suites(data):
    out={}
    for group in data["rows"]:
        name=group["suite"]
        if name not in EXPECTED or name in out:raise ValueError("wrong suite")
        digest,n=EXPECTED[name]
        rows=group["cases"];index={r["id"]:r for r in rows}
        if group["fixtureSha256"]!=digest or len(rows)!=n or len(index)!=n:raise ValueError("wrong truth or membership")
        out[name]=index
    if out.keys()!=EXPECTED.keys():raise ValueError("missing suite")
    return out
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline");p.add_argument("candidate");p.add_argument("output",type=Path)
    p.add_argument("--boundary",help="optional actual validator seam proof")
    a=p.parse_args()
    before,after=read(a.baseline),read(a.candidate)
    b,c=suites(before),suites(after)
    suites_out=[]
    for name in EXPECTED:
        if b[name].keys()!=c[name].keys():raise ValueError("nonmatching case population")
        group=[]
        for id,entry in sorted(c[name].items()):
            if entry["baseline"]!=b[name][id]["baseline"]:raise ValueError("baseline producer disagreement")
            group.append(entry)
        t=dict(Counter(x["candidate"] for x in group))
        suites_out.append(dict(suite=name,fixtureSha256=EXPECTED[name][0],scopedCases=len(group),outcomes=t,
             missed=sum(x.get("missed",False) for x in group),unsupportedRemediation=sum(x.get("unsupportedRemediation",False) for x in group),
             falsePositive=sum(x.get("falsePositive",False) for x in group),cases=group))
    bridge=None
    if a.boundary:
        bridge=read(a.boundary)
        if (bridge["fidelity"] not in ("alternate-draft7","installed-native") or bridge["policyDiff"] is not True
            or {x["id"] for x in bridge["cases"]}!=IDENT or len(bridge["cases"])!=2):
            raise ValueError("unexpected input validation proof")
    if a.output.exists():p.error("choose a fresh output")
    doc=dict(version=1,scope="independent internal development challenge; no population accuracy claims",
             pureModuleFidelity=after["fidelity"],runtime=after["runtime"],artificialControls=after["artificialControls"],
             nativeAjvUnverified=(bridge is None or bridge["fidelity"]!="installed-native"),
             suites=suites_out,inputConsumerControls=bridge)
    a.output.write_text(json.dumps(doc,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps([{"suite":s["suite"],"outcomes":s["outcomes"]} for s in suites_out],sort_keys=True))
    return int(any(x["outcomes"].get("fail") or x["outcomes"].get("unusable-fixture") for x in suites_out))
if __name__=="__main__":raise SystemExit(main())

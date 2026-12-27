"""Source-first B reconciliation after externally sealed neutral review.
Requires explicit source seal and prior handoff evidence; does not modify either.
"""
import collections
import hashlib
import json
import pathlib
import sys

def readl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main(handoff, first, out):
    first=pathlib.Path(first)
    handoff=pathlib.Path(handoff)
    out=pathlib.Path(out)
    ledger=first/"detail-configproof-skeptic-source.jsonl"
    seal=json.loads((first/"configproof-skeptic-seal.json").read_text())
    assert seal["sourceOnly"] and seal["ledgerSha256"]==sha(ledger)
    assert seal["queueSha256"]==sha(handoff/"configuration-queue.jsonl")
    assert seal["manifestSha256"]==sha(handoff/"expansion.json")
    source=readl(ledger)
    q=readl(handoff/"configuration-queue.jsonl")
    labels={r["id"]:r for r in readl(handoff/"prior/detail-v3-labels.jsonl")}
    prior_rows=readl(handoff/"prior/detail-jsbench-site-ledger.jsonl")
    prior={(r["mode"],r["reference"]["id"]):r for r in prior_rows}
    predictions=readl(handoff/"prior/detail-jsbench-prediction-ledger.jsonl")
    old_review={r["id"]:r for r in readl(handoff/"prior/detail-jsbench-source-review.jsonl")}
    assert len(source)==len(q)==26
    assert {r["id"] for r in q}=={r["id"] for r in source}
    category={
        "key-constraint":"key-validation-syntax","jwk-constraint":"key-validation-syntax",
        "algorithm-allowlist":"algorithm-policy-syntax","key-algorithm-map":"algorithm-policy-syntax",
        "algorithm-curve-map":"algorithm-policy-syntax","salt-length":"key-constraint-syntax"
    }
    records=[]
    for row in source:
        label=labels[row["id"]]
        assert label["inclusion"]=="eligible" and label["evidenceTier"]=="source-only" and label["operation"]=="configuration"
        assert label["provenance"]["sha256"]==row["sourceSha256"]
        assert all(row[k]==label[k] for k in ("file","start","end","anchorStart","anchorEnd"))
        for mode in ("isolated","project"):
            s=prior[(mode,row["id"])]
            field=s["reference"]["fields"]["configuration"]
            assert field["state"]=="supported" and field["value"]==category[row["category"]]
            assert s["reference"]["raw"]=={"span":[row["start"],row["end"]],"selector":[row["anchorStart"],row["anchorEnd"]],"unit":"cp"}
            candidates=[p for p in predictions if p["mode"]==mode and p["file"]==row["file"] and p["sourceSha256"]==row["sourceSha256"]]
            same_span=[p for p in candidates if p["projected"]["start"]==row["start"] and p["projected"]["end"]==row["end"]]
            exact=[p for p in same_span if p["projected"]["anchorStart"]==row["anchorStart"] and p["projected"]["anchorEnd"]==row["anchorEnd"]]
            point=[p for p in candidates if p["projected"]["locationKind"]=="point" and row["start"]<=p["projected"]["start"]<row["end"]]
            selector=[p for p in candidates if p["projected"]["anchorStart"]==row["anchorStart"] and p["projected"]["anchorEnd"]==row["anchorEnd"]]
            disposition="no-exact-native-prediction-span-in-prior-projection"
            if exact:
                assert all(p["diagnostic"]["fields"]["configuration"]["state"]=="unavailable" for p in exact)
                disposition="exact-native-configuration-prediction-old-projection-withheld"
            elif point:
                disposition="text-point-only-not-exact-configuration"
            assert len(selector)==len(exact)
            records.append({"id":row["id"],"mode":mode,"split":row["split"],"file":row["file"],"category":row["category"],"relation":row["relation"],"operation":row["operation"],"expectedOldConfiguration":field["value"],"historicalCategory":old_review[row["id"]]["historicalCategory"],"exactPredictionIds":[p["id"] for p in exact],"sameSpanPredictionIds":[p["id"] for p in same_span],"withinTextPointIds":[p["id"] for p in point],"oldEndpoint":"unmatched","oldReason":disposition,"remainingBlocker":row["blocker"],"counterexample":row["counterexample"],"sourceTier":"source-only","humanReview":"pending"})
    assert len(records)==52
    totals={mode:dict(collections.Counter(r["oldReason"] for r in records if r["mode"]==mode)) for mode in ("isolated","project")}
    overlap=dict(collections.Counter(r["historicalCategory"] for r in records if r["mode"]=="project"))
    assert overlap=={"authenticated-source-metadata-required":25,"expectation-disputed":1}
    assert all(totals[mode]=={"no-exact-native-prediction-span-in-prior-projection":22,"text-point-only-not-exact-configuration":3,"exact-native-configuration-prediction-old-projection-withheld":1} for mode in totals)
    out.mkdir(parents=True,exist_ok=True)
    output=out/"detail-configproof-skeptic-reconciliation.jsonl"
    with output.open("x",encoding="utf-8",newline="\n") as f:
        for x in records: f.write(json.dumps(x,sort_keys=True)+"\n")
    print(json.dumps({"sourceRows":len(source),"modeRows":len(records),"overlap":overlap,"totals":totals,"ledgerSha256":sha(output),"sealSha256":sha(first/"configproof-skeptic-seal.json")},sort_keys=True))

if __name__=="__main__":
    main(*sys.argv[1:])

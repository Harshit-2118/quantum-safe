#!/usr/bin/env python3
"""Reconcile previous source labels without rewriting them; consumes sealed source-first evidence."""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
from pathlib import Path

def digest(b): return hashlib.sha256(b).hexdigest()
def load_rows(p):
    data=p.read_bytes()
    if len(data)>32*1024*1024: raise ValueError("row bytes bound")
    result=[json.loads(line,object_pairs_hook=unique_obj) for line in data.splitlines() if line]
    if len(result)>150000: raise ValueError("row count bound")
    return result
def unique_obj(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError("duplicate JSON key")
        result[key]=value
    return result
def index(rows):
    result={}
    for row in rows:
        key=row["id"]
        if not isinstance(key,str) or key in result: raise ValueError("duplicate identity")
        result[key]=row
    return result
def require(test, msg):
    if not test: raise ValueError(msg)
def commit_json(p,rows):
    with p.open("x",encoding="utf-8",newline="\n") as f:
        for row in rows: f.write(json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n")
def category(row,label):
    if row["providerAuthority"] in ("public-lexical","public-const-receiver"):
        return "single-ast"
    if (label["evidenceTier"]=="source-only" and label["provider"].startswith("node:internal/crypto/")
        and row["exactCallSelector"] and row["requestKind"]!="local-function"):
        return "expectation-disputed"
    return "authenticated-source-metadata-required"
canonical={
    # Terminology mapping of the independent source-first operation tuples to
    # closed benchmark semantic fields. No prediction participates here.
    ("mac-create","HMAC","initialization"):("mac","HMAC","creation"),
    ("mac-update","HMAC","update"):("mac","HMAC","update"),
    ("mac-digest","HMAC","finalization"):("mac","HMAC","finalization"),
    ("constant-time-compare","generic-compare","comparison"):("constant-time-compare","constant-time-compare","comparison"),
}
def source_reference(row):
    key=(row["operation"],row["family"],row["role"])
    if key==(None,None,None): return None
    require(key in canonical,"unexpected canonical source tuple")
    require(row["exactCallSelector"] and row["providerAuthority"] in ("public-const-receiver","public-lexical"),"source authority prerequisites")
    op,family,role=canonical[key]
    return {"operation":op,"family":family,"role":role,"qualification":"public-source-api-only","basis":"independent-first-seal-source-tuple",
            "rawTuple":{"operation":key[0],"family":key[1],"role":key[2]},"provider":"node:crypto",
            "providerAuthority":row["providerAuthority"],"authenticatedAuthority":"not-established"}
def proposal(row, field, original, proposed, rationale):
    payload={"label":row["id"],"field":field,"original":original,"proposed":proposed}
    cid="JSB-P-"+digest(json.dumps(payload,sort_keys=True,separators=(",",":")).encode())[:24]
    return {"id":cid,**payload,"file":row["file"],"split":row["split"],"sourceSha256":row["sourceSha256"],
            "span":[row["start"],row["end"]],"selector":[row["anchorStart"],row["anchorEnd"]],"basis":row["attributeSources"],
            "rationale":rationale,"counterexample":row["adverseExample"],"reproducibleCheck":"jsbench-source-census.mjs then jsbench-source-reconcile.py; exact sealed source ID and coordinates",
            "status":"pending-human-review","legacyMutation":False}
def review(row,label,previous):
    require(label["inclusion"]=="eligible","ineligible queue label")
    for field in ("file","start","end","anchorStart","anchorEnd"): require(row[field]==label[field],"reference identity/span mismatch")
    require(label["provenance"]["sha256"]==row["sourceSha256"],"reference source hash")
    require(previous["id"]==row["id"] and previous["file"]==row["file"] and previous["split"]==row["split"],"historical identity")
    ref={k:label[k] for k in ("provider","operation","family","role","evidenceTier")}
    cls=category(row,label)
    proposals=[]
    sr=source_reference(row)
    if sr and sr["role"]!=ref["role"]:
        proposals.append(proposal(row,"role",ref["role"],sr["role"],"The exact API call has this role; the enclosing verification workflow is separate context, not the call's direct role."))
    if cls=="expectation-disputed":
        proposals.append(proposal(row,"provider/caller/request",ref["provider"],
                                  {"callerCopyAssociation":row["callerAttribution"],"lexicalRequest":row["requestedModule"],"requestKind":row["requestKind"],"authenticatedProvider":None},
                                  "Distinguish the historical caller or provider spelling from the literal requested module or unresolved receiver. A spelling or copied file cannot authenticate an internal loader."))
    role_diff=False if not sr else sr["role"]!=ref["role"]
    observed={"id":row["id"],"file":row["file"],"split":row["split"],"sourceSha256":row["sourceSha256"],"admittedPath":row["admittedPath"],
              "start":row["start"],"end":row["end"],"anchorStart":row["anchorStart"],"anchorEnd":row["anchorEnd"],"coordinateContract":row["coordinateContract"],
              "reference":ref,"sourceReference":sr,"sourceIntent":row["sourceIntent"],"sourceObstacle":row["primaryObstacle"],"historicalCategory":previous["category"],
              "independentCategoryRule":cls,"categoryAgreement":cls==previous["category"],"requestKind":row["requestKind"],"requestedModule":row["requestedModule"],
              "providerAuthority":row["providerAuthority"],"authenticatedAuthority":"not-established","callerAttribution":row["callerAttribution"],
              "configurationContext":row["configurationContext"],"attributeSources":row["attributeSources"],"missingEvidence":row["missingEvidence"],
              "selectorTokenSha256":row["selectorTokenSha256"],"exactCallSelector":row["exactCallSelector"],"spanRelation":row["spanRelation"],
              "adverseExample":row["adverseExample"],"proposalIds":[p["id"] for p in proposals],
              "endpointDecisions":{"legacyStrict":"unchanged-original-label","source":"supported-proposed-diagnostic" if sr else "unsupported",
                                   "lexicalProvider":"supported-lexical" if sr else "unavailable",
                                   "packageAuthority":"unavailable", "caller":"supplied-copy-association-only",
                                   "configuration":"static-source-structure-only" if row["configurationContext"] else "unavailable",
                                   "runtimeReachability":"unavailable", "uncertainty":"pending-human" if proposals or not sr else "runtime-unverified"},
              "originalRoleDispute":role_diff,
              "exposure":"post-source-first-seal; original labels and prior categories now visible",
              "humanReview":"pending"}
    return observed,proposals
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--input",type=Path,required=True);ap.add_argument("--first",type=Path,required=True);ap.add_argument("--out",type=Path,required=True);args=ap.parse_args()
    root=args.input.resolve(strict=True); first=args.first.resolve(strict=True); out=args.out.resolve()
    require(root not in out.parents and root!=out and first not in out.parents and first!=out,"outputs must be sibling to inputs/seal")
    sealrows=load_rows(first/"detail-jsbench-source-seal.jsonl");require(len(sealrows)==1,"seal count");seal=sealrows[0]
    require(seal["version"]==1,"seal version")
    expected_members={"detail-jsbench-source-sites.jsonl","detail-jsbench-source-census.jsonl","detail-jsbench-source-files.jsonl","detail-jsbench-source-admission.jsonl"}
    require(set(seal["members"])==expected_members,"seal members")
    for key,expected in seal["members"].items(): require(digest((first/key).read_bytes())==expected,"first seal member changed")
    require(set(seal["inputDigests"])=={"expansion.json","split.json","js-queue.jsonl"},"input seal key set")
    for key,expected in seal["inputDigests"].items():require(digest((root/key).read_bytes())==expected,"first seal input changed")
    rows=index(load_rows(first/"detail-jsbench-source-sites.jsonl")); prior=index(load_rows(root/"prior/detail-jsproof-feasibility.jsonl")); labels=index(load_rows(root/"history/detail-v3-labels.jsonl"))
    queue=index(load_rows(root/"js-queue.jsonl"))
    require(set(rows)==set(queue)==set(prior) and len(rows)==123,"exact queue partition")
    coverage=collections.Counter(x["inclusion"] for x in labels.values())
    require(coverage["eligible"]==315 and len(labels)==479,"original denominator")
    result=[]; proposals=[]
    for rid,row in sorted(rows.items()):
        q=queue[rid]
        for k in ("id","file","split","sourceSha256","start","end","anchorStart","anchorEnd"):require(q[k]==row[k],"queue identity mismatch")
        r,p=review(row,labels[rid],prior[rid]);result.append(r);proposals.extend(p)
    require(len({p["id"] for p in proposals})==len(proposals),"proposal duplication")
    require(all(x["categoryAgreement"] for x in result),"prior category disagreement; do not force")
    out.mkdir(parents=False)
    commit_json(out/"detail-jsbench-source-review.jsonl",result)
    commit_json(out/"detail-jsbench-source-proposals.jsonl",proposals)
    groups=collections.Counter((x["sourceObstacle"],x["historicalCategory"]) for x in result)
    summary={"version":1,"siteCount":len(result),"categories":dict(collections.Counter(x["independentCategoryRule"] for x in result)),
             "categoryAgreement":sum(x["categoryAgreement"] for x in result),"crossTab":[{"sourceObstacle":a,"historicalCategory":b,"count":n} for (a,b),n in sorted(groups.items())],
             "sourceReferenceSupport":sum(x["sourceReference"] is not None for x in result),"roleDisputes":sum(x["originalRoleDispute"] for x in result),
             "proposals":len(proposals),"proposalsByField":dict(collections.Counter(p["field"] for p in proposals)),
             "humanReviewPending":True,"originalLabels":len(labels),"originalEligible":coverage["eligible"],"otherEligible":coverage["eligible"]-len(result),
             "firstSealSha256":digest((first/"detail-jsbench-source-seal.jsonl").read_bytes()),
             "originalLabelsSha256":digest((root/"history/detail-v3-labels.jsonl").read_bytes()),
             "priorFeasibilitySha256":digest((root/"prior/detail-jsproof-feasibility.jsonl").read_bytes()),
             "limits":"Support is source-copy lexical proof and static structure only. Privileged runtime authority and effective policy not established. No strict tier or label mutation."}
    commit_json(out/"detail-jsbench-source-review-summary.jsonl",[summary]); print(json.dumps(summary,sort_keys=True))
if __name__=="__main__":main()

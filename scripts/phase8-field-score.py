#!/usr/bin/env python3
"""Phase8 independent field-accounting; no detector imports or truth generation.
Inputs are private reconciled source labels and actual predictions. Outputs opaque
IDs and state/reason only. Geometry is exact and role-specific per frozen policy.
"""
from __future__ import annotations
from collections import Counter, defaultdict
import argparse, hashlib, json
from pathlib import Path

POLICY=Path(__file__).with_name("phase8-field-policy.json")
def require(ok, message):
    if not ok: raise ValueError(message)
def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate-json-field");d[k]=v
    return d
def read(path):
    return json.loads(Path(path).read_bytes(),object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite")))
def utf16_len(s):return len(s.encode("utf-16-le"))//2
def codepoint_span(source, start, end):
    require(type(start) is int and type(end) is int and 0<=start<end<=len(source),"invalid-codepoint-span")
    return utf16_len(source[:start]),utf16_len(source[:end])
def line_start(source,line,column):
    require(type(line) is int and type(column) is int and line>=1 and column>=1,"invalid-coordinate")
    # JS newline handling: CRLF counts once, bare CR/LF and U+2028/2029 once.
    import re
    lines=list(re.finditer(r"\r\n|[\r\n\u2028\u2029]",source))
    require(line<=len(lines)+1,"line-outside-source")
    start=0 if line==1 else lines[line-2].end()
    end=lines[line-1].start() if line<=len(lines) else len(source)
    units=utf16_len(source[start:end])
    require(column<=units+1,"column-outside-line")
    # Reject a coordinate in the middle of a surrogate pair.
    raw=source[start:end].encode("utf-16-le"); boundary=(column-1)*2
    require(boundary==len(raw) or not 0xDC00<=int.from_bytes(raw[boundary:boundary+2],"little")<=0xDFFF,"split-surrogate")
    return utf16_len(source[:start])+column-1
def geometry(row, command):
    start,end=row.get("start"),row.get("end")
    if type(start) is not int or start<0:return None
    if command=="ordinary":return (start,)
    if type(end) is not int or end<=start:return None
    return (start,end)
def _complete(row,fields):return all(row.get(x) is not None and row.get(x)!="" for x in fields)
def _key(row,fields,command):
    g=geometry(row,command)
    if g is None or not _complete(row,fields):return None
    return (row["fileId"],*g,*(row[k] for k in fields))
def compare(labels,preds,endpoint,command,mode,policy=None):
    policy=policy or read(POLICY)
    fields=policy["endpoints"][endpoint]
    require(command in {"ordinary","optional","configuration"},"invalid-command")
    require(mode in {"isolated","project","scale"},"invalid-mode")
    require((endpoint=="configuration")== (command=="configuration"),"endpoint-command mismatch")
    L={};P={}
    for row in labels:
        lid=row["labelId"];require(lid not in L,"duplicate-label-id");require(row.get("state") in {"positive","negative","unknown","excluded"},"invalid-label-state")
        L[lid]=row
    for row in preds:
        pid=row["predId"];require(pid not in P,"duplicate-prediction-id");P[pid]=row
    positives=defaultdict(list);negatives=defaultdict(list);unknown=defaultdict(list);roles=defaultdict(list)
    # Role-level comparison is available only when all role fields are explicit.
    rolefields=policy["endpoints"]["operation"] if endpoint!="configuration" else fields
    outcomes=[]; used=set(); state={}
    def note_label(lid,kind,reason,pid=None):
        state[lid]=kind;outcomes.append({"kind":"label","id":lid,"state":kind,"reason":reason,**({"pair":pid} if pid else {})})
    def note_pred(pid,kind,reason,lid=None):
        outcomes.append({"kind":"prediction","id":pid,"state":kind,"reason":reason,**({"pair":lid} if lid else {})})
    for lid,row in sorted(L.items()):
        key=_key(row,fields,command);rkey=_key(row,rolefields,command)
        if row["state"]=="excluded":note_label(lid,"excluded","source-exclusion");continue
        if row["state"]=="unknown" or key is None:
            note_label(lid,"unknown","unproved-truth-field-or-geometry")
            if rkey is not None:unknown[rkey].append(lid)
            continue
        if row["state"]=="negative":
            negatives[key].append(lid);continue
        positives[key].append(lid)
        if rkey is not None:roles[rkey].append(lid)
    seen_pred=defaultdict(list)
    for pid,row in sorted(P.items()):
        key=_key(row,fields,command)
        if key is not None:seen_pred[key].append(pid)
    for key,lids in sorted(positives.items(),key=lambda x:repr(x[0])):
        # A reviewed negative of the same complete key conflicts with positive truth.
        if len(lids)!=1 or key in negatives:
            for lid in lids:note_label(lid,"ambiguous","duplicate-or-conflicting-label")
            continue
        lid=lids[0]
        candidates=seen_pred.get(key,[])
        if candidates:
            pid=candidates[0];used.add(pid);note_label(lid,"tp","exact-one-to-one",pid);note_pred(pid,"tp","exact-one-to-one",lid)
        else:note_label(lid,"fn","no-exact-prediction")
    for key,lids in negatives.items():
        if len(lids)!=1 or key in positives:
            for lid in lids:note_label(lid,"ambiguous","duplicate-or-conflicting-label")
        elif seen_pred.get(key):
            note_label(lids[0],"negative-violation","explicit-negative-claim")
        else:note_label(lids[0],"tn","explicit-negative-withheld")
    for pid,row in sorted(P.items()):
        if pid in used:continue
        key=_key(row,fields,command);rkey=_key(row,rolefields,command)
        if key is None:
            note_pred(pid,"unassessed","incomplete-prediction-key");continue
        if key in positives:
            if len(positives[key])==1 and key not in negatives:
                note_pred(pid,"duplicate","extra-exact-key-prediction",positives[key][0])
            else:note_pred(pid,"unassessed","ambiguous-or-conflicting-label")
            continue
        if key in negatives and len(negatives[key])==1:
            note_pred(pid,"fp","explicit-negative-claim",negatives[key][0]);continue
        if rkey is not None and len(roles[rkey])==1 and not unknown[rkey]:
            lid=roles[rkey][0];expected=L[lid]
            if state.get(lid) not in {"tp","fn"}:
                note_pred(pid,"unassessed","ambiguous-label-role");continue
            diffs=[field for field in fields if expected.get(field)!=row.get(field)]
            if diffs:
                note_pred(pid,"fp","incompatible-reviewed-"+("-".join(diffs)),lid);continue
        note_pred(pid,"unassessed","no-independently-reviewed-exact-role")
    label_counts=Counter(r["state"] for r in outcomes if r["kind"]=="label")
    pred_counts=Counter(r["state"] for r in outcomes if r["kind"]=="prediction")
    require(sum(label_counts.values())==len(L) and sum(pred_counts.values())==len(P),"accounting-loss")
    require(label_counts["tp"]==pred_counts["tp"],"pairing-loss")
    return {"endpoint":endpoint,"command":command,"mode":mode,"labelCounts":dict(label_counts),"predictionCounts":dict(pred_counts),"precision":None,"precisionReason":"not-certified-complete-prediction-review","outcomes":outcomes}

def main():
    p=argparse.ArgumentParser();p.add_argument("labels");p.add_argument("predictions");p.add_argument("out");p.add_argument("--endpoint",required=True);p.add_argument("--command",required=True);p.add_argument("--mode",required=True)
    args=p.parse_args();data=compare(read(args.labels),read(args.predictions),args.endpoint,args.command,args.mode)
    with open(args.out,"x") as f:json.dump(data,f,sort_keys=True,separators=(",",":"),allow_nan=False)
    print(json.dumps({k:v for k,v in data.items() if k!="outcomes"},sort_keys=True))
if __name__=="__main__":main()

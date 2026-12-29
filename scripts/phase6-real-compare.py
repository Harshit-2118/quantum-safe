"""Compare Phase 6 same-kit development receipts without private attribution.
Only typed top-level inventory.generatedAt is volatile. Keep exact site identity
and native-vs-project opacity separate. No new eligibility, labels or scoring.
"""
from __future__ import annotations
import argparse
import collections
import datetime
from pathlib import Path
import runpy

ROOT=Path(__file__).resolve().parents[1]
r=runpy.run_path(str(ROOT/"scripts/phase6-real-replay.py"))
runner=r["runner"]
need=r["need"]
read=r["read_obj"]
canon=runner.canonical
sha=runner.sha

def validated_capture(path):
    summary=read(path/"summary.json")
    rows=r["rows"](path/"receipts.jsonl")
    need(r["sha_path"](path/"receipts.jsonl")==summary["receiptSha256"],"stale-receipt")
    keys=[x["phase6Key"] for x in rows]
    need(keys==summary["commands"] and len(keys)==len(set(keys))==summary["ordinary"]+summary["optIn"],"receipt-membership")
    for x in rows:
        key=x["phase6Key"]
        need(all(ch.isascii() and (ch.isalnum() or ch=="-") for ch in key),"unsafe-key")
        need((x["benchmarkTree"],x["manifestSha256"],x["runtime"],x["actualSourceHashes"])==(summary["tree"],summary["manifestSha256"],summary["runtime"],summary["sourceHashes"]),"capture-identity")
        need(x["sourceDigestBefore"]==x["sourceDigestAfter"],"staged-bytes-change")
        need(x["failure"] is None and x["exit"] in (0,2) and not x["overflow"] and not x["timedOut"],"unavailable-child")
        raw=runner.safe_read(path.resolve(), "private/"+key+".json")
        need(len(raw)<=runner.MAX_STREAM,"raw-budget")
        need(len(raw)==x["stdoutBytes"] and sha(raw)==x["stdoutSha256"]==x["rawStdoutSha256"],"raw-output-digest")
        doc=runner.unique_json(raw)
        if x["command"]!="source-inventory":
            need(doc["provenance"]["projectIdentity"]==x["projectIdentityWitness"],"root-witness")
    return summary,{x["phase6Key"]:x for x in rows}

def validated_projection(path,handoff):
    """Re-project exact raw payloads through unchanged admitted-source logic.
    This does not authenticate a malicious author who can replace every seal.
    """
    summary,rows=validated_capture(path)
    manifest=r["provenance"].validate_manifest(handoff)
    need(sha(canon(manifest))==summary["manifestSha256"],"manifest-witness")
    need(type(summary["sample"]) is bool and summary["commands"]==[r["path_key"](j) for j in r["staged_jobs"](manifest,summary["sample"])],"predeclared-command-matrix")
    known={x[0] for x in runner.unique_json((ROOT/"src/lib/rule-identifiers.json").read_bytes())}
    known|={"AES API","SHA-384","HMAC-SHA256","HMAC-SHA512"}
    purged={"phase6Key","actualSourceHashes","rawStdoutSha256","rawStderrSha256","projectIdentityWitness"}
    plain=[];scale=[]
    byid={x["id"]:x for x in manifest}
    contents={x["id"]:runner.safe_read(handoff,x["path"]).decode("utf-8") for x in manifest}
    for key,x in rows.items():
        group=[byid[x["group"]]] if x["mode"]=="isolated" else [v for v in manifest if v["repo"]==x["group"]]
        specs=r["scaled"]["specs_for"](group,x["mode"])
        stage_digest=sha(canon([[z[n] for n in ("id","stagePath","sha256","bytes")] for z in specs]))
        need(stage_digest==x["sourceDigestBefore"],"stage-digest")
        raw=read(path/"private"/(key+".json"))
        files,agg=runner.safe_source_facts(raw,specs,contents,x["mode"]) if x["command"]=="source-inventory" else runner.safe_default_facts(raw,specs,contents,known,x["command"])
        need(canon(files)==canon(x["files"]) and canon(agg)==canon(x["summary"]),"reprojected-raw-mismatch")
        (scale if x.get("scaleEnabled") else plain).append({k:v for k,v in x.items() if k not in purged})
    if summary["sample"]:return None
    runner.validate_receipts(handoff,plain,tree=summary["tree"])
    r["scaled"]["validate_scaled"](scale,manifest,tree=summary["tree"],identity=summary["runtime"])
    recomputed={"ordinary":r["matching"].build_report(handoff,plain),"scale":r["scaled"]["summarize_scale"](handoff,scale)}
    need(canon(recomputed)==canon(read(path/"analysis.json")),"recomputed-analysis-mismatch")
    return recomputed

def semantics(doc,command):
    if command!="source-inventory":
        s=doc.pop("generatedAt")
        need(isinstance(s,str) and s.endswith("Z") and datetime.datetime.fromisoformat(s.replace("Z","+00:00")).tzinfo is not None,"bad-timestamp")
    return doc

def differences(a,b,path=()):
    # Bounded diagnostic, no raw text or private path serialization.
    if type(a)!=type(b):yield sha(canon([path,"type"]));return
    if isinstance(a,dict):
        for k in sorted(set(a)|set(b)):
            if k not in a or k not in b:yield sha(canon([path+(k,),"member"]))
            else:yield from differences(a[k],b[k],path+(k,))
    elif isinstance(a,list):
        if len(a)!=len(b):yield sha(canon([path,"length"]))
        for i,(x,y) in enumerate(zip(a,b)):yield from differences(x,y,path+(i,))
    elif a!=b:yield sha(canon([path,"value"]))

def compare(before,after,repeat=False):
    a,A=validated_capture(before);b,B=validated_capture(after)
    need(a["runtime"]==b["runtime"] and a["manifestSha256"]==b["manifestSha256"],"different-runtime-or-fixture")
    need(a["stageRootSha256"] and a["stageRootSha256"]==b["stageRootSha256"],"different-root")
    if repeat:need(a["tree"]==b["tree"] and a["sourceHashes"]==b["sourceHashes"],"not-unchanged")
    need(set(B)<=set(A) if repeat and b["sample"] else set(A)==set(B),"different-population")
    fields=("command","mode","group","argv","sourceDigestBefore","sourceDigestAfter","runtime","evidenceTier","staging","artifactVersion","exit","failure","summary","files","stderrSha256","stderrBytes","projectIdentityWitness")
    result=[]
    for key,c in B.items():
        d=A[key]
        left=semantics(read(before/"private"/(key+".json")),c["command"])
        right=semantics(read(after/"private"/(key+".json")),c["command"])
        eq={f:canon(c[f])==canon(d[f]) for f in fields}
        delta=list(differences(left,right))
        row={"id":key,"tree":b["tree"],"baselineTree":a["tree"],"command":c["command"],"mode":c["mode"],"group":c["group"],
             "scaleEnabled":bool(c.get("scaleEnabled")),"baselineRawSha256":d["stdoutSha256"],"candidateRawSha256":c["stdoutSha256"],
             "baselineSemanticSha256":sha(canon(left)),"candidateSemanticSha256":sha(canon(right)),"fieldEquality":eq,
             "semanticDeltaCount":len(delta),"semanticDeltaDigest":sha(canon(delta)),"semanticDeltaSample":delta[:16],
             "state":"equal" if not delta and all(eq.values()) else "delta"}
        result.append(row)
    return a,b,result

def site_delta(before,after):
    a=read(before/"analysis.json"); b=read(after/"analysis.json")
    def runs(x):
        for lane,obj in x.items():
            for run in obj["runs"]:yield (lane,run["command"],run["mode"]),run
    A=dict(runs(a));B=dict(runs(b));need(set(A)==set(B),"site-lane-membership")
    result=[]
    for key,c in B.items():
        d=A[key]
        sites=lambda x:{s["id"]:s for s in x["sites"]}
        D=sites(d);C=sites(c)
        need(len(D)==len(C)==315 and set(D)==set(C),"eligible-site-partition")
        p=lambda rs:collections.Counter(s["state"] for s in rs.values())
        exact=lambda rs:{k for k,s in rs.items() if s["state"]=="exact"}
        changed=[k for k in C if D[k]!=C[k]]
        losses=sorted(exact(D)-exact(C));gains=sorted(exact(C)-exact(D))
        opaque=lambda x:sum(z["count"] for z in x["unattributed"])
        result.append({"lane":key[0],"command":key[1],"mode":key[2],"before":dict(p(D)),"after":dict(p(C)),
            "beforeEvaluated":sum(x["evaluated"] for x in D.values()),"afterEvaluated":sum(x["evaluated"] for x in C.values()),
            "gains":gains,"losses":losses,"changedSiteIds":changed,
            "beforeOpaque":opaque(d),"afterOpaque":opaque(c),"beforeOpaqueDigest":sha(canon(d["unattributed"])),"afterOpaqueDigest":sha(canon(c["unattributed"])),
            "beforePredictionCount":len(d["predictions"]),"afterPredictionCount":len(c["predictions"]),
            "beforePredictionDigest":sha(canon(d["predictions"])),"afterPredictionDigest":sha(canon(c["predictions"])),
            "siteDeltaSha256":sha(canon([(k,D[k],C[k]) for k in changed]))})
    return result

def native_source_deltas(before,after):
    """Exact source-inventory geometry delta, not new site-scoring logic.
    Source inventory supplies explicit file IDs and spans through the original
    validated runner. Default opaque project rows are deliberately not used.
    """
    _,A=validated_capture(before);_,B=validated_capture(after)
    result=[]
    for key,c in B.items():
        if c["command"]!="source-inventory":continue
        d=A[key]
        def at_geometry(record):
            grouped=collections.defaultdict(list)
            fields=("operation","family","provider","evidenceTier","role","origin","uncertainty")
            for f in record["files"]:
                for x in f["predictions"]:
                    geom=(f["fileId"],x["start"],x["end"],x["anchorStart"],x["anchorEnd"])
                    grouped[geom].append({k:x[k] for k in fields})
            return {k:sorted(v,key=canon) for k,v in grouped.items()}
        a,b=at_geometry(d),at_geometry(c)
        changes=[]
        for g in sorted(set(a)|set(b)):
            if a.get(g,[])==b.get(g,[]):continue
            changes.append({"fileId":g[0],"span":list(g[1:]),"before":a.get(g,[]),"after":b.get(g,[]),
                            "state":"new-geometry" if g not in a else "withdrawn-geometry" if g not in b else "attribute-change"})
        if changes:result.append({"kind":"native-source-geometry-delta","id":key,"mode":c["mode"],"group":c["group"],"changes":changes})
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path,required=True)
    p.add_argument("--candidate",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--handoff",type=Path,required=True)
    p.add_argument("--repeat",action="store_true")
    a=p.parse_args()
    validated_projection(a.baseline,a.handoff.resolve(strict=True))
    validated_projection(a.candidate,a.handoff.resolve(strict=True))
    A,B,res=compare(a.baseline,a.candidate,a.repeat)
    need(not a.output.exists(),"fresh-output")
    sites=[] if a.repeat else site_delta(a.baseline,a.candidate)
    native=[] if a.repeat else native_source_deltas(a.baseline,a.candidate)
    r["write_rows"](a.output,res+sites+native)
    print("equal",sum(x["state"]=="equal" for x in res),"of",len(res),"site lanes",len(sites),"deltas",*[x["id"] for x in res if x["state"]!="equal"])
    return int(a.repeat and any(x["state"]!="equal" for x in res))
if __name__=="__main__":raise SystemExit(main())

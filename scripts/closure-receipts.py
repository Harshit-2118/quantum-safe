"""Fail-closed exact Closure receipt membership and skip fidelity."""
from collections import Counter
from pathlib import Path
import hashlib,json
ROOT=Path(__file__).resolve().parents[1]
PURE=['mts emitted', 'cts emitted', 'exact mts', 'exact cjs', 'conflicting emitted mts', 'conflicting emitted cts', 'conflicting emitted js', 'missing cts', 'wrong source suffix', 'type declaration only', 'directory', 'ambiguous suffix', 'explicit root escape', 'intermediate root escape', 'backslash', 'percent', 'external', 'alias', 'recognized-callback-generateKeyPair', 'recognized-callback-scrypt', 'recognized-callback-pbkdf2', 'recognized-callback-hkdf', 'rejected-callback-generateKeyPairSync', 'rejected-callback-scryptSync', 'rejected-callback-pbkdf2Sync', 'rejected-callback-hkdfSync', 'rejected-callback-sign', 'rejected-callback-verify', 'rejected-callback-createHash', 'rejected-callback-custom', 'rejected-callback-__proto__', 'generic-signature-sign', 'generic-signature-verify', 'generic-signature-createSign', 'generic-signature-createVerify']
def need(x):
    if not x:raise ValueError("contradictory Closure receipt")
def read(raw):
    need(type(raw)is str and 0<len(raw.encode("utf8"))<4*1024*1024)
    def pairs(a):
        d={}
        for k,v in a:need(k not in d);d[k]=v
        return d
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def membership(rows,ids,key="id"):
    need(type(rows)is list and len(rows)==len(ids) and all(type(v)is dict and type(v.get(key))is str for v in rows) and {v[key] for v in rows}==set(ids))
    states=[r["state"] for r in rows];need(all(s in ("pass","fail","skip","disputed") for s in states))
    return dict(Counter(states))
def disposition(counts):return 1 if counts.get("fail") else 2 if counts.get("skip") or counts.get("disputed") else 0
def validate(kind,raw,exit_code,root=ROOT):
    x=read(raw)
    if kind=="lead":
        p=Path(root)/"scripts/closure-check-plan.json";plan=read(p.read_text());rows=x["results"]
        need(x["planSha256"]==hashlib.sha256(p.read_bytes()).hexdigest() and len(plan["decision_units"])==68)
        ids=[v["id"] for v in plan["decision_units"]];counts=membership(rows,ids)
        need(counts==x["counts"])
        for row in rows:
            part=next(v["partition"] for v in plan["decision_units"] if v["id"]==row["id"])
            if row["state"]=="pass":
                need(row["fidelity"]=="installed-cli" if part=="CLI" else row["fidelity"] in ("native-python","native-type-strip-policy","native-python-scanner","installed-ajv"))
    elif kind=="entrypoint":
        counts=membership(x["results"],["CLOSURE-ENTRYPOINT-01"])
        if counts.get("pass"):need(x["results"][0]["priorSha256"]=="99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67" and x["results"][0]["currentSha256"]=="279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b" and x["results"][0]["optInHelpExit"]==0 and x["results"][0]["optInHelpPresent"] is True)
        if counts.get("pass"):
            need(exit_code==0)
            row=x["results"][0]
            return {"closureCounts":counts,"entrypointReceipt":{"currentSha256":row["currentSha256"],"priorSha256":row["priorSha256"],"optInHelpExit":row["optInHelpExit"],"optInHelpPresent":row["optInHelpPresent"],"scope":"approved-byte-revision-and-opt-in-sidecar-help-only"}},0
    elif kind=="entrypoint-v2":
        counts=membership(x["results"],["CLOSURE-ENTRYPOINT-02"])
        if counts.get("pass"):
            row=x["results"][0]
            need(exit_code==0 and row["priorSha256"]=="279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b" and row["currentSha256"]=="3bcf62165d49eb56333f577336f7bbf38c83a59741e9bfdcd3b2b3c0c1e5dfbe")
            need(row["scanExit"]==2 and row["scanned"]==130 and row["projectStatus"]=="project-size-limit" and row["directBound"]==1 and row["falseCrossBound"]==0 and row["optInHelpExit"]==0 and row["optInHelpPresent"] is True)
            return {"closureCounts":counts,"entrypointReceipt":{"currentSha256":row["currentSha256"],"priorSha256":row["priorSha256"],"optInHelpExit":row["optInHelpExit"],"optInHelpPresent":row["optInHelpPresent"],"scope":"approved-spill-revision-and-real-cli-isolation"}},0
    elif kind=="js-pure":
        counts=membership(x["records"],PURE,"behavior");need(all(r["fidelity"] in ("pure-resolver","pure-classifier") for r in x["records"]) and x["nativeParserCredit"]==0)
        need(all(x["summary"][s]==counts.get(s,0) for s in ("pass","fail","skip")))
    else:
        p=Path(root)/("scripts/field-closure-js-plan.json" if kind=="js" else "scripts/field-closure-js-crosswalk.json")
        plan=read(p.read_text());ids=[v["id"] for v in plan["cases"]]
        need(len(ids)==(28 if kind=="js" else 16))
        counts=membership(x["results"],ids)
        need(all(x["summary"][s]==counts.get(s,0) for s in ("pass","fail","skip")))
        need(all(r["state"]!="pass" or r["fidelity"]!="unavailable" for r in x["results"]))
    code=disposition(counts);need(exit_code==code or code==2 and exit_code==0 and kind in ("js","js-crosswalk"))
    return {"closureCounts":counts},code

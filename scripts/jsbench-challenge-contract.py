"""Replay independently pre-authored JS source expectations against the versioned benchmark.

Contract controls verify assignments on *actual* native receipts; they are separate
from detector conformance (which may miss source facts and retain conservative abstentions).
No target code is executed; no production or legacy scorer is imported.
"""
from __future__ import annotations
import argparse, copy, hashlib, importlib.util, itertools, json, random, re, sys, time
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument("--root",type=Path,required=True);p.add_argument("--plan",type=Path,required=True)
p.add_argument("--native",type=Path,required=True);p.add_argument("--out",type=Path,required=True)
p.add_argument("--phase",choices=("first","post"),required=True)
a=p.parse_args();a.out.mkdir()
def H(data):return hashlib.sha256(data).hexdigest()
def dump_jsonl(name,rows):
    (a.out/name).write_text("".join(json.dumps(r,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n" for r in rows),encoding="utf8",newline="\n")
seal="529bd21e6750be733e6370c5fcec11a9899c157b07f70d6e7f7a7692479bd78f"
assert H(a.plan.read_bytes())==seal
plan=json.loads(a.plan.read_bytes())
native=[json.loads(x) for x in a.native.read_text().splitlines()]
spec=importlib.util.spec_from_file_location("jsbench-contract",a.root/"scripts/jsbench_contract.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
source_inputs={r["id"]+suffix:r[k] for r in plan["pairs"] for k,suffix in (("positive","P"),("negative","N"))}
source_inputs.update({r["id"]:r["input"] for r in plan["unknown"]})
assert len(native)==len(source_inputs)*2
assert len({(r["id"],r["mode"]) for r in native})==len(native)
FIELD_NAMES=("operation","family","role","provider","authority","caller","configuration","reachability")
ENDPOINT_FIELDS={"source-operation":("operation","family","role"),"provider":("provider",),"authority":("provider","authority"),"caller":("caller",),"configuration":("configuration",)}
UNITS=("cp","utf8","utf16","line-column-cp","line-column-utf8","line-column-utf16")
seed=random.Random(70071)
def encode_point(s,cp,unit):
    prefix=s[:cp]
    if unit.startswith("line-column-"):
        sub=unit.removeprefix("line-column-")
        # Distinguish LF, bare CR and CRLF, no interior terminator positions.
        parts=re.split(r"\r\n|\r|\n",prefix)
        return [len(parts),encode_point(parts[-1],len(parts[-1]),sub)]
    if unit=="cp":return len(prefix)
    if unit=="utf8":return len(prefix.encode("utf8"))
    if unit=="utf16":return len(prefix.encode("utf-16-le"))//2
    raise ValueError(unit)
def field(value=None,basis=None,state=None,reason=None):
    return {"value":value,"basis":basis or ("source" if value is not None else "none"),"state":state or ("supported" if value is not None else "unavailable"),"reason":reason or ("independent-source-expectation" if value is not None else "no-independent-evidence")}
def fields_default():return {n:field() for n in FIELD_NAMES}
def row(id_,path,split,digest,span,selector,fields,source,unit):
    return {"id":id_,"path":path,"split":split,"sourceSha256":digest,"fields":fields,"raw":{"unit":unit,"span":[encode_point(source,x,unit) for x in span],"selector":[encode_point(source,x,unit) for x in selector]}}
def ref_projection(r,source):
    e=r["expected"]
    f=fields_default()
    if r["call"] is None:return []
    if r["sourceExpected"]:
        for n in ("operation","family","role"):f[n]=field(e[n],basis="graph" if e["projectOnly"] else "source")
        if e["lexical"] in ("public","public-receiver"):
            f["provider"]=field("node:crypto")
            f["authority"]=field("public-lexical" if e["lexical"]=="public" else "public-const-receiver")
    else:
        for n in ("operation","family","role"):f[n]=field(state="abstained",reason="target-no-independent-source-operation")
    span=[r["call"]["start"],r["call"]["end"]];selector=[r["selector"]["start"],r["selector"]["end"]]
    return [row("ref-"+r["id"],r["path"],"repair",r["sourceSha256"],span,selector,f,source,UNITS[sum(map(ord,r["id"]))%len(UNITS)])]
def pred_projection(r,source):
    results=[]
    for i,v in enumerate(r["fields"]):
        f=fields_default()
        for n in ("operation","family","role"):f[n]=field(v[n],basis="native",reason="native-source-observation")
        if v["proof"] in ("public-lexical","public-const-receiver"):
            if v["provider"]!="node:crypto" or v["authenticated"]!="not-established":raise ValueError("contradictory-native-proof")
            f["provider"]=field(v["provider"],basis="source",reason="public-lexical-proof")
            f["authority"]=field(v["proof"],basis="source",reason="public-lexical-proof")
        if v["evidenceTier"]!="source-only" or v["authenticated"]!="not-established":raise ValueError("unsupported-native-tier")
        results.append(row(v["id"],r["path"],"repair",r["sourceSha256"],v["span"],v["selector"],f,source,UNITS[(i+sum(map(ord,r["id"])))%len(UNITS)]))
    return results
cases=[];tests={};start=time.monotonic();source_expected_by_mode={}
all_fixtures={}
for r in native:
    id_=r["id"]+"-"+r["mode"];inp=source_inputs[r["id"]];source=inp["source"]
    assert H(source.encode())==r["sourceSha256"]==inp["sha256"]
    files=[{"path":r["path"],"split":"repair","sourceSha256":r["sourceSha256"],"coverage":r["status"],"source":source.encode()}]
    refs=ref_projection(r,source);preds=pred_projection(r,source)
    all_fixtures[id_]=(files,refs,preds,r)
    # Legacy score is a caller-supplied sentinel ONLY; the synthetic assay does not run frozen historical scorer.
    # These zero values are not a metric and are not merged with V3 or V2. Assert exact preservation by contract.
    legacy={"tp":0,"fp":0,"fn":0}
    receipt=m.report(refs,preds,files,legacy,r["mode"])
    assert receipt["legacyStrict"]["tp"]==receipt["legacyStrict"]["fp"]==receipt["legacyStrict"]["fn"]==0
    exact=[]
    if refs and r["call"]:
        span=[r["call"]["start"],r["call"]["end"]];sel=[r["selector"]["start"],r["selector"]["end"]]
        exact=sorted((f for f in r["fields"] if f["span"]==span and f["selector"]==sel),key=lambda f:f["id"])
    expected_endpoints={}
    for name,names in ENDPOINT_FIELDS.items():
        # Independent one-label source expectation; no use of contract matching logic.
        target=refs[0]["fields"] if refs else None
        eligible=bool(target and all(target[n]["state"]=="supported" for n in names))
        def supported(f,n):
            if n in ("operation","family","role"):return f[n]
            if n=="provider":return f["provider"] if f["proof"]!="unresolved" else None
            if n=="authority":return f["proof"] if f["proof"]!="unresolved" else None
            return None
        choices=[f["id"] for f in exact if eligible and all(supported(f,n)==target[n]["value"] for n in names)]
        match=choices[:1]
        fp=[f["id"] for f in exact if eligible and all(supported(f,n) is not None for n in names) and f["id"] not in match]
        withheld=[f["id"] for f in r["fields"] if not all(supported(f,n) is not None for n in names)]
        extras=sorted(set(f["id"] for f in r["fields"])-set(match)-set(fp)-set(withheld))
        expected_endpoints[name]={"match":match,"fp":sorted(fp),"withheld":sorted(withheld),"extras":extras,"evaluable":int(eligible),"fn":int(eligible and not match)}
    got={e["name"]:e for e in receipt["endpoints"]}
    checks={}
    for name,e in expected_endpoints.items():
        g=got[name]
        checks[name]=sorted(x["prediction"] for x in g["assignments"])==e["match"] and g["fp"]==len(e["fp"]) and g["fn"]==e["fn"] and g["evaluable"]==e["evaluable"] and sorted(g["knownFalsePredictions"])==e["fp"] and sorted(g["withheldPredictions"])==e["withheld"] and sorted(g["unadjudicatedPredictions"])==e["extras"] and g["censusComplete"] is False and g["full"]==len(refs)
        checks[name+"-partition"]=g["tp"]+g["fp"]+len(g["unadjudicatedPredictions"])+len(g["withheldPredictions"])==len(preds) and g["tp"]+g["fn"]==g["evaluable"] and sum(g["referenceStates"].values())==g["full"]
        if not g["tp"]+g["fp"]:checks[name+"-precision-null"]=g["precision"] is None
        if not g["evaluable"]:checks[name+"-recall-null"]=g["recall"] is None
    checks["reachability-unmeasured"]=receipt["uncertainty"]["referenceFields"]["reachability"]["supported"]==0 and receipt["uncertainty"]["predictionFields"]["reachability"]["supported"]==0 and receipt["uncertainty"]["metrics"] is None
    checks["source-identity"]=all(x["sourceSha256"]==r["sourceSha256"] and x["path"]==r["path"] for x in receipt["references"]+receipt["predictions"])
    normalized=receipt["references"]+receipt["predictions"]
    # Shuffling only incoming prediction rows may not alter assignment identities.
    shuffled=preds[:];seed.shuffle(shuffled)
    checks["shuffle"]=receipt==m.report(refs,shuffled,files,legacy,r["mode"])
    tests[id_]="pass" if all(checks.values()) else "fail"
    cases.append({"id":id_,"sourceSha256":r["sourceSha256"],"mode":r["mode"],"language":r["language"],"kind":r["kind"],"case":r["id"],"checks":checks,"pass":all(checks.values()),"rawPredictions":len(preds),"referenceCount":len(refs),"sourceExpected":r["sourceExpected"],"nativeSemanticCount":r["semanticCount"],"expected":expected_endpoints,"observed":{n:{k:g[k] for k in ("full","evaluable","tp","fp","fn","assignments","referenceStates","predictionStates","knownFalsePredictions","unadjudicatedPredictions","withheldPredictions")} for n,g in got.items()}})
# Explicit mutation controls authored independently of implementation: identical bytes in another path or split
# never satisfy a reference; duplicate, stale, forbidden fields reject instead of scoring.
aux=[]
def check(name,ok,case="contract",detail=None):
    tests[name]="pass" if ok else "fail";aux.append({"id":name,"pass":bool(ok),"scenario":case,"detail":detail})
def expect_reject(name,fn):
    try:fn()
    except m.ContractError as x:check(name,True,detail=str(x)[:150]);return
    check(name,False,detail="mutation accepted")
for mode in ("isolated","project"):
    files,refs,preds,r=all_fixtures["JB-001P-"+mode]
    zero={"tp":0,"fp":0,"fn":0}
    call=lambda ff,rr,pp:m.report(rr,pp,ff,zero,mode)
    def mutation(name,func):
        ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds);func(ff,rr,pp)
        expect_reject(name+"-"+mode,lambda:call(ff,rr,pp))
    mutation("stale-hash",lambda f,r,p:p[0].update(sourceSha256="a"*64))
    mutation("wrong-split",lambda f,r,p:p[0].update(split="replication"))
    mutation("wrong-root",lambda f,r,p:p[0].update(path="../entry.js"))
    mutation("unadmitted-relative",lambda f,r,p:p[0].update(path="elsewhere/entry.js"))
    mutation("duplicate-prediction",lambda f,r,p:p.append(copy.deepcopy(p[0])))
    mutation("duplicate-reference",lambda f,r,p:r.append(copy.deepcopy(r[0])))
    mutation("unexpected-field",lambda f,r,p:p[0].update(runtime=True))
    mutation("runtime-reachability",lambda f,r,p:p[0]["fields"].update(reachability=field("verified",basis="execution")))
    mutation("authenticated-forged-authority",lambda f,r,p:p[0]["fields"].update(authority=field("authenticated",basis="authenticated-metadata")))
    mutation("provider-upgrade-native",lambda f,r,p:p[0]["fields"].update(provider=field("node:crypto",basis="native")))
    mutation("bad-coverage",lambda f,r,p:f[0].update(coverage="unavailable"))
    mutation("mutated-source",lambda f,r,p:f[0].update(source=f[0]["source"]+b" "))
    mutation("unknown-coordinate",lambda f,r,p:p[0]["raw"].update(unit="proximity"))
    mutation("unsupported-val",lambda f,r,p:p[0]["fields"].update(caller={"state":"unavailable","value":"jose","basis":"none","reason":"unknown"}))
    mutation("conflicting-ref",lambda f,r,p:r.append({**copy.deepcopy(r[0]),"id":"conflict","fields":{**r[0]["fields"],"family":field("MD5")}}))
    mutation("authority-without-provider",lambda f,r,p:p[0]["fields"].update(provider=field()))
    ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds)
    alternate={**ff[0],"path":"same/entry.js","split":"replication"};ff.append(alternate)
    pp[0].update(path=alternate["path"],split=alternate["split"])
    z=call(ff,rr,pp)["endpoints"][0]
    check("cross-file-identical-hash-"+mode,z["tp"]==0 and z["fn"]==1 and z["unadjudicatedPredictions"]==[pp[0]["id"]],detail="identical content cannot borrow a reference across admitted path or split")
    ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds)
    pp.append({**copy.deepcopy(pp[0]),"id":"duplicate-site-distinct-id"})
    z=call(ff,rr,pp)["endpoints"][0]
    check("one-ref-two-preds-"+mode,z["tp"]==1 and z["fp"]==1 and z["fn"]==0,detail="one reference consumes at most one observation")
    rr.append({**copy.deepcopy(rr[0]),"id":"second-reference"})
    pp.pop()
    z=call(ff,rr,pp)["endpoints"][0]
    check("two-refs-one-pred-"+mode,z["tp"]==1 and z["fn"]==1 and z["fp"]==0,detail="one observation consumes at most one reference")
    ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds)
    # Exact operation with punctuation but inner selector changed by one codepoint.
    native_span=r["fields"][0]["span"];native_sel=r["fields"][0]["selector"]
    pp[0]["raw"]={"unit":"cp","span":native_span,"selector":[native_sel[0]-1,native_sel[1]]}
    z=call(ff,rr,pp)["endpoints"][0]
    check("selector-neighbor-no-match-"+mode,z["tp"]==0 and z["fn"]==1 and len(z["unadjudicatedPredictions"])==1,detail="overlapping operation or selector does not confer exact match")
    if a.phase=="post":
        ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds)
        pp[0]["fields"]["provider"]=field("private:lookalike",basis="source")
        z={x["name"]:x for x in call(ff,rr,pp)["endpoints"]}
        check("authority-same-qualification-different-provider-"+mode,z["authority"]["tp"]==0 and z["authority"]["fp"]==1 and z["authority"]["fn"]==1 and z["source-operation"]["tp"]==1,detail="same public-proof type cannot substitute a conflicting provider; exact source operation remains independent")
    if a.phase=="post":
        def conflicting_claim(f,r,p):
            second=copy.deepcopy(p[0]);second["id"]="contradictory-site-proof"
            second["fields"]["provider"]=field("private:lookalike",basis="source")
            p.append(second)
        mutation("same-site-conflicting-provider-proof",conflicting_claim)
        def conflicting_qualification(f,r,p):
            second=copy.deepcopy(p[0]);second["id"]="contradictory-site-qualification"
            second["fields"]["authority"]=field("public-const-receiver",basis="source")
            p.append(second)
        mutation("same-site-conflicting-authority-proof",conflicting_qualification)
    # Explicit caller/operation/provider independent field projections and configuration.
    ff,rr,pp=copy.deepcopy(files),copy.deepcopy(refs),copy.deepcopy(preds)
    rr[0]["fields"]["configuration"]=field("configuration")
    pp[0]["fields"]["configuration"]=field("configuration",basis="source")
    rr[0]["fields"]["caller"]=field("caller-evidence")
    # No caller attribution for lexical provider alone.
    z={x["name"]:x for x in call(ff,rr,pp)["endpoints"]}
    check("separate-config-caller-"+mode,z["configuration"]["tp"]==1 and z["caller"]["tp"]==0 and z["caller"]["fn"]==1 and z["provider"]["tp"]==1,detail="configuration matched independently; caller withheld")
# Byte/unit boundaries including malformed UTF-8 and non-boundary UTF-16.
text="\ufeffA𐐷é\r\nB\rC\nD"
data=text.encode()
cm=m.CoordinateMap(data)
for unit in UNITS:
    for i,ch in enumerate(text+"\0"):
        if unit.startswith("line-column-") and (i>0 and i<len(text) and text[i-1:i+1]=="\r\n"):continue
        pt=encode_point(text,i,unit)
        try:ok=cm.to_codepoint(pt,unit)==i
        except m.ContractError:ok=False
        check("coord-"+unit+"-"+str(i),ok,detail="independent UTF encoding and line terminators")
expect_reject("invalid-utf8",lambda:m.CoordinateMap(b"\xf0\x28\x8c\xbc"))
expect_reject("invalid-surrogate-codepoint",lambda:m.CoordinateMap(b"\xed\xa0\x80"))
expect_reject("interior-utf8-scalar",lambda:cm.to_codepoint(len(text[:2].encode())+1,"utf8"))
expect_reject("interior-utf16-surrogate",lambda:cm.to_codepoint(len(text[:2].encode("utf-16-le"))//2+1,"utf16"))
expect_reject("invalid-line-column",lambda:cm.to_codepoint([99,0],"line-column-cp"))
expect_reject("line-column-past-newline",lambda:cm.to_codepoint([1,5],"line-column-cp"))
# First source-only assay output retained; exact native coordinate proof and independent endpoint
# confirmations do not reinterpret prior failures.
summary={"phase":a.phase,"planSha256":seal,"nativeReceiptSha256":H(a.native.read_bytes()),"contractSha256":H((a.root/"scripts/jsbench_contract.py").read_bytes()),"testCount":len(tests),"pass":sum(v=="pass" for v in tests.values()),"fail":sum(v=="fail" for v in tests.values()),"caseCount":len(cases),"controls":len(aux),"elapsedSeconds":round(time.monotonic()-start,3),"failures":[k for k,v in tests.items() if v!="pass"],"tests":tests}
dump_jsonl("detail-jsbench-challenge-contract.jsonl",cases);dump_jsonl("detail-jsbench-challenge-contract-controls.jsonl",aux);dump_jsonl("detail-jsbench-challenge-contract-summary.jsonl",[summary])
print(json.dumps({k:v for k,v in summary.items() if k!="tests"}))
sys.exit(1 if summary["fail"] else 0)

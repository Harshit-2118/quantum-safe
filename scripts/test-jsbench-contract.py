"""Native stdlib regression suite for JSBench v1; machine-readable receipts only."""
from __future__ import annotations
import copy
import hashlib
import itertools
import json
from pathlib import Path
import random
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import jsbench_contract as c

SOURCE = b"call(foo()); call(foo());"
PATH = "dev/a.js"
DIGEST = hashlib.sha256(SOURCE).hexdigest()
FILE = {"path":PATH,"split":"repair","sourceSha256":DIGEST,"coverage":"parsed","source":SOURCE}
LEGACY={"tp":77,"fp":164,"fn":238}

def fields(operation=None,family=None,role=None,**extra):
    row={f:c.make_field() for f in c.FIELDS}
    for k,v in {"operation":operation,"family":family,"role":role,**extra}.items():
        if isinstance(v,dict): row[k]=v
        elif v is not None: row[k]=c.make_field(v,basis="source",reason="synthetic-control")
    return row

def row(id_, span=(0,11), selector=(0,4), **kw):
    return {"id":id_,"path":PATH,"split":"repair","sourceSha256":DIGEST,
            "raw":{"unit":"cp","span":list(span),"selector":list(selector)},
            "fields":fields(**kw)}

def run(refs,preds,files=None,mode="project"):
    return c.report(refs,preds,[FILE] if files is None else files,LEGACY,mode)

def source(report): return report["endpoints"][0]

def endpoint(report,name):
    return next(e for e in report["endpoints"] if e["name"]==name)

def rejects(call):
    try: call()
    except c.ContractError: return
    raise AssertionError("expected contract rejection")

def mutate(base, key, value):
    out=copy.deepcopy(base); out[key]=value; return out

CASES=[]
def case(name):
    def decorate(fn):
        CASES.append((name,fn)); return fn
    return decorate

@case("contract-unit-source-identity")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    result=run([r],[p]); assert source(result)["assignments"]==[{"label":"r","prediction":"p"}]
    for k,v in LEGACY.items(): assert result["legacyStrict"][k]==v
    assert result["references"][0]["raw"]==r["raw"]

@case("contract-exact-attributes")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    for k,v in (("operation","token-decoding"),("family","HMAC-SHA256"),("role","verify")):
        p=copy.deepcopy(r); p["id"]="p"; p["fields"][k]["value"]=v
        m=source(run([r],[p])); assert (m["tp"],m["fp"],m["fn"])==(0,1,1)

@case("contract-role-configuration-not-execution")
def _():
    r=row("r",operation="mac",family="HMAC",role="creation")
    p=row("p",operation="mac",family="HMAC",role="configuration")
    assert source(run([r],[p]))["tp"]==0

@case("contract-decode-not-verify")
def _():
    r=row("r",operation="token-decoding",family="JWT",role="decode")
    p=row("p",operation="verify",family="JWT",role="verification")
    assert source(run([r],[p]))["tp"]==0

@case("contract-generic-not-specific")
def _():
    r=row("r",operation="hash",family="generic",role="creation")
    p=row("p",operation="hash",family="SHA-256",role="creation")
    assert source(run([r],[p]))["tp"]==0

@case("contract-field-admissibility-native-assertion")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    r["fields"]["operation"]["basis"]="native"
    rejects(lambda:run([r],[]))
    p=mutate(r,"id","p"); assert source(run([],[p]))["unadjudicatedPredictions"]==["p"]

@case("contract-provider-separate")
def _():
    r=row("r",operation="mac",family="HMAC",role="update",provider="node:crypto")
    p=row("p",operation="mac",family="HMAC",role="update",provider="lookalike")
    v=run([r],[p]); assert source(v)["tp"]==1 and endpoint(v,"provider")["fp"]==1 and endpoint(v,"provider")["fn"]==1

@case("contract-caller-separate")
def _():
    r=row("r",provider="node:crypto",caller="local-function")
    p=row("p",provider="node:crypto",caller="different-function")
    v=run([r],[p]); assert endpoint(v,"provider")["tp"]==1 and endpoint(v,"caller")["tp"]==0

@case("contract-authority-without-provider")
def _():
    rejects(lambda:run([row("r",authority="public-lexical")],[]))

@case("contract-no-native-provider-upgrade")
def _():
    p=row("p",provider=c.make_field("node:crypto",basis="native"))
    rejects(lambda:run([],[p]))

@case("contract-no-authenticated-upgrade")
def _():
    for basis in ("authenticated-metadata","execution"):
        r=row("r",provider=c.make_field("node:crypto",basis=basis))
        rejects(lambda:run([r],[]))

@case("contract-no-runtime-reachability")
def _():
    rejects(lambda:run([row("r",reachability="reachable")],[]))

@case("contract-lexical-authority")
def _():
    r=row("r",provider="node:crypto",authority="public-const-receiver")
    p=row("p",provider="node:crypto",authority="public-lexical")
    r2=run([r],[p]); assert endpoint(r2,"provider")["tp"]==1 and endpoint(r2,"authority")["tp"]==0

@case("contract-authority-wrong-provider")
def _():
    r=row("r",provider="node:crypto",authority="public-lexical")
    p=row("p",provider="lookalike",authority="public-lexical")
    v=run([r],[p]); a=endpoint(v,"authority")
    assert a["requiredFields"]==["provider","authority"]
    assert (a["tp"],a["fp"],a["fn"])==(0,1,1)

@case("contract-reject-conflicting-prediction-origins")
def _():
    a=row("a",provider="node:crypto",authority="public-lexical")
    b=row("b",provider="lookalike",authority="public-lexical")
    rejects(lambda:run([],[a,b]))
    b=row("b",provider="node:crypto",authority="public-const-receiver")
    rejects(lambda:run([],[a,b]))
    # Separate exact call spans are distinct and may have different proof.
    b["raw"]={"unit":"cp","span":[13,24],"selector":[13,17]}
    assert endpoint(run([],[a,b]),"authority")["unadjudicatedPredictions"]==["a","b"]

@case("contract-competing-raw-hypotheses-stay-visible")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    a=row("a",operation="mac",family="HMAC",role="update")
    b=row("b",operation="mac",family="SHA256",role="update")
    e=source(run([r],[a,b])); assert e["tp"]==1 and e["knownFalsePredictions"]==["b"]

@case("contract-disputed-label-withholds")
def _():
    r=row("r",operation="mac",family=c.make_field(state="disputed",basis="source",reason="ambiguous"),role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    m=source(run([r],[p])); assert m["evaluable"]==m["tp"]==m["fp"]==m["fn"]==0
    assert m["full"]==m["disputed"]==1 and m["unadjudicatedPredictions"]==["p"]

@case("contract-asserted-value-in-unknown-rejected")
def _():
    r=row("r",family=c.make_field("HMAC",state="unavailable",basis="none"))
    rejects(lambda:run([r],[]))

@case("contract-full-conditional-denominator")
def _():
    r1=row("a",operation="mac",family="HMAC",role="update")
    r2=row("b",span=(13,24),selector=(13,17),operation="mac",family=c.make_field(state="unsupported"),role="update")
    r3=row("c",span=(5,10),selector=(5,8),operation="mac",family=c.make_field(state="abstained"),role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    m=source(run([r1,r2,r3],[p]))
    assert m["full"]==3 and m["evaluable"]==1 and m["availability"]==1/3
    assert m["unsupported"]==1 and m["abstentions"]==1 and m["tp"]==1

@case("contract-withheld-prediction-not-fp")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",operation="mac",family=c.make_field(state="abstained"),role="update")
    m=source(run([r],[p])); assert m["fn"]==1 and m["fp"]==0 and m["withheldPredictions"]==["p"]
    assert m["predictionAbstentions"]==1

@case("contract-unadjudicated-extra-legacy")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",span=(13,24),selector=(13,17),operation="mac",family="HMAC",role="update")
    v=run([r],[p]); m=source(v)
    assert m["fn"]==1 and m["fp"]==0 and m["unadjudicatedPredictions"]==["p"]
    assert v["legacyStrict"]["fp"]==LEGACY["fp"] and not m["censusComplete"]

@case("contract-zero-denom")
def _():
    m=source(run([],[])); assert (m["precision"],m["recall"],m["f1"],m["availability"])==(None,)*4
    assert set(m["undefined"])=={"precision","recall","f1"} and m["availabilityReason"]=="zero-denominator"

@case("contract-unavailable-coverage")
def _():
    f=mutate(FILE,"coverage","unavailable")
    v=run([row("r")],[],[f]); assert v["uncertainty"]["coverage"]["unavailable"]==1
    assert source(v)["full"]==1 and source(v)["unavailable"]==1
    rejects(lambda:run([row("r",operation="mac")],[],[f]))

@case("contract-partial-not-complete")
def _():
    v=run([row("r",operation="mac",family="HMAC",role="update")],[],[mutate(FILE,"coverage","partial")])
    assert not source(v)["censusComplete"] and v["uncertainty"]["coverage"]["partial"]==1

@case("contract-punctuation-no-proximity")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",span=(0,12),selector=(0,4),operation="mac",family="HMAC",role="update")
    assert source(run([r],[p]))["tp"]==0

@case("contract-nested-overlap-negative")
def _():
    outer=(0,11); inner=(5,10); outer_selector=(0,4); target_selector=(5,8)
    overlap=lambda a,b:a[0]<b[1] and b[0]<a[1]
    r=row("r",span=inner,selector=target_selector,operation="mac",family="HMAC",role="update")
    p=row("p",span=outer,selector=outer_selector,operation="mac",family="HMAC",role="update")
    assert overlap(outer,inner) and not overlap(outer_selector,target_selector)
    assert source(run([r],[p]))["tp"]==0

@case("contract-selector-not-same-line")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",selector=(5,8),operation="mac",family="HMAC",role="update")
    assert source(run([r],[p]))["tp"]==0

@case("contract-one-use-duplicate-observations")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    extra=mutate(p,"id","z")
    m=source(run([r],[p,extra]))
    assert m["tp"]==1 and m["knownFalsePredictions"]==["z"] and m["fn"]==0

@case("contract-one-use-duplicate-targets")
def _():
    r=row("a",operation="mac",family="HMAC",role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    m=source(run([r,mutate(r,"id","b")],[p]))
    assert m["tp"]==1 and m["fp"]==0 and m["missingReferences"]==["b"]

@case("contract-conflicting-reference-state")
def _():
    r=row("a",family="HMAC"); q=row("b",family="SHA-256")
    rejects(lambda:run([r,q],[]))

@case("contract-duplicate-id")
def _():
    r=row("r")
    rejects(lambda:run([r,r],[])); rejects(lambda:run([],[r,r]))

@case("contract-stale-digest")
def _():
    rejects(lambda:run([mutate(row("r"),"sourceSha256","0"*64)],[]))
    rejects(lambda:run([],[],[mutate(FILE,"sourceSha256","0"*64)]))

@case("contract-cross-split")
def _():
    rejects(lambda:run([mutate(row("r"),"split","replication")],[]))
    rejects(lambda:run([],[mutate(row("p"),"split","replication")]))

@case("contract-cross-file")
def _():
    p=mutate(row("p",operation="mac",family="HMAC",role="update"),"path","dev/b.js")
    r=row("r",operation="mac",family="HMAC",role="update")
    rejects(lambda:run([r],[p]))
    f=mutate(FILE,"path","dev/b.js")
    assert source(run([r],[p],[FILE,f]))["tp"]==0

@case("contract-portable-paths")
def _():
    for path in ("../a.js","/a.js","C:/a.js","dev\\a.js","dev//a.js","dev/./a.js","dev/a.js "):
        rejects(lambda:run([],[],[mutate(FILE,"path",path)]))
    rejects(lambda:run([],[],[FILE,mutate(FILE,"path","DEV/A.JS")]))

@case("contract-raw-coordinate-malformed")
def _():
    r=row("r")
    for raw in (
        {"unit":"unknown","span":[0,11],"selector":[0,4]},
        {"unit":"cp","span":[0,0],"selector":[0,4]},
        {"unit":"cp","span":[-1,11],"selector":[0,4]},
        {"unit":"cp","span":[0,999],"selector":[0,4]},
        {"unit":"cp","span":[0,11],"selector":[5,12]},
        {"unit":"cp","span":[0,11],"selector":[4,4]},
        {"unit":"cp","span":[True,11],"selector":[0,4]},
        {"unit":"cp","span":[0,11],"selector":[0,4],"bonus":1}):
        rejects(lambda:run([mutate(r,"raw",raw)],[]))

@case("contract-coordinate-scalar-roundtrip")
def _():
    text="\ufeffaé中😀z\r\nβ\n"; cm=c.CoordinateMap(text.encode())
    for cp in range(len(text)+1):
        for unit in ("cp","utf8","utf16"):
            assert cm.to_codepoint(cm.from_codepoint(cp,unit),unit)==cp
        if 0<cp<len(text) and text[cp-1:cp+1]=="\r\n": continue
        for unit in ("line-column-cp","line-column-utf8","line-column-utf16"):
            assert cm.to_codepoint(cm.from_codepoint(cp,unit),unit)==cp
    assert cm.from_codepoint(1,"utf8")==3 and cm.from_codepoint(5,"utf16")==6

@case("contract-byte-non-boundary")
def _():
    cm=c.CoordinateMap("é😀".encode())
    for bad in (1,3,4,5): rejects(lambda:cm.to_codepoint(bad,"utf8"))

@case("contract-utf16-surrogate-non-boundary")
def _():
    cm=c.CoordinateMap("a😀b".encode())
    rejects(lambda:cm.to_codepoint(2,"utf16"))
    rejects(lambda:cm.to_codepoint([1,2],"line-column-utf16"))

@case("contract-invalid-unicode")
def _():
    for bad in (b"\xff",b"\xc0\xaf",b"\xed\xa0\x80"):
        rejects(lambda:c.CoordinateMap(bad))
    rejects(lambda:c.load_json(b'"\\ud800"'))

@case("contract-bom-crlf")
def _():
    cm=c.CoordinateMap("\ufeffa\r\nβ\rZ\n".encode())
    assert cm.from_codepoint(1,"line-column-utf8")==[1,3]
    rejects(lambda:cm.from_codepoint(3,"line-column-cp"))
    assert cm.to_codepoint([2,0],"line-column-cp")==4
    assert cm.to_codepoint([3,0],"line-column-cp")==6
    assert cm.to_codepoint([4,0],"line-column-cp")==8
    rejects(lambda:cm.to_codepoint([1,3],"line-column-cp"))

@case("contract-coordinate-adapter-equality")
def _():
    text="\ufeffα😀 call(x);\r\n"; data=text.encode(); cm=c.CoordinateMap(data)
    f={**FILE,"source":data,"sourceSha256":cm.sha256}
    r={**row("r",span=(4,11),selector=(4,8),operation="mac",family="HMAC",role="update"),"sourceSha256":cm.sha256}
    for u in c.UNITS:
        p=mutate(r,"id","p")
        p["raw"]={"unit":u,"span":[cm.from_codepoint(cp,u) for cp in (4,11)],
                  "selector":[cm.from_codepoint(cp,u) for cp in (4,8)]}
        v=run([r],[p],[f]); assert source(v)["tp"]==1 and v["predictions"][0]["raw"]==p["raw"]

@case("contract-version-unknown-fields")
def _():
    bundle={"version":1,"mode":"project","files":[{k:v for k,v in FILE.items() if k!="source"}],
            "references":[],"predictions":[],"legacyStrict":LEGACY}
    assert c.evaluate(bundle,{PATH:SOURCE})["version"]==1
    for bad in (True,2,"1"): rejects(lambda:c.evaluate(mutate(bundle,"version",bad),{PATH:SOURCE}))
    rejects(lambda:c.evaluate(mutate(bundle,"unknown",True),{PATH:SOURCE}))
    rejects(lambda:run([mutate(row("r"),"extra",True)],[]))
    rejects(lambda:c.evaluate(bundle,{}))
    rejects(lambda:c.evaluate(bundle,{PATH:SOURCE,"other.js":SOURCE}))

@case("contract-json-duplicate-nonfinite-deep")
def _():
    for bad in (b'{"a":1,"a":2}',b'NaN',b'1e999',b'[Infinity]',b'['*33+b']'*33,b'{"x": "\\udfff"}'):
        rejects(lambda:c.load_json(bad))
    assert c.load_json(b'{"x":"\\ud83d\\ude00"}')=={"x":"😀"}

@case("contract-budgets")
def _():
    rejects(lambda:run([row("r")]*5001,[]))
    rejects(lambda:run([],[],[FILE]*129))
    rejects(lambda:c.CoordinateMap(b"x"*(c.MAX_SOURCE_BYTES+1)))
    rejects(lambda:c.maximum_matching({str(i):["x"] for i in range(c.MAX_ROWS+1)}))
    rejects(lambda:c.maximum_matching({"r":["p","p"]}))

def brute(graph):
    # Independent exhaustive recursive enumeration of unmatched or unused
    # right nodes; no alternating-path logic.
    left=list(graph)
    def search(i,used):
        if i==len(left): return 0
        best=search(i+1,used)
        for pred in graph[left[i]]:
            if pred not in used:
                best=max(best,1+search(i+1,used|{pred}))
        return best
    return search(0,set())

@case("contract-exhaustive-max-cardinality")
def _():
    count=0
    for mask in range(1<<9):
        g={str(i):[str(j) for j in range(3) if mask & (1<<(3*i+j))] for i in range(3)}
        actual=c.maximum_matching(g)
        assert len(actual)==brute(g) and len(set(actual.values()))==len(actual)
        assert all(r in g[l] for l,r in actual.items())
        count+=1
    assert count==512
    rng=random.Random(1827)
    for _ in range(256):
        g={str(i):[str(j) for j in range(4) if rng.choice((0,1))] for i in range(4)}
        assert len(c.maximum_matching(g))==brute(g)
    return {"graphs":768}

@case("contract-shuffle-tie-stability")
def _():
    g={"c":["2","1"],"a":["1","2"],"b":["1","3"]}
    expect=c.maximum_matching(g)
    for order in itertools.permutations(g):
        for reverse in (True,False):
            shuffled={k:list(reversed(g[k])) if reverse else list(g[k]) for k in order}
            assert c.maximum_matching(shuffled)==expect
    r1=row("a",operation="mac",family="HMAC",role="update"); r2=mutate(r1,"id","b")
    p1=mutate(r1,"id","y"); p2=mutate(r1,"id","z")
    assert run([r1,r2],[p1,p2])==run([r2,r1],[p2,p1])

@case("contract-project-isolated-explicit")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    a=run([r],[p],mode="project"); b=run([r],[p],mode="isolated")
    assert a["mode"]=="project" and b["mode"]=="isolated"
    assert {k:v for k,v in a.items() if k!="mode"}=={k:v for k,v in b.items() if k!="mode"}
    rejects(lambda:run([r],[p],mode="unknown"))

@case("contract-prediction-no-target-bytes")
def _():
    private=b"PRIVATE_SYNTHETIC_CANARY"
    f={**FILE,"source":private,"sourceSha256":hashlib.sha256(private).hexdigest()}
    v=run([],[],[f]); encoded=json.dumps(v).encode()
    assert private not in encoded and b'"source":' not in encoded

@case("contract-partition-conservation")
def _():
    r=row("r",operation="mac",family="HMAC",role="update")
    withheld=row("u",span=(13,24),selector=(13,17),operation="mac",family=c.make_field(state="disputed"),role="update")
    p=row("p",operation="mac",family="HMAC",role="update")
    wrong=row("wrong",operation="hash",family="HMAC",role="update")
    extra=row("extra",span=(13,24),selector=(13,17),operation="mac",family="HMAC",role="update")
    missing=row("missing",operation="mac",family=c.make_field(state="unavailable"),role="update")
    for e in run([r,withheld],[p,wrong,extra,missing])["endpoints"]:
        assert e["tp"]+e["fn"]==e["evaluable"]
        assert sum(e["referenceStates"].values())==e["full"]
        assert e["tp"]+e["fp"]+len(e["unadjudicatedPredictions"])+len(e["withheldPredictions"])==e["observationCount"]
        assert e["fp"]==len(e["knownFalsePredictions"])

@case("contract-preregistration-seal")
def _():
    d=Path(__file__).resolve().parent.parent/"docs"
    assert hashlib.sha256((d/"jsbench-contract.md").read_bytes()).hexdigest()=="c30acf633f477e2c731a3e3ab5e6dfbf4256d6d0573723c602a0e4445736babf"
    assert hashlib.sha256((d/"jsbench-contract-amendment.md").read_bytes()).hexdigest()=="e7e3494a5254f416cbd3c4f1d21349fd9123b486e005b7852c08a2f6b0bc5200"
    assert c.ENDPOINTS["authority"]==("provider","authority")

@case("contract-known-augmenting-path")
def _():
    assert c.maximum_matching({"a":["x","y"],"b":["x"]})=={"a":"y","b":"x"}
    assert c.maximum_matching({"a":["x"],"b":["x"]})=={"a":"x"}

@case("contract-context-separated-report")
def _():
    r=row("r",caller="local-closure",configuration="static-allowlist")
    p=row("p",caller="local-closure",configuration=c.make_field(state="abstained"))
    v=run([r],[p]); caller=endpoint(v,"caller"); config=endpoint(v,"configuration")
    assert caller["tp"]==1 and config["tp"]==0 and config["fn"]==1
    assert config["predictionAbstentions"]==1 and v["uncertainty"]["predictionFields"]["configuration"]["abstained"]==1

@case("contract-ambiguity-state-not-negative")
def _():
    r=row("r",operation="mac",family=c.make_field(state="disputed"),role="update")
    p=row("p",operation="mac",family=c.make_field(state="unavailable"),role="update")
    v=run([r],[p]); u=v["uncertainty"]
    assert u["metrics"] is None and u["referenceFields"]["family"]["disputed"]==1
    assert u["predictionFields"]["family"]["unavailable"]==1 and source(v)["full"]==1

@case("contract-exact-disjoint-identity-across-splits")
def _():
    a=row("same",operation="mac",family="HMAC",role="update")
    p=mutate(a,"id","p")
    f=mutate(FILE,"path","dev/b.js");f["split"]="replication"
    other={**a,"path":"dev/b.js","split":"replication","id":"other"}
    m=source(run([a,other],[p],[FILE,f]))
    assert m["tp"]==m["fn"]==1 and m["missingReferences"]==["other"]

def schema_sample():
    r=row("r",operation="mac",family="HMAC",role="update",provider="node:crypto",authority="public-lexical")
    p=row("p",operation="mac",family="HMAC",role="update",provider="node:crypto",authority="public-lexical")
    bundle={"version":1,"mode":"project","files":[{k:v for k,v in FILE.items() if k!="source"}],
            "references":[r],"predictions":[p],"legacyStrict":LEGACY}
    return {"input":bundle,"output":c.evaluate(bundle,{PATH:SOURCE})}

if __name__=="__main__":
    if sys.argv[1:]==["--schema-sample"]:
        print(json.dumps(schema_sample(),separators=(",",":"))); raise SystemExit(0)
    failed=0
    for name,fn in CASES:
        t=time.monotonic()
        try:
            additional=fn() or {}
            print(json.dumps({"test":name,"state":"pass","elapsedMs":round((time.monotonic()-t)*1000,3),**additional},sort_keys=True))
        except Exception as e:
            failed+=1
            print(json.dumps({"test":name,"state":"fail","errorType":type(e).__name__,"reason":str(e)[:180]},sort_keys=True))
    raise SystemExit(1 if failed else 0)

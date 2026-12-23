"""Deterministic development-only comparison for Python and native TypeScript TLS."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys

KEY=("provider","caller","line","column","consumer","role","setting")
REVIEW={"trust-chain":"disabled","hostname-check":"disabled","environment-policy":"explicit-disable"}
MATCHING_VERSION="strict-unit-matching-2"
BAD={"wrongCaller","wrongProvider","wrongSite","wrongConsumer","wrongRole","wrongSetting","wrongValue",
     "missing","extra","conflicting","duplicateActual","unexpectedUnknown","unsupportedExplicitReviewTriggers"}
KEY_FIELDS=set(KEY)|{"value"}

def index(table):
    """Keep frequency per value, so duplicate observations cannot disappear."""
    if type(table) is not list: raise ValueError("invalid evaluation table")
    merged=defaultdict(Counter)
    for r in table:
        if type(r) is not dict or set(r)!=KEY_FIELDS: raise ValueError("invalid evaluation unit fields")
        key=tuple(r[k] for k in KEY)
        path,caller,line,col,consumer,role,setting=key
        if (not isinstance(path,str) or not path or caller is not None and (not isinstance(caller,str) or not caller) or
            any(type(x) is not int or x<1 for x in (line,col)) or
            not all(isinstance(x,str) and x for x in (consumer,role,setting,r["value"]))):
            raise ValueError("invalid evaluation unit")
        merged[key][r["value"]]+=1
    return merged

def near(a,b):
    """One changed dimension only. Two changes cannot diagnose a unique cause."""
    if a==b: return None
    dimensions=((a[0],b[0],"wrongProvider"),(a[1],b[1],"wrongCaller"),(a[2:4],b[2:4],"wrongSite"),
                (a[4],b[4],"wrongConsumer"),(a[5],b[5],"wrongRole"),(a[6],b[6],"wrongSetting"))
    changed=[reason for left,right,reason in dimensions if left!=right]
    # A changed caller has its own coordinates; movement in that caller is
    # not a second independent defect when all evidence roles still match.
    if changed==["wrongCaller","wrongSite"]:return "wrongCaller"
    return changed[0] if len(changed)==1 else None

def match(truth, actual):
    want,got=index(truth),index(actual)
    if len(want)!=len(truth): raise ValueError("duplicate truth")
    score=Counter(labeled=len(want),actualUnits=len(got),actualRows=len(actual))
    score["duplicateActual"]=len(actual)-sum(len(values) for values in got.values())
    def triggers(table):
        return {k[:-1] for k,values in table.items() if REVIEW.get(k[-1]) in values}
    score["unsupportedExplicitReviewTriggers"]=len(triggers(got)-triggers(want))
    # Exact coordinates and identity are authoritative; do not steal these
    # rows for a near diagnosis even if their value or evidence is conflicting.
    for k in sorted(want.keys() & got.keys(),key=repr):
        v=got.pop(k); w=want.pop(k)
        if len(v)!=1: score["conflicting"]+=1; score["conflictingAtExpected"]+=1
        elif v.keys()!=w.keys():score["wrongValue"]+=1
        elif "unknown" in w:score["matchedUnknown"]+=1
        else:score["matchedDefinite"]+=1
    def signatures(k,values):
        dimensions=(k[0],k[1],k[2:4],k[4],k[5],k[6])
        masks=((0,),(1,),(2,),(3,),(4,),(5,),(1,2))
        for mask in masks:
            yield (mask,tuple(a for i,a in enumerate(dimensions) if i not in mask),tuple(sorted(values)))
    def buckets(table):
        result=defaultdict(list)
        for key,values in table.items():
            if len(values)!=1:continue
            for signature in signatures(key,values):
                # One extra entry suffices to prove ambiguity.
                if len(result[signature])<2:result[signature].append(key)
        return result
    def unique_near(bins,key,values):
        possible=set()
        for signature in signatures(key,values):
            matches=bins.get(signature,())
            if len(matches)>1:return None
            possible.update(matches)
        return next(iter(possible)) if len(possible)==1 else None
    wanted_buckets,actual_buckets=buckets(want),buckets(got)
    for a in sorted(tuple(want),key=repr):
        b=unique_near(actual_buckets,a,want[a])
        if b is not None and unique_near(wanted_buckets,b,got[b])==a:
            why=near(a,b)
            assert why is not None # exact keys were reserved in phase one
            score[why]+=1;want.pop(a);got.pop(b)
    score["missing"]=len(want)
    # Keep legacy aggregate buckets and expose a separate strictly scoped
    # unknown counter so older tests retain their non-definite semantics.
    score["extra"]=0
    score["outOfTruthUnknown"]=0
    # All actual units were indexed without looking at expected answers. A
    # benchmark may label only some ancillary settings: keep those observations
    # in separate diagnostics rather than silently dropping them or claiming
    # they were wrong. Trust-chain is always in the stated evaluation scope.
    labeled_settings={r["setting"] for r in truth}|{"trust-chain"}
    for key,values in got.items():
        if len(values)>1:
            score["conflicting"]+=1;score["conflictingExtra"]+=1
        elif set(values)=={"unknown"}:
            score["outOfTruthUnknown"]+=1
            if key[-1] in labeled_settings:score["unexpectedUnknown"]+=1
        elif key[-1] in labeled_settings:score["extra"]+=1
        else:score["outOfTruthSettings"]+=1
    return dict(sorted(score.items()))

def score_case(id,language,spec,actual):
    if type(spec) is not dict or spec.get("coverage") not in ("complete","partial"):
        raise ValueError("invalid expected coverage")
    def terminal(status,coverage,reason):
        return dict(id=id,language=language,status=status,coverage=coverage,tally=None,reason=reason)
    if "truth" not in spec or len(index(spec["truth"]))!=len(spec["truth"]):
        raise ValueError("invalid or duplicate expected evidence")
    if actual is None:
        return terminal("unusable","unusable","no-case-output")
    if type(actual) is not dict or actual.get("coverage") not in ("complete","partial","runtime-unavailable","unusable"):
        return terminal("unusable","unusable","invalid-case-output")
    coverage=actual["coverage"]
    if coverage in ("runtime-unavailable","unusable"):
        if set(actual)!={"coverage"}:return terminal("unusable","unusable","contradictory-case-output")
        return terminal("skipped" if coverage=="runtime-unavailable" else "unusable",coverage,coverage)
    if set(actual)!={"coverage","facts"}:return terminal("unusable","unusable","invalid-case-output")
    # A malformed oracle is an authoring error, unlike a broken observed row.
    try: index(actual["facts"])
    except ValueError: return terminal("unusable","unusable","invalid-observed-units")
    score=match(spec["truth"],actual["facts"])
    reasons=(["coverage-mismatch"] if coverage!=spec["coverage"] else [])+[k for k in sorted(BAD) if score.get(k,0)]
    return dict(id=id,language=language,status="fail" if reasons else "pass",coverage=coverage,tally=score,
                **({"reason":",".join(reasons)} if reasons else {}))

def self_test():
    row=dict(provider="p.py",caller="c.py",line=3,column=1,consumer="python.requests.request",role="client",setting="trust-chain",value="disabled")
    tests=[
      ([row],[row,row],"matchedDefinite"),([row],[dict(row,caller="x.py")],"wrongCaller"),
      ([row],[dict(row,provider="x.py")],"wrongProvider"),([row],[dict(row,value="enabled")],"wrongValue"),
      ([],[row],"extra"),([row],[],"missing"),([row],[row,dict(row,value="enabled")],"conflicting"),
    ]
    for t,a,w in tests: assert match(t,a)[w]==1,w
    assert match([], [row])["unsupportedExplicitReviewTriggers"]==1
    assert match([row], [row])["unsupportedExplicitReviewTriggers"]==0
    paired=dict(row,setting="hostname-check")
    assert match([row],[row,paired])["unsupportedExplicitReviewTriggers"]==0
    assert match([row],[row,paired]).get("extra",0)==0
    assert match([], [row,paired])["unsupportedExplicitReviewTriggers"]==1
    plan={"truth":[row],"coverage":"complete"}
    assert score_case("x","python",plan,{"coverage":"partial","facts":[row]})["status"]=="fail"
    assert score_case("x","python",plan,None)["tally"] is None
    assert score_case("x","node",plan,{"coverage":"runtime-unavailable"})["status"]=="skipped"
    obs=dict(file="main.ts",line=2,column=1,role="client",consumer="node.tls.connect",
             confidence="conditional",settings=[dict(name="trust-chain",value="unknown")])
    assert facts([dict(obs,siteKind="declaration")],"node")==[]
    assert facts([dict(obs,siteKind="direct")],"node")[0]["value"]=="unknown"
    return len(tests)+10

def facts(rows,language):
    """Normalize observations under a fixed scope; never receive fixture truth."""
    if type(rows) is not list or language not in ("python","node"):raise ValueError("invalid observation scope")
    data=[]
    required={"file","line","column","consumer","role","confidence","settings"}
    optional={"invocation","callerFile"}|({"siteKind"} if language=="node" else set())
    for r in rows:
        if (type(r) is not dict or not required<=r.keys() or set(r)-required-optional or not all(isinstance(r.get(k),str) and r[k] for k in ("file","consumer","role")) or
            r["role"] not in {"client","server","unknown","configuration-only"} or
            r.get("confidence") not in ("high","conditional") or not isinstance(r.get("settings"),list) or
            not r["consumer"].startswith(language+".")):
            raise ValueError("invalid observation")
        inv=r.get("invocation")
        if ("callerFile" in r and (inv is None or not isinstance(r["callerFile"],str) or
                not r["callerFile"] or r["callerFile"]==r["file"])):
            raise ValueError("inconsistent invocation metadata")
        for point in (r,inv) if inv is not None else (r,):
            if not isinstance(point,dict) or any(type(point.get(k)) is not int or point[k]<1 for k in ("line","column")):
                raise ValueError("bad observation coordinates")
        if inv is not None and set(inv)!={"line","column"}:
            raise ValueError("bad invocation metadata")
        names=set()
        for setting in r["settings"]:
            if (not isinstance(setting,dict) or set(setting)!={"name","value"} or
                not all(isinstance(v,str) and v for v in setting.values()) or setting["name"] in names):
                raise ValueError("invalid or contradictory setting")
            names.add(setting["name"])
        if ("siteKind" in r and r["siteKind"] not in ("direct","guarded-direct","declaration")) or (
                language=="node" and "siteKind" not in r):
            raise ValueError("invalid lexical metadata")
        if r["role"]!="client":continue
        if inv is None:
            # Python has no independently supplied lexical AST labels in this
            # probe; preserve its older high-confidence declaration convention.
            if language=="node" and r["siteKind"]=="declaration":continue
            if language=="python" and r["confidence"]!="high":continue
        point=inv if inv is not None else r
        for pair in r["settings"]:
            setting,value=pair["name"],pair["value"]
            if value in ("default","optional"):continue
            data.append(dict(provider=r["file"],caller=(r.get("callerFile",r["file"]) if inv is not None else None),
                line=point["line"],column=point["column"],consumer=r["consumer"],role=r["role"],setting=setting,value=value))
    return data

def payload(case,language):
    spec=case["languages"][language]
    is_lang=(lambda p:p.endswith(".py")) if language=="python" else (lambda p: bool(re.search(r"\.(?:[cm]?[tj]s|[tj]sx)$",p)))
    skipped=sorted(spec.get("skipped",[]))
    files=[dict(path=p,source=s) for p,s in sorted(case["files"].items()) if is_lang(p) and p not in skipped]
    return dict(id=case["id"],files=files,skipped=skipped)

def run_python(root,core,cases):
    script=root/"scripts/test-reliability-dev.py"
    worker=root/"src/lib/python-tls-flow.py"
    proc=subprocess.run([sys.executable,"-I","-S","-B",str(script),str(worker),"--self-test","--output",str(core)],
        capture_output=True,timeout=180)
    history=json.loads(core.read_text(encoding="utf-8"))
    history["exit"]=proc.returncode
    helper=runpy.run_path(str(script))
    result={}
    for case in cases:
        if "python" not in case["languages"]:continue
        p=payload(case,"python")
        req=dict(version=1,inputs=p["files"],project=True,localModules=[],skippedPaths=p["skipped"])
        obj,mode=helper["worker_call"](worker,"v1",json.dumps(req,ensure_ascii=False).encode())
        if obj is None or mode not in ("ok","partial") or sorted(r.get("file","") for r in obj["results"])!=[f["path"] for f in p["files"]]:
            result[p["id"]]={"coverage":"unusable"};continue
        try:
            native=[dict(row,file=entry["file"]) for entry in obj["results"] for row in entry["result"]["observations"]]
            result[p["id"]]={"coverage":"partial" if mode=="partial" else "complete","facts":facts(native,"python")}
        except (KeyError,TypeError,ValueError):result[p["id"]]={"coverage":"unusable"}
    return history,result

def exact_json(data):
    def unique(items):
        result={}
        for key,value in items:
            if key in result:raise ValueError("duplicate JSON property")
            result[key]=value
        return result
    def invalid(_):
        raise ValueError("non-JSON number")
    return json.loads(data,object_pairs_hook=unique,parse_constant=invalid)

def run_node(root,cases):
    node=shutil.which("node")
    tsx=root/"node_modules/tsx/dist/cli.mjs"
    if node is None or not tsx.is_file():return {"status":"runtime-unavailable","reason":"missing-node-or-local-tsx"},{}
    entries=[payload(c,"node") for c in cases if "node" in c["languages"]]
    probe=Path(__file__).with_name("releasegate-node-probe.ts")
    try:
        p=subprocess.run([node,str(tsx),str(probe),str(root)],input=json.dumps(entries).encode(),capture_output=True,timeout=90)
        if p.returncode==69:return {"status":"runtime-unavailable","reason":"missing-local-typescript"},{}
        if p.returncode:return {"status":"unusable","exit":p.returncode},{}
        obj=exact_json(p.stdout.decode("utf-8","strict"))
        if (type(obj) is not dict or set(obj)!={"node","typescript","cases"} or
            not all(isinstance(obj[key],str) and 0<len(obj[key])<=80 for key in ("node","typescript")) or
            type(obj["cases"]) is not list or any(type(row) is not dict or set(row)!={"id","coverage","observations"} for row in obj["cases"]) or
            [r["id"] for r in obj["cases"]]!=[e["id"] for e in entries]):
            return {"status":"unusable","reason":"unexpected-case-outputs"},{}
        results={}
        for r in obj["cases"]:
            try:
                if r["coverage"] not in {"partial","complete"} or not isinstance(r["observations"],list):
                    raise ValueError("invalid coverage")
                results[r["id"]]=dict(coverage=r["coverage"],facts=facts(r["observations"],"node"))
            except (KeyError, TypeError, ValueError):
                results[r["id"]]={"coverage":"unusable"}
        return {"status":"native","node":obj["node"],"typescript":obj["typescript"],"exit":0},results
    except (KeyError,TypeError,ValueError,subprocess.TimeoutExpired):
        return {"status":"unusable","reason":"invalid-or-timeout"},{}


def case_map(report):
    if type(report) is not dict or type(report.get("cases")) is not list or not report["cases"]:
        raise ValueError("missing comparison cases")
    result={}
    for row in report["cases"]:
        if (type(row) is not dict or not all(isinstance(row.get(key),str) and row[key] for key in ("id","language")) or
            row.get("status") not in ("pass","fail","skipped","unusable","deferred","baseline-gap")):
            raise ValueError("invalid comparison case")
        key=(row["id"],row["language"])
        if key in result:raise ValueError("duplicate comparison case")
        result[key]=row
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scanner",type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument("--fixtures",type=Path,default=Path(__file__).with_name("fixtures")/"releasegate-mixed.json")
    p.add_argument("--compare",type=Path,help="optional baseline JSON made by this same command")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    root=a.scanner.resolve()
    a.output=a.output.resolve()
    if a.output.is_relative_to(root):p.error("the report must be outside the scanner input/source root")
    raw=a.fixtures.read_bytes()
    cases=json.loads(raw)
    sibling=a.fixtures.with_name("releasegate-node.json")
    node_raw=sibling.read_bytes()
    cases+=json.loads(node_raw)
    if len({c["id"] for c in cases})!=len(cases):raise ValueError("duplicate fixture ID")
    controls=self_test()
    from tempfile import TemporaryDirectory
    with TemporaryDirectory(prefix="qs-development-") as d:
        history,py=run_python(root,Path(d)/"history.json",cases)
    ns,native=run_node(root,cases)
    results=[]
    for c in cases:
        for lang,spec in sorted(c["languages"].items()):
            actual=(py if lang=="python" else native).get(c["id"])
            if lang=="node" and ns["status"]=="runtime-unavailable":actual={"coverage":"runtime-unavailable"}
            results.append(score_case(c["id"],lang,spec,actual))
    scopes={}
    for lang in ("python","node"):
        subset=[r for r in results if r["language"]==lang]
        measured=[r for r in subset if r["tally"] is not None]
        scopes[lang]={"authoredProjects":len(subset),"executedAndUsableProjects":len(measured),
            "counts":dict(Counter(r["status"] for r in subset)),
            "scopedLabeledUnits":sum(r["tally"]["labeled"] for r in measured) if measured else None}
    report={"version":"releasegate-development-1","matchingVersion":MATCHING_VERSION,"fixtureIdentities":{"mixedSha256":hashlib.sha256(raw).hexdigest(),"nodeSha256":hashlib.sha256(node_raw).hexdigest(),"historicalPythonSha256":history["oracleSha256"]},
        "toolVersions":{"python":sys.version.split()[0],"nodeRuntime":ns},"artificialControls":controls,
        "scopedDevelopment":scopes,"cases":history["cases"]+results,"originalPython":history,
        "actualReportRecommendations":"not-assessed-by-analyzer-only-benchmark"}
    if a.compare:
        baseline=exact_json(a.compare.read_text(encoding="utf-8"))
        if (baseline.get("version")!=report["version"] or baseline.get("matchingVersion")!=MATCHING_VERSION or
            baseline.get("fixtureIdentities")!=report["fixtureIdentities"]):
            p.error("baseline benchmark matcher or oracle identity differs")
        try:before,after=case_map(baseline),case_map(report)
        except ValueError:p.error("invalid or duplicate comparison case")
        if before.keys()!=after.keys(): p.error("baseline case set differs")
        report["comparison"]=[dict(id=k[0],language=k[1],baselineStatus=before[k]["status"],
            finalStatus=after[k]["status"],changed=before[k]!=after[k]) for k in sorted(after)]
    a.output.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    print(json.dumps({"fullHistoricalPythonExit":history["exit"],"development":scopes},sort_keys=True))
    return int(history["exit"]!=0 or any(r["status"] in ("fail","unusable") for r in results))

if __name__=="__main__":sys.exit(main())

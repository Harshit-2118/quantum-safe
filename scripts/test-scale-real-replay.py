"""Named Phase 4 baseline and real-source assertions with redacted receipts only."""
from __future__ import annotations
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("scale_replay",ROOT/"scripts/scale-real-replay.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
r=m.runner

def need(ok,message):
    if not ok:raise AssertionError(message)

def stable(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--handoff",type=Path,required=True)
    p.add_argument("--outer-handoff",type=Path,required=True)
    p.add_argument("--baseline-root",type=Path,required=True)
    p.add_argument("--baseline-receipts",type=Path,required=True)
    p.add_argument("--strict-json",type=Path)
    p.add_argument("--strict-log",type=Path)
    p.add_argument("--replay-output",type=Path)
    p.add_argument("--oracle",type=Path)
    p.add_argument("--oracle-baseline",type=Path)
    p.add_argument("--tree",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    a.handoff=a.handoff.resolve(strict=True);a.outer_handoff=a.outer_handoff.resolve(strict=True);a.baseline_root=a.baseline_root.resolve(strict=True)
    m.verify_tree(a.outer_handoff.resolve(),ROOT,a.tree)
    m.verify_tree(a.outer_handoff.resolve(),a.baseline_root.resolve(),m.PHASE4_BASE)
    manifest=m.provenance.validate_manifest(a.handoff)
    base_rows=m.read_jsonl(a.baseline_receipts)
    r.validate_receipts(a.handoff,base_rows,tree=m.PHASE4_BASE)
    base=m.matching.build_report(a.handoff,base_rows)
    prior=m.historical(a.outer_handoff)
    hist=m.compare(prior,base,lane="historical-to-fresh-baseline")
    observed={}
    tasks=[]
    def check(k,expected,mode,test):
        try:
            value=test();state="pass";reason=None
            if isinstance(value,tuple) and len(value) in (2,3) and value[0]=="partial":
                state="partial";reason=str(value[1]);value=value[2] if len(value)==3 else {"limitation":reason}
        except (AssertionError,ValueError,KeyError,TypeError) as e:
            state="fail";reason=str(e)[:200];value={"failure":reason}
        observed[k]={"state":state,"observed":value,"mode":mode}
        row={"id":k,"state":state,"first":stable(value),"expected":expected,"observed":stable(value),"mode":mode,"batch":"B-REAL-SCALE","test":k}
        if reason:row["reason"]=reason
        tasks.append(row)
    def yes(ok,v):
        need(ok,"assertion-rejected")
        return v
    default_proj=lambda rows:[x for x in rows if x["command"] in m.SCALE_COMMANDS and x["mode"]=="project"]
    def freeze_args():
        # Existing runner validator checked exact argv, source identity, no unknown flag.
        need(all("--scale-project" not in x["argv"] and "--scale-summary" not in x["argv"] for x in base_rows),"baseline-scale-flag")
        counts=collections.Counter((x["command"],x["mode"]) for x in base_rows)
        need(len(counts)==6 and set(counts.values())=={31,6},"baseline-cohort")
        return [{"command":k[0],"mode":k[1],"count":v} for k,v in sorted(counts.items())]
    check("01-01","Actual unchanged frozen command and cohort arguments","measurement",freeze_args)
    def runtime():
        identities={stable(x["runtime"]) for x in base_rows};need(len(identities)==1,"runtime-split")
        d=json.loads(next(iter(identities)));kit=r.kit_identity(a.handoff,a.baseline_root)
        need(all(d[k]==kit[k] for k in kit),"runtime-kit-pin")
        need(all(x["evidenceTier"]==("native-node-entrypoint-supplied-kit" if x["command"]=="source-inventory" else "node-type-stripping-adapter") for x in base_rows),"fidelity")
        return {"identity":d,"defaultTier":"node-type-stripping-adapter","sourceTier":"native-node-entrypoint-supplied-kit"}
    check("01-02","One runtime identity with exact kit and explicit adapter/native distinction","measurement",runtime)
    def hashes():
        for f in manifest:
            d=r.safe_read(a.handoff,f["path"]);need(r.sha(d)==f["sha256"] and len(d)==f["bytes"],"manifest-bytes")
        return {"files":len(manifest),"bytes":sum(x["bytes"] for x in manifest),"uniqueHashes":len({x["sha256"] for x in manifest})}
    check("01-03","31 admitted manifest source hashes and byte counts","static",hashes)
    def repos():
        counts=collections.Counter(f["repo"] for f in manifest)
        need(len(counts)==6 and sum(counts.values())==31,"repo-map")
        need(all(len({f["commit"] for f in manifest if f["repo"]==repo})==1 for repo in counts),"repo-commit")
        return dict(sorted(counts.items()))
    check("01-04","Six exact repository cohorts, one pinned commit each","static",repos)
    def dist(rows):
        x=[v for v in default_proj(rows) if v["group"]=="panva/jose"]
        need(len(x)==2,"jose-membership")
        for v in x:
            need(v["summary"]["reportedFiles"]==v["summary"]["reportedBytes"]==0 and len(v["files"])==8,"jose-read")
            need(all(f["seenBytes"]==0 and f["status"]=="unavailable" and "excluded-by-native-policy" in f["reasons"] and not f["predictions"] for f in v["files"]),"jose-omission")
        return [{"command":v["command"],"files":[f["fileId"] for f in v["files"]],"omittedBytes":sum(f["bytes"] for f in v["files"])} for v in x]
    check("01-05","Actual default project dist exclusion; no de-anonymization","measurement",lambda:dist(base_rows))
    def opaque(rows,allow_more=False):
        x=[v for v in default_proj(rows) if v["summary"]["privacyWithheld"] and v["summary"]["reportedFiles"]>0]
        need(len(x)>=6 if allow_more else len(x)==6,"opaque-membership")
        need(all(len(v["files"])>1 and all(f["status"]=="unavailable" and f["seenBytes"] is None and not f["predictions"] and f["reasons"]==["source-attribution-withheld"] for f in v["files"]) for v in x),"opaque-map")
        return [{"command":v["command"],"group":v["group"],"fileCount":len(v["files"]),"unattributed":v["summary"]["unattributedPredictions"]} for v in x]
    check("01-06","Withholding trace keeps opaque project files unassigned","measurement",lambda:opaque(base_rows))
    def unattributed(rows):
        n=collections.Counter()
        for v in default_proj(rows):n[v["command"]]+=v["summary"]["unattributedPredictions"]
        need(set(n)==set(m.SCALE_COMMANDS),"unattributed-membership")
        return dict(sorted(n.items()))
    check("01-07","Exactly 140 unattributed per default project lane","measurement",lambda:yes(unattributed(base_rows)=={k:140 for k in m.SCALE_COMMANDS},unattributed(base_rows)))
    check("01-08","111 actual baseline invocations, no rejected contracts","measurement",lambda:yes(len(base_rows)==111 and all(v["failure"] is None for v in base_rows),{"count":len(base_rows),"exitCounts":dict(collections.Counter(str(v["exit"]) for v in base_rows))}))
    check("01-09","Six historical→fresh baseline site/prediction/accounting sets exact equality","measurement",lambda:yes(len(hist)==6 and all(all(v["fieldsEqual"].values()) for v in hist),[{"id":v["id"],"equal":v["fieldsEqual"]} for v in hist]))
    if a.strict_json and a.strict_log:
        def strict():
            fj=r.unique_json(a.strict_json.read_bytes());results=fj["results"];ty=next(v for v in results if v["id"]=="typecheck")
            need(len(results)==len({x["id"] for x in results}),"strict-duplicate")
            diag=[line for line in a.strict_log.read_text(errors="replace").splitlines() if re.match(r"^.*\(\d+,\d+\): error TS\d+:",line)]
            # Hash only normalized diagnostic text; do not return source/path.
            norm=collections.Counter(x.replace(str(a.baseline_root.resolve()),"<source>") for x in diag)
            return {"states":dict(collections.Counter(x["state"] for x in results)),"typecheckState":ty["state"],"typecheckExit":ty["exit"],"diagnostics":len(diag),"digest":hashlib.sha256(json.dumps(sorted(norm.items()),sort_keys=True).encode()).hexdigest()}
        check("01-10","Reconcile actual original baseline typecheck gate without waiver","measurement",strict)
    def matrix():
        result=m.provenance.contract_matrix(a.baseline_root)
        need(len(result)==27 and len({v["id"] for v in result})==27,"matrix-membership")
        for item in result:
            for w in item["witnesses"]:
                need(r.sha(r.safe_read(a.baseline_root,w["path"]))==w["sha256"] and all(n>0 for n in w["lines"]),"matrix-witness")
        return {"distinctContracts":len(result),"witnesses":sum(len(x["witnesses"]) for x in result)}
    check("01-11","27 baseline command surface witnesses; distinguish static and unavailable","static",matrix)
    def model():
        cli=r.safe_read(a.baseline_root,"scripts/cli.ts").decode()
        needles=["pythonSources.length>=128","javascriptSources.length>=64","pythonSourceBytes+size>4*1024*1024","javascriptBytes+size>4*1024*1024","if (!projectTls) return readdir","if (!projectTls) return readFile","flushPythonSpill","const protectSourceScope"]
        need(all(n in cli for n in needles),"model-source-drift")
        return {"sourceSha256":r.sha(cli.encode()),"perWorker":{"pythonFiles":128,"jsTsFiles":64,"bytes":4*1024*1024,"singleBytes":1024*1024},"normalWalk":"historical unbounded enumeration/read","spill":"Python independent batch, no cross-spill authority; JS file-only","privacy":"separate gate retained"}
    check("01-12","Checkpoint effective baseline resource and spill model from actual CLI","static",model)

    if a.replay_output:
        root=a.replay_output
        ordinary=m.read_jsonl(root/"detail-scale-real-default-receipts.jsonl");r.validate_receipts(a.handoff,ordinary,tree=a.tree)
        scaled=m.read_jsonl(root/"detail-scale-real-opt-in-receipts.jsonl")
        need(scaled,"scale-receipts")
        identity=scaled[0]["runtime"];m.validate_scaled(scaled,manifest,tree=a.tree,identity=identity)
        ca=m.matching.build_report(a.handoff,ordinary);sc=m.summarize_scale(a.handoff,scaled)
        cdelta=m.compare(base,ca,lane="fresh-default-baseline-to-candidate");sdelta=m.compare(ca,sc,lane="fresh-default-to-explicit-scale")
        comparisons=m.read_jsonl(root/"detail-scale-real-comparison.jsonl")
        need(comparisons==hist+cdelta+sdelta,"returned-comparison-drift")
        def baseline_receipts():
            need(all(v["sourceDigestBefore"]==v["sourceDigestAfter"] and v["benchmarkTree"]==m.PHASE4_BASE for v in base_rows),"baseline-source-identity")
            return {"freshSourceTree":m.PHASE4_BASE,"sourceBytesStable":len(base_rows)}
        check("14-01","Fresh baseline input trees unchanged for every invocation","measurement",baseline_receipts)
        check("14-02","111 candidate actual ordinary and 74 opt-in receipts on exact tree, both redacted contracts accepted","measurement",lambda:yes(len(ordinary)==111 and len(scaled)==74 and all(x["failure"] is None for x in ordinary+scaled),{"ordinary":len(ordinary),"optIn":len(scaled),"rejected":sum(x["failure"] is not None for x in ordinary+scaled)}))
        def delta():
            need(len(cdelta)==6 and len(sdelta)==4,"comparison-lanes")
            need(all(not v["exactGained"] and not v["exactLost"] and all(v["fieldsEqual"].values()) for v in cdelta),"unflagged-regression")
            return {"ordinaryExactSemanticSets":6,"optInComparedSets":4,
              "scaledDifferences":[{"id":v["id"],"siteChanges":len(v["siteChanges"]),"fileChanges":len(v["fileChanges"]),"predictionChanges":len(v["predictionChanges"]),"added":len(v["predictionsAdded"]),"removed":len(v["predictionsRemoved"])} for v in sdelta]}
        check("14-03","Unflagged semantics identical while flag-specific changes fully accounted","measurement",delta)
        def retained():
            all_delta=cdelta+sdelta
            lost=[{"id":v["id"],"siteIds":v["exactLost"]} for v in all_delta if v["exactLost"]]
            if lost:return ("partial","Specific opt-in exact site losses; inspect detail-scale-real-comparison.jsonl; no loss hidden",lost)
            return [{"id":v["id"],"retained":[*v["exactRetained"]],"gained":[*v["exactGained"]]} for v in all_delta]
        check("14-04","Retain exact compatible references by stable IDs","measurement",retained)
        def unsupported():
            prior_runs={(x["command"],x["mode"]):x for x in ca["runs"]};result=[]
            for x in sc["runs"]:
                old={v["id"]:v for v in prior_runs[(x["command"],x["mode"])]["predictions"]}
                newer=[v for v in x["predictions"] if v["id"] not in old]
                # All new observations stay in declared categories; no inferred precision.
                need(all(v["state"] in ("matched","unmatched","unassessed") and v["reason"] for v in newer),"new-fact-state")
                result.append({"command":x["command"],"mode":x["mode"],"newByState":dict(collections.Counter(v["state"] for v in newer)),"unassessedNewIds":[v["id"] for v in newer if v["state"]=="unassessed"]})
            return result
        check("14-05","New unsupported/unassessed facts recorded separately, no promotion","measurement",unsupported)
        check("14-06","Ordinary and opt-in real-source dist omissions remain explicit and equal","measurement",lambda:yes(dist(ordinary)==dist(scaled),{"ordinary":dist(ordinary),"optIn":dist(scaled)}))
        def totals():
            ordinary_n=unattributed(ordinary);scaled_n=unattributed(scaled)
            need(ordinary_n=={k:140 for k in m.SCALE_COMMANDS},"ordinary-withholding-regression")
            old_opaque=opaque(ordinary);new_opaque=opaque(scaled,allow_more=True)
            need({(x["command"],x["group"]) for x in old_opaque}<={(x["command"],x["group"]) for x in new_opaque},"scale-privacy-regression")
            if scaled_n!=ordinary_n:return ("partial","Opt-in aggregate withheld finding count changed; opaque identities remain withheld; see comparison",{"ordinary":ordinary_n,"optIn":scaled_n,"groups":new_opaque})
            return {"ordinary":ordinary_n,"optIn":scaled_n}
        check("14-07","Unattributed totals reconciled; no source ordinal assignments","measurement",totals)
        # Separate synthetic product-link and negative-control receipts, never merged with real-source scorer.
        if a.oracle:
            od=m.read_jsonl(a.oracle)
            byid={x.get("id"):x for x in od if isinstance(x,dict)}
            oracle_old={x.get("id"):x for x in m.read_jsonl(a.oracle_baseline)} if a.oracle_baseline else {}
            def exact(x):
                v=x.get("observation") or {}
                pts=v.get("rangeEvidence") or []
                if not pts or any(q.get("exactBoundSha512") is None for q in pts):return None
                return sum(q["exactBoundSha512"] for q in pts)
            def link_fact(k,code):
                x=byid[k]
                need(x.get("mode")=="scaled" and "--scale-project" in x["command"] and x.get("tier")=="node-type-stripping-adapter","oracle-fidelity")
                need(x["receipt"]["exit"] in (0,2) and not x["receipt"]["timeout"],"oracle-exit")
                inner=byid.get("INTERNAL-"+code,{})
                return {"id":k,"cliExact":exact(x),"cliExit":x["receipt"]["exit"],"internalExact":(inner.get("observations") or {}).get(k,{}).get("exactBoundSha512"),"sourceTree":x["sourceTree"],"graphModules":{"python":(x.get("observation") or {}).get("pythonProjectModules"),"jsTs":(x.get("observation") or {}).get("jsProjectModules")}}
            def links():
                result=[]
                for c in ("PY","JS","TS"):
                    k=f"POS-{c}-OVER";x=link_fact(k,c);base=oracle_old.get(k)
                    need(base and base["sourceTree"]==x["sourceTree"],"oracle-baseline-integrity")
                    x["beforeCliExact"]=exact(base);x["beforeExit"]=base["receipt"]["exit"];result.append(x)
                if not all(x["cliExact"] is not None and x["cliExact"]>=1 for x in result):
                    return ("partial","At least one public above-cap caller is still unobservable; internal exact probes remain separate in oracle receipts.",result)
                return result
            check("14-08","Three distinct languages retain actual above-cap caller links with baseline-matched synthetic inputs","review",links)
            def negatives():
                result=[link_fact(f"NEG-{c}-{k}",c) for c in ("PY","JS","TS") for k in ("wrong","missing")]
                need(all(not x["cliExact"] and not x["internalExact"] for x in result),"oracle-false-positive")
                if any(x["cliExact"] is None for x in result):
                    return ("partial","At least one wrong/missing twin lacks public named attribution; preserve direct synthetic helper receipt separately.",result)
                return result
            check("14-10","Wrong-caller and missing-provider twins for every language, separate from historical scorer","review",negatives)
        check("14-09","Historical strict, label population and crosswalk immutable, not fresh results","measurement",lambda:yes(prior["history"]==base["history"]==ca["history"] and prior["population"]==ca["population"] and prior["crosswalkSha256"]==ca["crosswalkSha256"],{"population":ca["population"],"historicalStrict":ca["history"],"historicalTree":m.HIST_TREE,"freshTree":a.tree}))
        def precision():
            vals=[(v["command"],v["mode"],next(x for x in v["summaries"]["strata"] if x["dimension"]=="overall")["precision"]) for a_ in (base,ca,sc) for v in a_["runs"]]
            need(all(x[2] is None for x in vals),"invented-precision")
            return {"lanes":len(vals),"precision":"null on all"}
        check("14-11","Precision remains null for all 16 baseline/candidate/opt-in command cohorts","measurement",precision)
        def fidelity():
            need(all(("--scale-project" in v["argv"])==False for v in ordinary),"ordinary-flag")
            need(all(v["command"] in m.SCALE_COMMANDS and v["scaleEnabled"] and "--scale-project" in v["argv"] and v["evidenceTier"]=="node-type-stripping-adapter" for v in scaled),"opt-in-tier")
            need(all(v["evidenceTier"]=="native-node-entrypoint-supplied-kit" for v in ordinary if v["command"]=="source-inventory"),"source-tier")
            return {"defaultAdapter":sum(v["command"]!="source-inventory" for v in ordinary),"optionalNative":sum(v["command"]=="source-inventory" for v in ordinary),"scaledAdapter":len(scaled),"noOptionalScaled":True}
        check("14-12","Separate actual default adapter, source-inventory native and opt-in adapter receipts","measurement",fidelity)
    m.verify_tree(a.outer_handoff.resolve(),ROOT,a.tree)
    a.output.mkdir(mode=0o700,exist_ok=False)
    m.write_rows(a.output/"detail-scale-real-tasks.jsonl",tasks)
    m.write_rows(a.output/"detail-scale-real-assertions.jsonl",[{"id":k,**v} for k,v in sorted(observed.items())])
    print(json.dumps({"tests":{k:("pass" if v["state"]=="pass" else "disputed" if v["state"]=="partial" else "fail") for k,v in observed.items()}},sort_keys=True))
    return 1 if any(v["state"]=="fail" for v in observed.values()) else 0
if __name__=="__main__":sys.exit(main())

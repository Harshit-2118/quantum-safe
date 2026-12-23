"""Additive v2 JS/TS and source-context endpoint; keep the v1 Python evaluator."""
import argparse, collections, hashlib, json, os, runpy, shutil, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OLD=runpy.run_path(str(ROOT/"scripts/field-evaluation.py"))
LOC=runpy.run_path(str(ROOT/"scripts/closure-location.py"))
CTX=runpy.run_path(str(ROOT/"scripts/closure-context.py"))
need=OLD["need"];sha=OLD["sha"];read_json=OLD["read_json"];read_path=OLD["read_path"]
match=OLD["match_sites"];metrics=OLD["metrics"]
RUBRIC_SHA="030cc32f0b52c43be29c11259b1e3684e3f38d6570e419e8721f94bb686c8dc6"

def canonical_family(name):
    if name.startswith("RSA"):return "RSA"
    if name=="EC key generation":return "EC"
    return name

def js_prediction(f,row):
    rule=row.get("rule")
    need(type(rule)is str and type(row.get("ordinal"))is int and type(row.get("line"))is int and type(row.get("column"))is int)
    c=row.get("callee") or ""
    role=row.get("operation")
    if not role:
        if c.endswith((".createHash",".hash")):role="digest"
        elif c.endswith(".createHmac"):role="mac"
        else:role="unknown"
    provider="node:crypto" if c.startswith(("node:crypto.","crypto.")) else "WebCrypto" if c.startswith("webcrypto.") else "unknown"
    return {"id":f["id"]+":"+str(row["ordinal"]),"sha256":f["sha256"],"line":row["line"],"column":row["column"],"family":canonical_family(rule),"provider":provider,"role":role,"evidence":"call","context":"source-invocation"}

def js_expected(row,source=None):
    need(all(type(row.get(k)) is str for k in ("expectedFamily","expectedProvider","expectedRole")))
    c=row["column"]
    if source is not None:c=LOC["normalize_position"](source,row["line"],c,"codepoint")["column"]
    return {"id":row["id"],"sha256":row["sha256"],"line":row["line"],"column":c,"family":row["expectedFamily"],"provider":row["expectedProvider"],"role":row["expectedRole"],"evidence":"call","context":"source-invocation"}

def js_measure(rubric,receipt,sources=None):
    """Score all claims at evaluated anchors even if predicted family is not
    in target set. Only explicitly reviewed excluded, compatible source roles
    are unscored; an unreviewed file is neither negative nor scored."""
    labels=rubric["labels"];by_id=OLD["items_unique"](labels,"id")
    ids=rubric["eligibleLabelIds"];need(type(ids)is list and len(set(ids))==len(ids) and all(i in by_id and by_id[i]["disposition"]=="eligible-anchor" for i in ids))
    entries=rubric["entries"];by_entry=OLD["items_unique"](entries,"id");need(all(v["entryId"] in by_entry and v["sha256"]==by_entry[v["entryId"]]["sha256"] for v in labels))
    # Generic content dedup by SHA. Explicit duplicate labels remain in rubric.
    known={r["sha256"] for r in entries};js=[f for f in receipt["files"] if f["language"]=="javascript-typescript"]
    need(len({f["sha256"] for f in js})==len(js))
    files={f["sha256"]:f for f in js}
    groups=collections.defaultdict(lambda:collections.defaultdict(list))
    for i in ids:
        v=by_id[i];groups[v["sha256"]][v["entryId"]].append(js_expected(v,(sources or {}).get(v["sha256"])))
    order={v["id"]:i for i,v in enumerate(entries)}
    expected=[]
    for digest,by in sorted(groups.items()):
        reps=sorted(by,key=lambda k:order[k]);first=by[reps[0]]
        sig=lambda vs:collections.Counter((v["line"],v["column"],v["family"],v["provider"],v["role"]) for v in vs)
        need(all(sig(by[k])==sig(first) for k in reps[1:]))
        expected.extend(first)
    assessed=[v for v in expected if files.get(v["sha256"],{}).get("status")=="parsed"]
    unavailable=[v["id"] for v in expected if files.get(v["sha256"],{}).get("status")!="parsed"]
    target_sites={(v["sha256"],v["line"]) for v in assessed}
    scoped=[];anchored=[];unscored=[];slices={}
    by_site=collections.defaultdict(list)
    for v in labels:
        if v["disposition"]!="duplicate":by_site[(v["sha256"],v["line"])].append(v)
    for f in js:
        for row in f["rows"]:
            if row.get("evidence")!="bound":continue
            p=js_prediction(f,row);site=(p["sha256"],p["line"]);a=row.get("sourceAnchor")
            if isinstance(a,dict) and type(a.get("line"))is int and type(a.get("column"))is int:
                anchor={**p,"line":a["line"],"column":a["column"]};site=(p["sha256"],a["line"])
            else:anchor=None
            why=None
            if f["status"]!="parsed":why="parser-unavailable"
            elif p["sha256"] not in known:why="source-not-reviewed"
            elif site not in target_sites:
                # A known unsupported source occurrence may remain a useful
                # separate static inventory record. Do not excuse arbitrary
                # wrong extra rows via their predicted family.
                possible=[v for v in by_site[site] if v["disposition"] in ("unsupported","lifecycle-not-anchor","outside-exact-family") and v.get("evidence") in ("call","unknown")]
                def compatible(v):
                    vp=v.get("expectedProvider") or v.get("canonicalProvider") or v.get("provider")
                    vr=v.get("expectedRole") or v.get("canonicalRole") or v.get("role")
                    role_alias={"generate":"key-generation","derive":"key-derivation","initialize":"digest","one-shot":"digest","sign":"signing","verify":"verification",
                                "initialize-sign":"signature-configuration","initialize-verify":"verification-configuration","initialize-encrypt":"aead-configuration","initialize-decrypt":"aead-configuration"}
                    vr=role_alias.get(vr,vr)
                    if v["disposition"]=="outside-exact-family":
                        # Dynamic family is not grounds to exempt an unconditional
                        # definite algorithm. Only a generic unknown or explicit
                        # caller-qualified alternative is outside exact-family scoring.
                        if row.get("algorithmStatus")!="unresolved-key-type" and not (row.get("conditional") is True and row.get("callerSites")):
                            return False
                    return vp==p["provider"] and vr==p["role"]
                if any(compatible(v) for v in possible):
                    why="reviewed-compatible-outside-anchor-scope"
            if why:
                unscored.append({"predictionId":p["id"],"entryId":f["id"],"line":p["line"],"family":p["family"],"role":p["role"],"reason":why})
            else:
                scoped.append(p)
                if anchor is not None:anchored.append(anchor)
    exact=match(assessed,scoped);relaxed=match(assessed,scoped,True)
    lineonly=match([{**v,"family":"line","role":"line"} for v in assessed],[{**v,"family":"line","role":"line"} for v in scoped],True)
    anchor=match(assessed,anchored) if scoped and len(anchored)==len(scoped) else None
    for f in js:
        e=[v for v in assessed if v["sha256"]==f["sha256"]];p=[v for v in scoped if v["sha256"]==f["sha256"]]
        z=match(e,p,True)
        slices[f["id"]]={"status":f["status"],"knownSource":f["sha256"] in known,"expected":sum(v["sha256"]==f["sha256"] for v in expected),"eligibleParsed":len(e),"predictions":len(p),"unscored":sum(v["entryId"]==f["id"] for v in unscored),"relaxed":{k:z[k] for k in ("tp","fp","fn","precision","recall","f1")}}
    return {"version":2,"expectedAnchors":len(expected),"eligibleParsed":len(assessed),"unavailableAnchorIds":unavailable,"scoredPredictions":len(scoped),
        "unscoredBoundRows":unscored,"displayExactCore":exact,"relaxedFamilyRoleLine":relaxed,"relaxedLineOnly":lineonly,"analyzerAnchorCore":anchor,
        "anchorCoverage":{"anchored":len(anchored),"bound":len(scoped)},"perEntry":slices,"fullPurposeContext":{"precision":None,"recall":None,"f1":None,"reason":"No reviewed purpose context is established from JS parser receipt."},
        "scope":"sealed direct JS/TS anchors only; unsupported compatible source roles unscored; wrong-family extras at evaluated sites retained; parser unavailable is not a false negative"}

def context_measure(labels,receipt,sources):
    # Independent explicit context rules, derived from source text alone.
    # The source-first labels are used only after classification to match.
    bysha={f["sha256"]:f for f in receipt["files"]};byid={v["id"]:v for v in labels}
    canonical,_=OLD["deduplicate_labels"](labels)
    expected=[v for v in canonical if OLD["supported"](v) and (v["context"]=="expected-error-test" or v["context"].startswith("test body;") or v["context"].startswith("test fixture;"))]
    actual={};indexes={}
    for f in receipt["files"]:
        if f["language"]!="python" or f["status"]!="parsed" or f["sha256"] not in sources:continue
        s=sources[f["sha256"]]
        try:indexes[f["sha256"]]=CTX["ContextIndex"](s)
        except (ValueError,SyntaxError):continue
        for row in f["rows"]:
            a=row.get("sourceAnchor")
            if row["evidence"]!="bound" or not a:continue
            try:c=indexes[f["sha256"]].at(a["line"],a["column"],s)
            except (ValueError,IndexError,UnicodeError):c={"context":"unknown","reason":"context-unavailable"}
            key=(f["sha256"],a["line"],a["column"]);actual.setdefault(key,[]).append(c)
    rows=[]
    for v in expected:
        want="expected-error-test" if v["context"]=="expected-error-test" else "test-body"
        found=actual.get((v["sha256"],v["line"],v["column"]),[])
        values={a["context"] for a in found}
        got=next(iter(values)) if len(values)==1 else "unknown"
        rows.append({"sourceLabelId":v["id"],"expected":want,"actual":got,"state":"match" if got==want else "unknown" if got=="unknown" else "mismatch"})
    counts=dict(collections.Counter(v["state"] for v in rows))
    return {"version":1,"eligibleSourceContextLabels":len(rows),"counts":counts,"rows":rows,"fullPurposeAccuracy":None,
            "reason":"Narrow test-context identity only. Unproven purpose, deployment, and runtime are not scored. Unknowns retained.","actualContexts":dict(collections.Counter(c["context"] for a in actual.values() for c in a))}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--data-root",required=True,type=Path);p.add_argument("--index",required=True,type=Path);p.add_argument("--labels",required=True,type=Path);p.add_argument("--js-rubric",required=True,type=Path);p.add_argument("--output-dir",required=True,type=Path);p.add_argument("--only")
    a=p.parse_args();root=a.data_root.absolute();out=a.output_dir.absolute()
    need(not out.exists() and out.parent.resolve()==out.parent and not out.is_relative_to(root) and not out.is_relative_to(ROOT))
    ib=read_path(a.index);lb=read_path(a.labels);rb=read_path(a.js_rubric)
    need(sha(ib)==OLD["INDEX_SHA"] and sha(lb)==OLD["LABELS_SHA"] and sha(rb)==RUBRIC_SHA)
    index=read_json(ib);labels=read_json(lb)["labels"];rubric=read_json(rb);rows,cache=OLD["_validate_index"](root,index)
    if a.only:need(any(v["id"]==a.only for v in rows));rows=[v for v in rows if v["id"]==a.only]
    inputs=[];source={}
    for v in rows:
        if v["sha256"] in source:continue
        s=cache[v["path"]].decode("utf8");source[v["sha256"]]=s
        inputs.append({"id":v["id"],"sha256":v["sha256"],"language":"python" if v["path"].endswith(".py") else "javascript-typescript","sourceSuffix":Path(v["path"]).suffix,"source":s})
    node=shutil.which("node");need(node is not None)
    cmd=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(ROOT/"scripts/pq-test-register.mjs").as_uri(),str(ROOT/"scripts/field-source-scan.mjs"),str(ROOT),sys.executable]
    q=subprocess.run(cmd,cwd=out.parent,input=json.dumps(inputs,ensure_ascii=False).encode(),capture_output=True,timeout=180,env={**os.environ,"PYTHONPATH":"","PYTHONHOME":""})
    need(q.returncode==0 and 0<len(q.stdout)<16*1024*1024)
    receipt=read_json(q.stdout);need(len(receipt["files"])==len(inputs) and {v["id"] for v in receipt["files"]}=={v["id"] for v in inputs})
    for f in receipt["files"]:need((f["sha256"],f["language"])==next((v["sha256"],v["language"]) for v in inputs if v["id"]==f["id"]))
    measured={"version":2,"python":OLD["measure"](labels,receipt,index),"javascript":js_measure(rubric,receipt,source),"context":context_measure(labels,receipt,source)}
    partial=bool(a.only) or any(v["status"]!="parsed" or v["omittedLines"] or v["findingLimitReached"] for v in receipt["files"])
    summary={"version":2,"mode":"partial" if partial else "bounded","sourceIndexSha256":OLD["INDEX_SHA"],"labelsSha256":OLD["LABELS_SHA"],"jsRubricSha256":RUBRIC_SHA,"uniqueFiles":len(inputs),"parsed":sum(x["status"]=="parsed" for x in receipt["files"]),"pythonSupported":measured["python"]["eligibleSupported"],"jsExpectedAnchors":measured["javascript"]["expectedAnchors"],"jsParsedEligible":measured["javascript"]["eligibleParsed"],"humanReview":"pending","exit":2 if partial else 0}
    out.mkdir(mode=0o700)
    for n,data in (("native.json",receipt),("metrics-v2.json",measured),("summary.json",summary)):(out/n).write_text(json.dumps(data,sort_keys=True,ensure_ascii=False)+"\n")
    print(json.dumps(summary,separators=(",",":")));return summary["exit"]
if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,TypeError,KeyError,AttributeError,OSError,StopIteration,subprocess.SubprocessError):
        print('{"status":"invalid-or-unusable","exit":1}');sys.exit(1)

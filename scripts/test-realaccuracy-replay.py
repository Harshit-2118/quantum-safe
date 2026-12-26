"""Frozen V2 replay using trusted scanner entry points plus independent scorer.
Only the explicit supplied reference index is admitted; no target imports or
execution. All output is outside the source tree. The scanner's old raw and
normalized definitions are compared, not changed.
"""
import argparse, collections, hashlib, json, pathlib, runpy, subprocess, sys, time
P=pathlib.Path
SELF=P(__file__).resolve()
C=runpy.run_path(str(SELF.with_name("check-realaccuracy-evidence.py")))
need=C["need"]; sha=C["sha"]; dump=C["dump"]; read=C["read"]; load=C["load_json"]; rows=C["load_rows"]; jsonl=C["jsonl"]
HISTORICAL={"field-evaluation.py":"00b3e722ddcd20c0abce81f1c428250412b5d12a2416abb006e44f578d597e4b","closure-evaluation.py":"240d891a901c5831cafdacc8820b635acf7e5dc25813fb0dadec5a49194529d9","closure-location.py":"f2e0aa6d69e295b1ead04db450a3106fb4b8a1ac241dc0b018640d023e2fc782"}
def check_history(root):
    for name,digest in HISTORICAL.items():
        need(sha(read(root/"scripts"/name))==digest,"historical evaluator modified")
def invoke(args,root,accepted):
    clock=time.monotonic();r=subprocess.run(args,cwd=root,capture_output=True,timeout=180)
    duration=round((time.monotonic()-clock)*1000,3)
    need(r.returncode in accepted,"native replay failed")
    return {"exit":r.returncode,"ms":duration,"stdoutSha256":sha(r.stdout),"stderrSha256":sha(r.stderr)}
def tree(root,ref):
    need(sha(read(ref.parent/"tools"/"xxl.py"))=="1af57d05029bb3f23507ae0848ddd11051b5c68f57bf3860da3a18e7a17602d5","original tree tool changed")
    q=subprocess.run([sys.executable,"-I","-B",str(ref.parent/"tools"/"xxl.py"),"tree",str(root)],capture_output=True,text=True,cwd=ref.parent,timeout=60)
    s=q.stdout.strip();need(q.returncode==0 and len(s)==64 and all(c in "0123456789abcdef" for c in s),"tree check failed")
    return s
def independent_scan(root,ref,out):
    root,ref,out=map(P.resolve,(root,ref,out));need(not out.exists() and not out.is_relative_to(root),"disposable output required")
    check_history(root);refs,canonical,_=C["references"](ref,root)
    before=tree(root,ref);out.mkdir()
    manifest={"version":1,"files":[{k:v[k] for k in ("path","sha256")} for v in canonical.values()]}
    (out/"root-manifest.json").write_text(dump(manifest)+"\n",encoding="utf8")
    costs=[]
    opts=[sys.executable,"-I","-B",str(root/"scripts"/"closure-evaluation.py"),"--data-root",str(root),"--index",str(ref/"source-index.json"),"--labels",str(ref/"labels.json"),"--js-rubric",str(ref/"rubric.json"),"--output-dir",str(out/"native")]
    costs.append({"lane":"isolated",**invoke(opts,out,(0,2))})
    for kind in ("local","restricted"):
        opts=[sys.executable,"-X","utf8","-I","-S","-B",str(root/"scripts"/"depth-inventory.py"),"--manifest",str(out/"root-manifest.json"),"--data-root",str(root),"--output",str(out/("root-"+kind+".json")),"--enable-python-source","--enable-js-source","--python",sys.executable]
        if kind=="restricted":opts+=["--redact"]
        costs.append({"lane":"root-"+kind,**invoke(opts,out,(0,2))})
    warm=load(out/"native"/"native.json")
    cold=[]
    for source_id in ("requests-auth","node-crypto-workload"):
        dest=out/("cold-"+source_id)
        cmd=[sys.executable,"-I","-B",str(root/"scripts"/"closure-evaluation.py"),"--data-root",str(root),"--index",str(ref/"source-index.json"),"--labels",str(ref/"labels.json"),"--js-rubric",str(ref/"rubric.json"),"--output-dir",str(dest),"--only",source_id]
        stat=invoke(cmd,out,(2,))
        actual=load(dest/"native.json")["files"];prior=next(f for f in warm["files"] if f["id"]==source_id)
        same=len(actual)==1 and actual[0]==prior
        cold.append({"sourceId":source_id,"sameFileReceipt":same,"warmDigest":sha(dump(prior).encode()),"coldDigest":sha(dump(actual[0]).encode()) if len(actual)==1 else None,**stat})
    after=tree(root,ref);need(before==after,"source mutated during scan")
    context={"tree":before,"costs":costs,"reference":C["REFERENCES"],"nativeHashes":{p.name:sha(read(p)) for p in (out/"native").glob("*.json")},"projectHashes":{kind:sha(read(out/("root-"+kind+".json"))) for kind in ("local","restricted")},"input":"explicit 12-file V2 canonical manifest","runtime":sys.version.split()[0],"cold":cold}
    (out/"receipt.json").write_text(dump(context)+"\n",encoding="utf8")
    return context
def sealed(scan,root,ref):
    r=load(scan/"receipt.json");need(tree(root,ref)==r["tree"] and r["reference"]==C["REFERENCES"],"stale receipt/tree")
    need(set(r["nativeHashes"])=={"native.json","metrics-v2.json","summary.json"},"missing native receipt")
    for n,h in r["nativeHashes"].items():need(sha(read(scan/"native"/n))==h,"native receipt changed")
    need(set(r["projectHashes"])=={"local","restricted"},"missing project receipt")
    for n,h in r["projectHashes"].items():need(sha(read(scan/("root-"+n+".json")))==h,"project receipt changed")
    return r
def sanitize_files(native,canonical):
    files=[]
    for f in native["files"]:
        source=canonical[f["sha256"]]
        # Export only scanner-owned metadata and opaque source coordinates.
        fields=("ordinal","line","column","rule","assessment","context","evidence","operation","algorithmStatus","callee","method","sourceAnchor","conditional","callerSites","webcryptoHmac")
        clean=[{k:x[k] for k in fields if k in x} for x in f["rows"]]
        files.append({"sourceId":f["id"],"sha256":f["sha256"],"language":C["LANGS"][source["path"].rsplit(".",1)[1]],"status":f["status"],"discoveredLines":f["discoveredLines"],"omittedLines":f["omittedLines"],"findingLimitReached":f["findingLimitReached"],"regexErrors":f["regexErrors"],"flow":f["flow"],"rowCount":len(clean),"rows":clean})
    return files
def original_exact(hist,detail,labels,preds,phase):
    # Compare historic pairing identities (not just aggregate numbers) whenever
    # original denominator is fully parser-admitted.
    labelids={v["id"]:v["referenceId"] for v in labels};predids={v["id"]:v["referenceId"] for v in preds}
    for mode in ("raw","normalized"):
        selected=[]
        for lang,section,raw in (("python","python","exactCoreWithoutPurposeContext"),("js","javascript","displayExactCore")):
            old=hist[section][raw if mode=="raw" else "relaxedFamilyRoleLine"]
            for v in old["matches"]:selected.append((v["expectedId"],v["predictionId"]))
            selected += [(v,None) for v in old["missed"]]+[(None,v) for v in old["extra"]]
        new=[(labelids.get(x["label"]),predids.get(x["prediction"])) for x in detail if x["phase"]==phase and x["mode"]==mode]
        need(collections.Counter(selected)==collections.Counter(new),"historical evaluator and independent matching differ")
def project(scan,phase,canonical):
    local=load(scan/"root-local.json");red=load(scan/"root-restricted.json")
    need(local["coverage"]==red["coverage"] and local["observations"]==red["observations"],"restricted root coverage drift")
    need(len(local["files"])==12 and len(red["files"])==12,"root admission drift")
    result=[]
    for l,r in zip(local["files"],red["files"]):
        need(l["ordinal"]==r["ordinal"] and l["sha256"] in canonical,"root identity mismatch")
        need("sha256" not in r and "observations" not in r and r["observationCount"]==len(l["observations"]),"restricted root disclosure/quantity mismatch")
        for key in ("language","parserParsed","reasonCodes","status"):need(l[key]==r[key],"root status mismatch")
        result.append({"phase":phase,"sourceId":canonical[l["sha256"]]["id"],"language":l["language"],"sha256":l["sha256"],"status":l["status"],"parserParsed":l["parserParsed"],"reasons":l["reasonCodes"],"observations":l["observations"],"restrictedCount":r["observationCount"]})
    return result
def slices(detail,labels,preds):
    ls={l["id"]:l for l in labels};ps={phase:{p["id"]:p for p in preds[phase]} for phase in preds}
    out=[]
    for phase in ("base","final"):
        for mode in ("raw","normalized"):
            rs=[r for r in detail if r["phase"]==phase and r["mode"]==mode]
            for dim in ("language","repository","family","provider","role","evidence"):
                gs=collections.defaultdict(list)
                # Group matched pair by label. An unmatched prediction groups by
                # its own observed value, not by a guessed expected role.
                for r in rs:
                    u=ls[r["label"]] if r["label"] else ps[phase][r["prediction"]]
                    gs[u[dim]].append(r)
                out.extend({"phase":phase,"mode":mode,"dimension":dim,"group":k,**C["counts"](v)} for k,v in sorted(gs.items()))
    return out
def crosswalk(detail,labels,predictions):
    out=[];ls={x["id"]:x for x in labels}
    for phase in ("base","final"):
        ps={p["id"]:p for p in predictions[phase]};nr=[r for r in detail if r["phase"]==phase and r["mode"]=="normalized"]
        raw=[r for r in detail if r["phase"]==phase and r["mode"]=="raw"]
        rawpairs={(v["label"],v["prediction"]) for v in raw if v["label"] and v["prediction"]}
        for r in nr:
            if not r["label"] or not r["prediction"]:continue
            l,p=ls[r["label"]],ps[r["prediction"]]; diffs=[k for k in C["KEYRAW"] if l[k]!=p[k]]
            if diffs or (r["label"],r["prediction"]) not in rawpairs:
                out.append({"phase":phase,"label":l["id"],"prediction":p["id"],"referenceLabelId":l["referenceId"],"referencePredictionId":p["referenceId"],"sourceId":l["sourceId"],"language":l["language"],"expected":[l["line"],l["column"]],"display":[p["line"],p["column"]],"anchor":p["anchor"],"rawMatchedSamePair":(l["id"],p["id"]) in rawpairs,"differentFields":diffs,"anchorRestoresCoordinates":bool(p["anchor"] and (p["anchor"]["line"],p["anchor"]["column"])==(l["line"],l["column"]))})
    return out
def ablations(labels,preds,phase):
    """Diagnostic only, not a changed rubric. One-to-one at each ablation."""
    scored=[p for p in preds if p["scope"]=="scored"]
    raw=C["KEYRAW"]
    def run(name,keys,anchor=False):
        es=collections.Counter(tuple(l[k] for k in keys) for l in labels)
        ps=collections.Counter()
        for p in scored:
            if anchor and not p["anchor"]:continue
            v={**p,**p["anchor"]} if anchor else p
            vals=tuple(v[k] for k in keys)
            if any(x is None or isinstance(x,str) and x.casefold() in {"unknown","unavailable","uncertain",""} for x in vals):continue
            ps[vals]+=1
        tp=sum((es&ps).values())
        return {"phase":phase,"diagnostic":name,"keys":list(keys),"anchor":anchor,"tp":tp,"fp":len(scored)-tp,"fn":len(labels)-tp,"notV2Reclassification":True}
    return [run("0-display-exact",raw),run("1-canonical-anchor-exact",raw,True),run("2-anchor-drop-column",tuple(k for k in raw if k!="column"),True),
      run("3-anchor-drop-provider",tuple(k for k in raw if k not in ("column","provider")),True),
      run("4-anchor-drop-evidence-context",C["KEYNORM"],True),
      run("paired-display-only-column",tuple(k for k in raw if k!="column")),run("paired-display-only-provider",tuple(k for k in raw if k!="provider")),
      run("paired-display-only-role",tuple(k for k in raw if k!="role"))]

def stable_impact(pred,detail,labels):
    """Ordinal shifts are not semantically new observations."""
    def key(p):
        a=p["anchor"] or {"line":p["line"],"column":p["column"]}
        return (p["sha256"],a["line"],a["column"],p["callee"],p["role"],dump(p["callerSites"]))
    def value(p):return (p["family"],p["provider"],p["evidence"],p["scope"],p["algorithmStatus"],p["assessment"])
    before=collections.defaultdict(collections.Counter);after=collections.defaultdict(collections.Counter)
    for phase,into in (("base",before),("final",after)):
        for p in pred[phase]:
            if p["sourceEvidence"]=="bound":into[key(p)][value(p)]+=1
    source={v["sha256"]:v["sourceId"] for v in labels}
    source.update({p["sha256"]:p["sourceId"] for pp in pred.values() for p in pp})
    out=[]
    for k in sorted(set(before)|set(after),key=repr):
        if before[k]==after[k]:continue
        out.append({"sourceId":source[k[0]],"sha256":k[0],"anchor":{"line":k[1],"column":k[2]},"callee":k[3],"role":k[4],"callerSites":json.loads(k[5]),"base":[{"signature":list(v),"count":n} for v,n in sorted(before[k].items(),key=lambda q:repr(q[0]))],"final":[{"signature":list(v),"count":n} for v,n in sorted(after[k].items(),key=lambda q:repr(q[0]))],"semanticDiffNotAccuracyCredit":True})
    return out
def assemble(base,final,baseline,candidate,ref,out):
    check_history(baseline);check_history(candidate)
    receipts={phase:sealed(scan,root,ref) for phase,scan,root in (("base",base,baseline),("final",final,candidate))}
    refs,canonical,cache=C["references"](ref,baseline);C["references"](ref,candidate)
    labels=C["expected"](refs,canonical,cache);eligible={v["id"] for v in labels}
    files={};pred={};detail=[];rooted=[];contexts=[];cost=[]
    for phase,scan in (("base",base),("final",final)):
        raw=load(scan/"native"/"native.json");hist=load(scan/"native"/"metrics-v2.json")
        files[phase]=sanitize_files(raw,canonical);pred[phase]=C["predicted"](files[phase],refs,canonical,labels)
        for mode in ("raw","normalized"):detail+=C["join"](labels,pred[phase],phase,mode)
        if all(f["status"]=="parsed" for f in files[phase]):original_exact(hist,detail,labels,pred[phase],phase)
        rooted+=project(scan,phase,canonical)
        contexts.extend({**v,"phase":phase} for v in hist["context"]["rows"])
        cost.extend({**v,"phase":phase,"tree":receipts[phase]["tree"]} for v in receipts[phase]["costs"]);cost.extend({**v,"phase":phase,"tree":receipts[phase]["tree"],"lane":"cold-isolation-control"} for v in receipts[phase].get("cold",[]))
    need(not out.exists() and not out.is_relative_to(candidate) and not out.is_relative_to(baseline),"fresh evidence directory required")
    out.mkdir()
    for name,obj in (
      ("detail-v2-labels.jsonl",labels),
      ("detail-v2-raw-predictions.jsonl",[{**f,"phase":phase} for phase in ("base","final") for f in files[phase]]),
      ("detail-v2-prediction-units.jsonl",[{**p,"phase":phase} for phase in ("base","final") for p in pred[phase]]),
      ("detail-v2.jsonl",detail),("detail-v2-slices.jsonl",slices(detail,labels,pred)),("detail-v2-rooted.jsonl",rooted),("detail-v2-context.jsonl",contexts),("detail-raw-crosswalk.jsonl",crosswalk(detail,labels,pred)),("detail-v2-ablation.jsonl",[v for phase in pred for v in ablations(labels,pred[phase],phase)]),("detail-v2-semantic-impact.jsonl",stable_impact(pred,detail,labels)),("detail-cost.jsonl",cost),
      ("detail-v2-seals.jsonl",[{"phase":phase,**receipts[phase]} for phase in ("base","final")])):
        jsonl(out/name,obj)
    # Old seven extras are ordinal references only, not a historical raw
    # prediction ledger. Do not pretend shared ordinals prove identical sites.
    old=refs["final-metrics.json"]["javascript"]["relaxedFamilyRoleLine"]
    extras={phase:{r["prediction"] for r in detail if r["phase"]==phase and r["mode"]=="normalized" and not r["label"]} for phase in pred}
    miss={phase:{r["label"] for r in detail if r["phase"]==phase and r["mode"]=="normalized" and not r["prediction"]} for phase in pred}
    pmap={phase:{p["id"]:p for p in pred[phase]} for phase in pred};lmap={l["id"]:l for l in labels}
    dis=[]
    for phase in pred:
        for p in sorted(extras[phase]):
            v=pmap[phase][p];dis.append({"phase":phase,"kind":"unmatched-prediction","historicalOrdinalListed":v["referenceId"] in old["extra"],"historicalSemanticIdentity":"unverified; no old prediction rows supplied",**v})
        for l in sorted(miss[phase]):dis.append({"phase":phase,"kind":"unmatched-label","historicalLabelListed":lmap[l]["referenceId"] in old["missed"],**lmap[l]})
    jsonl(out/"detail-v2-discrepancy-endpoints.jsonl",dis)
    totals=C["verify_export"](out,ref,baseline)
    matches={phase:{r["label"] for r in detail if r["phase"]==phase and r["mode"]=="normalized" and r["label"] and r["prediction"]} for phase in pred}
    histids={x["referenceId"] for x in pred["base"] if x["id"] in extras["base"]}
    summary={"totals":totals,"lostLabels":sorted(matches["base"]-matches["final"]),"recoveredLabels":sorted(matches["final"]-matches["base"]),"newUnmatchedPredictionIds":sorted(extras["final"]-extras["base"]),"removedUnmatchedPredictionIds":sorted(extras["base"]-extras["final"]),"historicalOrdinalOnly":{"seven":old["extra"],"now":sorted(histids),"newOrdinals":sorted(histids-set(old["extra"])),"missingOrdinals":sorted(set(old["extra"])-histids)},"rootCoverage":{phase:dict(collections.Counter(x["status"] for x in rooted if x["phase"]==phase)) for phase in pred},"nativeCoverage":{phase:dict(collections.Counter(x["status"] for x in files[phase])) for phase in pred},"context":{phase:dict(collections.Counter(x["state"] for x in contexts if x["phase"]==phase)) for phase in pred},"numericOnly":True}
    (out/"summary.json").write_text(dump(summary)+"\n",encoding="utf8")
    return summary
def controls(out,ref,baseline):
    import tempfile,copy
    rr=C["verify_export"](out,ref,baseline); tests={}
    tests["exact-independent-score"]="pass"
    files_data=rows(out/"detail-v2-raw-predictions.jsonl")
    tests["all-baseline-native-files"] = "pass" if all(f["status"]=="parsed" and f["omittedLines"]==0 and not f["findingLimitReached"] and not f["regexErrors"] for f in files_data if f["phase"]=="base") else "fail"
    tests["all-final-native-files"] = "pass" if all(f["status"]=="parsed" and f["omittedLines"]==0 and not f["findingLimitReached"] and not f["regexErrors"] for f in files_data if f["phase"]=="final") else "fail"
    roots=rows(out/"detail-v2-rooted.jsonl")
    tests["root-local-restricted-coverage"] = "pass" if len(roots)==24 and all(x["parserParsed"] and len(x["observations"])==x["restrictedCount"] for x in roots) else "fail"
    cross=rows(out/"detail-raw-crosswalk.jsonl")
    tests["baseline-raw-coordinate-decomposition"]="pass" if len([x for x in cross if x["phase"]=="base"])==15 and all(x["differentFields"]==["column"] and x["anchorRestoresCoordinates"] for x in cross if x["phase"]=="base") else "fail"
    from collections import Counter
    rsummary=load(out/"summary.json")
    h=rsummary["historicalOrdinalOnly"]
    tests["old-seven-new-nine-ordinal-reconciliation"]="pass" if len(h["seven"])==7 and len(h["now"])==9 and len(h["newOrdinals"])==2 and not h["missingOrdinals"] else "fail"
    seals=rows(out/"detail-v2-seals.jsonl")
    cold=[v for s in seals for v in s.get("cold",[])]
    tests["cold-warm-isolation"]="pass" if cold and all(x["sameFileReceipt"] and x["warmDigest"]==x["coldDigest"] for x in cold) else "skip" if not cold else "fail"

    files={p.name:read(p) for p in out.glob("detail-v2*.jsonl")}
    # Each negative mutates exactly one independently checked surface.
    def mutate(name,fn,id):
        with tempfile.TemporaryDirectory() as d:
            d=P(d)
            for n,b in files.items():(d/n).write_bytes(b)
            data=rows(d/name);fn(data);jsonl(d/name,data)
            try:C["verify_export"](d,ref,baseline)
            except (ValueError,KeyError,TypeError,IndexError):tests[id]="pass"
            else:tests[id]="fail"
    mutate("detail-v2.jsonl",lambda x:x.pop(),"missing-endpoint-rejected")
    mutate("detail-v2.jsonl",lambda x:x.append(copy.deepcopy(x[0])),"duplicate-endpoint-rejected")
    mutate("detail-v2-labels.jsonl",lambda x:x[0].update(column=x[0]["column"]+1),"label-coordinate-edit-rejected")
    mutate("detail-v2-raw-predictions.jsonl",lambda x:x.pop(),"missing-file-rejected")
    mutate("detail-v2-raw-predictions.jsonl",lambda x:x[0]["rows"][0].update(evidence="runtime"),"unsupported-evidence-upgrade-rejected")
    mutate("detail-v2-prediction-units.jsonl",lambda x:x[0].update(family="invented"),"fabricated-family-rejected")
    mutate("detail-v2.jsonl",lambda x:x[0].update(prediction=next(r["prediction"] for r in x[1:] if r["prediction"])),"mispaired-prediction-rejected")
    mutate("detail-v2-raw-predictions.jsonl",lambda x:x[0].update(sha256=x[1]["sha256"]),"source-alias-substitution-rejected")
    # Changed-source negative uses only the admitted files in a disposable tree.
    with tempfile.TemporaryDirectory() as d:
        d=P(d)
        idx=C["load_json"](ref/"source-index.json")
        for path in idx["files"]:
            p=d/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(read(baseline/path))
        file=d/idx["rows"][0]["path"];file.write_bytes(file.read_bytes()+b"\n")
        try:C["references"](ref,d)
        except ValueError:tests["changed-source-rejected"]="pass"
        else:tests["changed-source-rejected"]="fail"
    return tests
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--reference",type=P,required=True);p.add_argument("--baseline",type=P);p.add_argument("--candidate",type=P,required=True);p.add_argument("--output",type=P,required=True);p.add_argument("--baseline-receipt",type=P);p.add_argument("--candidate-receipt",type=P);p.add_argument("--scan-only",action="store_true");a=p.parse_args()
    ref=a.reference.resolve();candidate=a.candidate.resolve();out=a.output.resolve()
    if a.scan_only:
        print(dump(independent_scan(candidate,ref,out)));return 0
    need(a.baseline is not None,"baseline required")
    baseline=a.baseline.resolve();need(not out.exists(),"fresh output required");out.mkdir()
    base=a.baseline_receipt.resolve() if a.baseline_receipt else out/"base"
    final=a.candidate_receipt.resolve() if a.candidate_receipt else out/"final"
    if not a.baseline_receipt:independent_scan(baseline,ref,base)
    if not a.candidate_receipt:independent_scan(candidate,ref,final)
    summary=assemble(base,final,baseline,candidate,ref,out/"evidence")
    tests=controls(out/"evidence",ref,baseline)
    (out/"controls.json").write_text(dump(tests)+"\n",encoding="utf8")
    print(dump({"summary":summary,"tests":tests}));return int("fail" in tests.values())
if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,KeyError,TypeError,OSError,UnicodeError,IndexError,subprocess.SubprocessError) as e:
        print(dump({"status":"rejected","reason":str(e) if isinstance(e,ValueError) else type(e).__name__}));sys.exit(1)

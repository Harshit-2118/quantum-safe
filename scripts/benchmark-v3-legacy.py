"""Exposed legacy-only V2 replay supplement. Never opens private labels.
Uses the unchanged V2 evaluator/scorer, admitted source manifest and public
synthetic plan. The legacy source census audit is NOT an independent V3 score.
"""
import argparse, ast, collections, json, pathlib, runpy, subprocess, sys
P=pathlib.Path
S=P(__file__).resolve()
C=runpy.run_path(str(S.with_name("check-realaccuracy-evidence.py")))
R=runpy.run_path(str(S.with_name("test-realaccuracy-replay.py")))
sha=C["sha"];read=C["read"];rows=C["load_rows"];dump=C["dump"];need=C["need"];jsonl=C["jsonl"]
HISTORY={
"detail-challenge-outcomes.jsonl":"e34f168fa3f40a92c2890113e3a7602ed639f1ad652d5233ba91a8eed9bf2d8a",
"detail-source-census.jsonl":"cf493a11fa671a37c687f4260a1c6cf7f7c588a92676c2e35013ead12251bcb6",
"detail-v2-labels.jsonl":"b36e524a68c551043b9d1b3e651cce3a5cb2d7efb4001580fa354e205cb1b24a",
"detail-v2-semantic-impact.jsonl":"f09814beef297e110020de791b75085aac002d18fcad638784a5824496267324",
"detail-v2.jsonl":"7a927ef43b152d7f44387faf471b8bf232b079852dab22729e9dd6ef3f07720f",
"metrics.jsonl":"8031d4d1f563d13fac58c5eb0eaaef02b68023f8aadd233b6e5815cabee56f19"}
def historical(h):
    return {n:rows(h/n) for n,d in HISTORY.items() if verify(h/n,d)}
def verify(p,d):
    need(sha(read(p))==d,"historical receipt changed");return True
def python_calls(s):
    def terminal(n):
        return n.id if isinstance(n,ast.Name) else n.attr if isinstance(n,ast.Attribute) else "dynamic"
    return [{"anchor":[n.lineno,n.col_offset+1],"end":[n.end_lineno,n.end_col_offset+1],"callee":terminal(n.func)} for n in ast.walk(ast.parse(s)) if isinstance(n,ast.Call)]
def source_audit(root,ref,hist,out):
    refs,canonical,cache=C["references"](ref,root)
    old=hist["detail-source-census.jsonl"]
    need(len(old)==1873 and len({r["id"] for r in old})==1873,"census identity changed")
    audit=[];changes=[]
    # Reviewed source corrections. These are reference observations, not
    # scanner exceptions; original V2 labels and score are never modified.
    for digest,f in canonical.items():
        s=cache[f["path"]].decode("utf8")
        if f["path"].endswith(".py"):
            calls=python_calls(s);language="python";coordinates="UTF-8-byte"
        else:
            q=subprocess.run(["node",str(S.with_name("benchmark-v3-legacy-syntax.mjs")),P(f["path"]).name],input=s.encode("utf8"),capture_output=True,timeout=30)
            need(q.returncode==0,"TS parser failed")
            v=json.loads(q.stdout);need(v["diagnostics"]==0,"TS syntax diagnostics")
            calls=v["calls"];language=C["LANGS"][P(f["path"]).suffix[1:]];coordinates="UTF-16"
        key=lambda v:(tuple(v["anchor"]),tuple(v["end"]))
        historical_rows=[r for r in old if r["source"]==digest[:16]]
        a=collections.Counter(map(key,calls));b=collections.Counter(map(key,historical_rows))
        need(a==b,"historical call/new span census mismatch")
        by={key(v):v for v in calls}
        reason_by_terminal={
          "django-cache":"Cache validators and cache-key MD5 are non-security purpose; cache helpers are indirect wrappers, not extra primitive anchors.",
          "requests-auth":"Conditional digest-auth branches select hash families; Basic auth encoding is not encryption; digest-header helpers wrap actual digest operations.",
          "etag":"Entity content digest creates cache validators, not authenticity; size/time-only stat tags are noncryptographic.",
          "cookie-signature":"Bound MAC initialization, update and finalization plus equal-length constant-time comparison; local verification invokes wrapper.",
          "oauth-sign":"One HMAC helper with caller-qualified SHA1/SHA256 alternatives; RSA signature helper; selector dispatch may choose plaintext.",
          "mitmproxy-certs":"X.509 builder/configuration fields differ from certificate/CRL signing, certificate/key import, conversion and serialization.",
          "jsonwebtoken-rsa":"Two native RSA key-generation sites; package-relative JWT calls retain unresolved authority; expected-error tests are not production.",
          "node-crypto-workload":"Inert benchmark workload containing digest, MAC, encryption, signatures, derivation, DH, comparison, randomness and wrapper invocations; no runtime assertions.",
          "pyca-aead":"Test constructors, key generation, encrypt/decrypt and expected failures; random bytes are distinct from encryption; parameterized capability constructor uncertain.",
          "paramiko-rsa":"RSA signing and verification have dynamic hash-map selection; backend and padding are configuration; no universal effective digest claim.",
          "jose-keygen":"Promisified native generation alias, eleven generation calls and key import; missing relative randomness implementation cannot establish provider.",
          "pyca-x448":"Inert tests cover generation, import, public-key derivation, serialization and exchange. Encryption selector is configuration only."
        }
        for r in historical_rows:
            c=by[key(r)]["callee"]
            state=None;op=None;family=None;why=None
            if f["id"]=="pyca-x448" and r["state"]=="declaration" and c=="public_key":
                state="operation";op="public-key-derive";why="Key loaded by serialization API then public key is derived; not a serialization encryption selector."
            elif f["id"]=="django-cache" and r["state"]=="negative" and c in ("_generate_cache_key","_generate_cache_header_key"):
                state="wrapper";op="cache-digest-wrapper";why="Local helper contains MD5 cache-key construction; not a second direct crypto anchor."
            elif f["id"]=="requests-auth" and r["state"]=="negative" and c=="build_digest_header":
                state="wrapper";op="digest-auth-wrapper";why="Local method chooses hash and composes digest-auth header; wrapper not separate direct operation."
            elif f["id"]=="node-crypto-workload" and r["state"]=="negative" and c.startswith("workload"):
                state="wrapper";op="workload-wrapper";why="Local benchmark helper invokes provider operations already represented; not direct primitive."
            elif f["id"]=="mitmproxy-certs" and c in ("BIO_new_file","gc"):
                state="excluded";op="provider-resource-management";why="Provider namespace but file I/O or garbage-collection registration only; not cryptographic configuration or use."
            elif f["id"]=="mitmproxy-certs" and c=="to_cryptography":
                state="operation";op="certificate-conversion";why="Explicit OpenSSL-to-Cryptography certificate conversion, not a builder declaration; does not prove new signing."
            elif f["id"]=="node-crypto-workload" and r["algorithm"]=="HMAC" and r["anchor"][0] in (283,299,300):
                family="HMAC-SHA256";why="HMAC key created with explicit SHA-256 selector and locally consumed by sign/verify; not standalone SHA-256."
            elif f["id"]=="oauth-sign" and r["operation"]=="mac-wrapper" and r["algorithm"] in ("SHA1","SHA256"):
                family="HMAC-SHA1" if r["algorithm"]=="SHA1" else "HMAC-SHA256";why="Source caller selects HMAC digest component; family is MAC, not digest; wrapper only."
            if why:
                changes.append({"id":r["id"],"sourceId":f["id"],"sha256":digest,"span":{"start":r["anchor"],"end":r["end"]},"old":{"state":r["state"],"role":r["operation"],"family":r["algorithm"]},"sourceReview":{"state":state or r["state"],"role":op or r["operation"],"family":family or r["algorithm"],"reason":why},"affectsV2":False})
        audit.append({"sourceId":f["id"],"sha256":digest,"language":language,"coordinates":coordinates,"status":"parsed","historicalCalls":sum(b.values()),"actualCalls":sum(a.values()),"exactSpanMultiset":True,"oldClassification":dict(collections.Counter(r["state"] for r in historical_rows)),"reviewScope":"all syntax spans; role/provider grouping and targeted contextual source review; not exhaustive independent semantic relabeling","sourceReview":reason_by_terminal[f["id"]]})
    need(sum(r["actualCalls"] for r in audit)==1873 and len(audit)==12,"wrong census scope")
    jsonl(out/"detail-legacy-source-audit.jsonl",audit)
    jsonl(out/"detail-legacy-source-revisions.jsonl",changes)
    return {"files":len(audit),"exactCallSpanCount":1873,"semanticCorrections":len(changes),"fullyIndependentlyRelabeled":False}
def family_preservation(hist,pred):
    # Prior five corrected families are exact site/caller identities.
    units=[]
    for h in hist["detail-v2-semantic-impact.jsonl"]:
        p=[x for x in pred if x["sourceId"]==h["sourceId"] and x["anchor"]==h["anchor"] and x["callee"]==h["callee"] and x["callerSites"]==h["callerSites"] and x["sourceEvidence"]=="bound"]
        ok=len(p)==1 and p[0]["family"]=="HMAC-SHA256"
        units.append({"kind":"historical-hmac","sourceId":h["sourceId"],"anchor":h["anchor"],"callerSites":h["callerSites"],"expected":"HMAC-SHA256","actual":[x["family"] for x in p],"pass":ok})
    for source,line,col in (("etag",50,9),("etag",51,9),("node-crypto-workload",304,11),("node-crypto-workload",326,5)):
        p=[x for x in pred if x["sourceId"]==source and x["anchor"]=={"line":line,"column":col} and x["sourceEvidence"]=="bound" and x["callee"] in ("node:crypto.hash","node:crypto.createHash","webcrypto.subtle.digest")]
        units.append({"kind":"digest-neighbor","sourceId":source,"anchor":{"line":line,"column":col},"expected":"SHA-256","actual":[x["family"] for x in p],"pass":len(p)==1 and p[0]["family"]=="SHA-256"})
    return units
def supplement(root,ref,history,base,final,out,public_base,public_final):
    need(not out.exists() and not out.resolve().is_relative_to(root.resolve()),"fresh output outside source required")
    out.mkdir();hist=historical(history);sr=source_audit(root,ref,hist,out)
    refs,canonical,cache=C["references"](ref,root);labels=C["expected"](refs,canonical,cache)
    need(labels==hist["detail-v2-labels.jsonl"],"original V2 label identity drift")
    all_pairs=[];preserve=[];scope=[];metrics=[];changes=[];challenge=[];public_cases=[];public_controls=[]
    for phase,scan,pub in (("base",base,public_base),("final",final,public_final)):
        native=C["load_json"](scan/"native/native.json")
        files=R["sanitize_files"](native,canonical);pred=C["predicted"](files,refs,canonical,labels)
        rs=[]
        for mode in ("raw","normalized"):rs+=C["join"](labels,pred,phase,mode)
        pairs=collections.Counter((r["mode"],r["label"],r["prediction"]) for r in rs)
        old_pairs=collections.Counter((r["mode"],r["label"],r["prediction"]) for r in hist["detail-v2.jsonl"] if r["phase"]=="final")
        all_pairs+=rs
        counts=collections.Counter(p["sourceEvidence"] for p in pred)
        scope.append({"phase":phase,"bound":counts["bound"],"text":counts["text"],"historicalBound":194,"historicalText":95,"scope":"native detector row multiset, not V2 eligible units","exactHistoricalFinalPairIdentities":pairs==old_pairs,"oldOnlyPairs":sum((old_pairs-pairs).values()),"currentOnlyPairs":sum((pairs-old_pairs).values()),"parserStatus":dict(collections.Counter(f["status"] for f in files))})
        preserve += [{**x,"phase":phase} for x in family_preservation(hist,pred)]
        if phase=="final":
            old_metric={(r["language"],r["match"]):r for r in hist["metrics.jsonl"] if r["split"]=="development"}
            for lang in ("python","javascript","typescript","java","go"):
                for mode in ("raw","normalized"):
                    header={"language":lang,"split":"development","match":mode}
                    if lang in ("java","go"): metrics.append({**header,"unmeasured":"No approved original V2 real-source denominator."});continue
                    cohort=[r for r in rs if r["mode"]==mode and r["language"]==lang]
                    metrics.append({**header,**C["counts"](cohort),"unknown":old_metric[(lang,mode)]["unknown"],"unavailable":sum(l["language"]==lang and l["sourceId"] in {f["sourceId"] for f in files if f["status"]!="parsed"} for l in labels)})
        if pub:
            p=C["load_json"](pub);need(p["answersAccessed"] is False and p["scoring"]=="not-run" and len(p["results"])==150,"historical public scope invalid")
            challenge.append({"phase":phase,"planSha256":p["publicPlanSha256"],"predictionSha256":sha(read(pub)),"coverage":p["byLanguage"],"statusCounts":p["statusCounts"],"nativePredictionsOnly":True,"elapsedMs":p["runtimeMs"],"scored":False,"reason":"Exact historical private answer bytes and pairing rows absent; public plan replay cannot establish previous miss identity."})
            for case in p["results"]:
                semantic={k:v for k,v in case.items() if k!="elapsedMs"}
                public_cases.append({"phase":phase,"case":case["id"],"language":case["language"],"sourceDigest":case["sourceDigest"],"status":case["status"],"semanticReceiptSha256":sha(dump(semantic).encode()),"observations":sum(len(f["observations"]) for f in case["files"]),"textObservations":sum(len(f["textObservations"]) for f in case["files"])})
                if case["id"] in ("RA-C0063","RA-C0073"):
                    facts=[r for f in case["files"] for r in f["observations"]]
                    observed=[{"family":r.get("family"),"provider":r.get("provider"),"role":r.get("role"),"evidence":r.get("evidence"),"line":r.get("line"),"column":r.get("column")} for r in facts]
                    positive=case["id"]=="RA-C0063"
                    public_controls.append({"phase":phase,"case":case["id"],"sourceDigest":case["sourceDigest"],"sourceReviewedExpected":"bound HMAC-SHA384" if positive else "no crypto provider binding","actual":observed,"matched":any(r["family"]=="HMAC-SHA384" and r["provider"]=="node:crypto" and r["evidence"]=="bound-static" for r in observed) if positive else not observed,"notHistoricalPrivateOracle":True})

    # The previous challenge has exposed aggregate scores only. The first/post
    # fields of the current program cannot be fabricated from old aggregates.
    for split in ("first","post"):
        for lang in ("python","javascript","typescript","java","go"):
            for mode in ("raw","normalized"):
                metrics.append({"language":lang,"split":split,"match":mode,"unmeasured":"No supplied private challenge labels or per-case scoring endpoints; public plan prediction-only replay."})
    for r in hist["metrics.jsonl"]:
        if r["split"]!="development":changes.append({**r,"historicalOnly":True,"currentCredit":False})
    jsonl(out/"metrics.jsonl",metrics)
    jsonl(out/"detail-legacy-historical-metrics.jsonl",changes)
    jsonl(out/"detail-legacy-challenge-availability.jsonl",challenge+[{"kind":"prior-miss-aggregate","nativeNormalizedMiss":16,"goUnavailableFacts":11,"nativePerLanguageMiss":{"python":1,"javascript":10,"typescript":4,"java":1},"sourcePlanPresent":True,"privateLabelsPresent":False,"exactMissIdsPresent":False,"currentHistoricalCasesClosed":0}])
    jsonl(out/"detail-legacy-scope.jsonl",scope)
    jsonl(out/"detail-legacy-public-cases.jsonl",public_cases)
    jsonl(out/"detail-legacy-public-controls.jsonl",public_controls)
    jsonl(out/"detail-legacy-family-preservation.jsonl",preserve)
    paired={phase:{r["case"]:r["semanticReceiptSha256"] for r in public_cases if r["phase"]==phase} for phase in ("base","final")}
    public_delta=sum(paired["base"][k]!=paired["final"][k] for k in paired["base"].keys()&paired["final"].keys()) if all(paired.values()) else None
    summary={"publicPredictionSemanticDelta":public_delta,"sourceAudit":sr,"scopes":scope,"familyControls":{"pass":sum(x["pass"] for x in preserve),"fail":sum(not x["pass"] for x in preserve)},"publicPlanReplays":challenge,"metricsRows":len(metrics),"labelCount":len(labels),"historicalCaseScoring":"unmeasured"}
    (out/"summary.json").write_text(dump(summary)+"\n")
    print(dump(summary))
    return int(not all(x["pass"] for x in preserve))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source",type=P,required=True);p.add_argument("--reference",type=P,required=True);p.add_argument("--history",type=P,required=True);p.add_argument("--output",type=P,required=True)
    p.add_argument("--base",type=P);p.add_argument("--final",type=P);p.add_argument("--public-base",type=P);p.add_argument("--public-final",type=P)
    p.add_argument("--source-only",action="store_true");a=p.parse_args()
    if a.source_only:
        need(not a.output.exists() and not a.output.resolve().is_relative_to(a.source.resolve()),"fresh output outside source required");a.output.mkdir()
        print(dump(source_audit(a.source,a.reference,historical(a.history),a.output)));return 0
    need(a.base and a.final,"paired raw receipts required")
    return supplement(a.source,a.reference,a.history,a.base,a.final,a.output,a.public_base,a.public_final)
if __name__=="__main__":
    raise SystemExit(main())

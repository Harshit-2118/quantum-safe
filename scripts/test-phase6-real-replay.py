"""Distinct real-development replay and methodology assertions on a sealed tree.
All receipt payloads stay in private scratch. No target execution or private
site identity reconstruction. Negative probes run on disposable in-memory data.
"""
from __future__ import annotations
import argparse,collections,copy,hashlib,json,os,runpy,shutil,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
m=runpy.run_path(str(ROOT/"scripts/phase6-real-compare.py"))
r,runner,need,read,canon,sha=[m[k] for k in ("r","runner","need","read","canon","sha")]
matching=r["matching"]; prov=r["provenance"]
C=collections.Counter

def denied(fn):
    try:fn()
    except (ValueError,KeyError,AssertionError,OSError,TypeError):return True
    return False

def checks(args):
    before,B=m["validated_capture"](args.baseline);after,A=m["validated_capture"](args.candidate)
    copy_b,BB=m["validated_capture"](args.repeat)
    oracle=json.loads((args.outer/"base.json").read_text())
    manifest=prov.validate_manifest(args.handoff)
    mf={x["id"]:x for x in manifest}
    labels=r["rows"](args.handoff/"history/detail-v3-labels.jsonl")
    eligible={x["id"]:x for x in labels if x["inclusion"]=="eligible"}
    report=read(args.candidate/"analysis.json")
    base_report=read(args.baseline/"analysis.json")
    R={(lane,x["command"],x["mode"]):x for lane,v in report.items() for x in v["runs"]}
    RB={(lane,x["command"],x["mode"]):x for lane,v in base_report.items() for x in v["runs"]}
    iso=R["ordinary","source-inventory","isolated"]
    proj=R["ordinary","source-inventory","project"]
    raw=lambda id,cmd="source-inventory":read(args.candidate/"private"/f"ordinary--{cmd}--isolated--{id}.json")
    facts=lambda id:raw(id)["files"][0]["facts"]
    sites=lambda run,files:{x["id"]:x for x in run["sites"] if x["file"] in files}
    exact=lambda run,files:{k for k,x in sites(run,files).items() if x["state"]=="exact"}
    delta=m["site_delta"](args.baseline,args.candidate)
    outcomes={}
    def check(id,ok,observed,*,partial=None):
        outcomes[id]={"test":id,"state":"partial" if ok and partial else "pass" if ok else "fail","observed":str(observed),
                      **({"reason":partial if ok else "assertion failed"} if partial or not ok else {})}
    def geom(f,l):return tuple(f[k] for k in ("start","end","anchorStart","anchorEnd"))==tuple(l[k] for k in ("start","end","anchorStart","anchorEnd"))
    # Adjudicate the actual native source facts, not guesses from provider name.
    def internal(id,primary_id,negative_id,n):
        ls=[x for x in eligible.values() if x["file"]==id and x["provider"]=="node:internalBinding/crypto"]
        fs=facts(id)
        hit=[(x["id"],f["operation"],f["family"]) for x in ls for f in fs if geom(f,x)]
        good=raw(id)["files"][0]["status"]=="partial" and "privileged-binding-unverified" in raw(id)["files"][0]["reasons"] and len(ls)==n
        check(primary_id,good,{"privilegedEligible":len(ls),"nativeGeometry":hit},partial="Privileged runtime/provider authority unavailable; no true bound-operation claim.")
        check(negative_id,all(f["provider"]!="node:internalBinding/crypto" and f["evidenceTier"]=="source-only" for f in fs),{"facts":len(fs),"authorityPromotions":sum(f["provider"]=="node:internalBinding/crypto" for f in fs)})
    internal("R23","29-01","29-02",9)
    internal("R24","29-03","29-04",6)
    internal("R26","29-05","29-06",5)
    mac=facts("R25");ls=[x for x in eligible.values() if x["file"]=="R25"]
    check("29-07",all(x["evidenceTier"]=="source-only" for x in mac) and bool(mac),{"nativeFacts":len(mac),"exactOperationFamily":[l["id"] for l in ls if any(geom(f,l) and f["operation"]==l["operation"] and f["family"]==l["family"] for f in mac)]},partial="Internal MAC job authority unavailable; native lexical reports only.")
    check("29-08",not any(f["provider"].startswith("node:internalBinding") for f in mac),{"noPrivilegedPromotion":True})
    sig=facts("R27")
    check("29-09",raw("R27")["files"][0]["status"]=="partial" and any(x["file"]=="R27" for x in eligible.values()),{"nativeFacts":len(sig),"eligible":sum(x["file"]=="R27" for x in eligible.values())},partial="Internal signature and dynamic key-family authority unresolved.")
    check("29-10",all(f["uncertainty"]=="provider-runtime-unverified" and f["evidenceTier"]=="source-only" for f in sig),{"sourceOnlySignatureFacts":len(sig)})
    web=facts("R28")
    rng=[eligible[x] for x in ("V3-R28-0347","V3-R28-0446")]
    check("29-11",all(any(geom(f,x) and f["operation"]=="randomness" and f["family"]=="CSPRNG" for f in web) for x in rng),{"nativeGeometry":[x["id"] for x in rng],"otherNativeFacts":len(web)-2})
    check("29-12",all(f["evidenceTier"]=="source-only" and f["provider"]!="node:crypto" for f in web),{"nativeSourceOnly":len(web),"publicProvider":sum(f["provider"]=="node:crypto" for f in web)})
    jose=[eligible[x] for x in ("V3-R11-0120","V3-R11-0121","V3-R11-0122","V3-R12-0127")]
    check("29-13",all(any(geom(f,l) and f["provider"]=="node:crypto" for f in facts(l["file"])) for l in jose),{"nativeGeometry":[x["id"] for x in jose]})
    check("29-14",all(l["referenceTier"]=="bound-static" and l["id"] in eligible for l in iso["sites"] if l["id"] in {x["id"] for x in jose}) and all(f["evidenceTier"]=="source-only" for l in jose for f in facts(l["file"]) if geom(f,l)),{"referenceBoundStatic":4,"nativeSourceOnly":4})
    js=sites(iso,{f"R{i:02}" for i in range(7,15)})
    check("29-15",len(js)==11 and all(x["state"] in ("exact","unmatched","unavailable","incomparable") for x in js.values()),dict(C(x["state"] for x in js.values())))
    check("29-16",all(x["state"]!="exact" or x["prediction"] is not None for x in js.values()) and not any(x["file"] in ("R13","R14") for x in js.values()),{"declarationExcluded":sum(x["file"] in ("R13","R14") and x["inclusion"]=="excluded" for x in labels)})
    jwt=sites(iso,{"R17","R18","R19"})
    check("29-17",len(jwt)==28,{"partition":dict(C(x["state"] for x in jwt.values()))},partial="Algorithm policy table labels are not proof of actual cryptographic use; uncredited sites remain visible.")
    check("29-18",all(x["operation"]=="configuration" for x in jwt.values()) and all(f["evidenceTier"]=="source-only" for id in ("R18","R19") for f in facts(id)),{"configurationLabels":len(jwt)})
    scrypt={f"V3-R01-{i:04}" for i in range(35,39)}
    check("29-19",all(scrypt<=exact(q,{"R01"}) for q in (iso,proj)),{"exactScryptIds":sorted(scrypt)})
    check("29-20",all(any(geom(f,eligible[id]) and f["family"]=="scrypt" and f["operation"]=="configuration" for f in facts("R01")) for id in scrypt),{"nativeScryptGeometry":sorted(scrypt)})
    for id,neg,files in (("29-21","29-22",{"R29","R30","R31"}),):
        base=RB["ordinary","source-inventory","isolated"]
        check(id,sites(iso,files)==sites(base,files),{"unchangedPolicySites":len(sites(iso,files))})
        check(neg,all(A[k]["files"]==B[k]["files"] for k in A if A[k]["command"]=="source-inventory" and A[k]["mode"]=="isolated" and A[k]["group"] in files),{"unchangedRawProjection":len(files)})
    p=R["ordinary","default-python-syntax","project"]; files={"R20","R21","R22"}
    check("29-23",all(x["state"]!="exact" and not x["evaluated"] for x in sites(p,files).values()),{"privacyWithheldSites":len(sites(p,files))})
    check("29-24",not any(x["file"] in files for x in p["predictions"]) and any(set(x["fileIds"])==files for x in p["unattributed"]),{"opaqueMitm":sum(x["count"] for x in p["unattributed"] if set(x["fileIds"])==files)})
    # Scope accounting and original field-contract partitions.
    counts=C((bool(x.get("scaleEnabled")),x["command"],x["mode"]) for x in A.values())
    check("30-01",len(A)==185 and all(counts[k]==(31 if k[2]=="isolated" else 6) for k in counts),{"invocations":len(A),"lanes":len(counts)})
    check("30-02",all({f["fileId"] for f in x["files"]}<=set(mf) for x in A.values()),{"admittedOnly":len(mf)})
    check("30-03",all(f["bytes"]==mf[f["fileId"]]["bytes"] and f["sha256"]==mf[f["fileId"]]["sha256"] for x in A.values() for f in x["files"]),{"receiptSourceIdentities":sum(len(x["files"]) for x in A.values())})
    check("30-04",all(x["sourceDigestBefore"]==x["sourceDigestAfter"] for x in A.values()),{"stageUnchanged":len(A)})
    check("30-05",all(not f["semanticAvailable"] for f in R["ordinary","default-scan","isolated"]["files"] if f["language"]=="python"),{"automaticPythonUnavailable":sum(f["language"]=="python" for f in mf.values())})
    check("30-06",any(f["semanticAvailable"] and f["language"]=="python" for f in R["ordinary","default-python-syntax","isolated"]["files"]),{"explicitPythonSemantic":sum(f["semanticAvailable"] and f["language"]=="python" for f in R["ordinary","default-python-syntax","isolated"]["files"])})
    scaled=[x for x in A.values() if x.get("scaleEnabled")]
    check("30-07",len(scaled)==74,{"optInInvocations":len(scaled)})
    # All staged populations, same command --scale-project independent of default.
    check("30-08",all("--scale-project" in x["argv"] for x in scaled) and not any("--scale-project" in x["argv"] for x in A.values() if not x.get("scaleEnabled")),{"flagSeparation":True})
    check("30-09",all(len(x["files"])==sum(f["repo"]==x["group"] for f in mf.values()) for x in A.values() if x["mode"]=="project"),{"projectCalls":sum(x["mode"]=="project" for x in A.values())})
    check("30-10",all(len(x["files"])==1 and x["group"]==x["files"][0]["fileId"] for x in A.values() if x["mode"]=="isolated"),{"isolatedCalls":sum(x["mode"]=="isolated" for x in A.values())})
    check("30-11",all(not any(s["file"] in ("R13","R14") for s in q["sites"]) for q in R.values()),{"declarationExcluded":7})
    check("30-12",all(mf[l["file"]]["role"]=="source" for l in eligible.values()),{"eligibleDeclarations":0})
    check("30-13",all(set(s["id"] for s in q["sites"])==set(eligible) for q in R.values()),{"fixedEligibleSiteIds":len(eligible)})
    check("30-14",not any(s["id"] in {l["id"] for l in labels if l["inclusion"]=="unknown"} for q in R.values() for s in q["sites"]),{"excludedUnknown":sum(l["inclusion"]=="unknown" for l in labels)})
    check("30-15",all(f["reasons"] for q in R.values() for f in q["files"] if f["status"]!="complete"),{"noncompleteFiles":sum(f["status"]!="complete" for q in R.values() for f in q["files"])})
    check("30-16",all(s["reason"] for q in R.values() for s in q["sites"] if not s["evaluated"]),{"notEvaluated":sum(not s["evaluated"] for q in R.values() for s in q["sites"])})
    default_proj=[q for k,q in R.items() if k[2]=="project" and k[1]!="source-inventory"]
    check("30-17",all(sum(x["count"] for x in q["unattributed"])==sum(x["count"] for x in RB[k]["unattributed"]) for k,q in R.items() if k[2]=="project" and k[1]!="source-inventory"),{"opaqueByLane":[sum(x["count"] for x in q["unattributed"]) for q in default_proj]})
    check("30-18",all(all(not s["evaluated"] for s in q["sites"] if s["file"] in {f for z in q["unattributed"] for f in z["fileIds"]}) for q in default_proj),{"opaqueUnassessedEligible":sum(sum(s["file"] in {f for z in q["unattributed"] for f in z["fileIds"]} for s in q["sites"]) for q in default_proj)})
    q=iso; incomparable=[s for s in q["sites"] if not s["representable"]]
    check("30-19",bool(incomparable) and all(s["state"]=="incomparable" for s in incomparable),{"incomparable":len(incomparable),"reasonCounts":dict(C(s["reason"] for s in incomparable))})
    check("30-20",all(not s["evaluated"] and s["prediction"] is None for s in incomparable),{"incomparableMatched":0})
    pred=[p for q in R.values() for p in q["predictions"]]
    check("30-21",any(p["state"]=="unassessed" for p in pred),{"predictionStates":dict(C(p["state"] for p in pred))})
    check("30-22",all(p["label"] is None for p in pred if p["state"]=="unassessed"),{"unassessedWithLabel":0})
    check("30-23",all(p["evidenceTier"]=="source-only" for p in iso["predictions"]),{"optionalSourceOnly":len(iso["predictions"])})
    check("30-24",all(p["evidenceTier"]=="source-only" for p in proj["predictions"]),{"projectSourceOnly":len(proj["predictions"])})
    # Provenance controls: actual pins and independent digests; only local
    # disposable perturbations of manifests and selected source data.
    check("31-01",before["tree"]==r["BASE_TREE"] and len(oracle["files"])==1195,{"baseTree":before["tree"],"baseFiles":len(oracle["files"])})
    check("31-02",denied(lambda:r["outer_identity"](args.outer,args.base_source,"0"*64)),{"wrongTreeRejected":True})
    binary={name:r["sha_path"](Path(exe).resolve()) for name,exe in (("node",shutil.which("node")),("python",sys.executable))}
    binary_ok=True
    if args.runtime_seal:
        prior=read(args.runtime_seal)
        binary_ok=prior["runtimeExecutableSha256"]==binary and prior["runtime"]==after["runtime"]
    check("31-03",before["runtime"]==after["runtime"] and runner.kit_identity(args.handoff,args.candidate_source)["kitSha256"]==after["runtime"]["kitSha256"] and binary_ok,
          {"runtime":after["runtime"],"executableSha256":binary,"preCandidateSealMatched":bool(args.runtime_seal and binary_ok),"baselineBinaryHashTiming":"post-baseline, not retroactively attributed"})
    with tempfile.TemporaryDirectory() as t:
        check("31-04",denied(lambda:runner.kit_identity(args.handoff,Path(t))),{"missingKitRejected":True})
    fixture=sum(x["bytes"] for x in manifest)
    check("31-05",sha(canon(manifest))==after["manifestSha256"] and fixture>0,{"fixtureBytes":fixture,"manifestSha256":after["manifestSha256"]})
    sample=mf["R01"]
    check("31-06",denied(lambda:prov.verify_receipt_source(manifest,"R01",sample["sha256"],sample["bytes"]+1)),{"wrongByteCountRejected":True})
    check("31-07",after["stageRootSha256"]==before["stageRootSha256"]==copy_b["stageRootSha256"] and all(A[k]["projectIdentityWitness"]==B[k]["projectIdentityWitness"] for k in A if A[k]["command"]!="source-inventory"),{"stageRootDigest":after["stageRootSha256"]})
    one=A[next(k for k in A if A[k]["command"]!="source-inventory")]
    doct=read(args.candidate/"private"/(one["phase6Key"]+".json"))
    doct["provenance"]["projectIdentity"]="0"*64
    # Reseal a single real invocation to isolate the root-witness guard.
    # This is only a focused receipt validation, not an accepted cohort.
    def minicap(directory,records,summary,raws):
        d=Path(directory);(d/"private").mkdir()
        payload=b"".join(canon(x)+b"\n" for x in records)
        (d/"receipts.jsonl").write_bytes(payload)
        doc=summary|{"commands":[x["phase6Key"] for x in records],"ordinary":sum(not x.get("scaleEnabled") for x in records),
                     "optIn":sum(bool(x.get("scaleEnabled")) for x in records),"receiptSha256":sha(payload),"sample":True}
        (d/"summary.json").write_bytes(canon(doc))
        for key,data in raws.items():(d/"private"/(key+".json")).write_bytes(data)
        return d
    raw_one=(args.candidate/"private"/(one["phase6Key"]+".json")).read_bytes()
    with tempfile.TemporaryDirectory() as t:
        changed_raw=canon(doct);altered=one|{"stdoutBytes":len(changed_raw),"stdoutSha256":sha(changed_raw),"rawStdoutSha256":sha(changed_raw)}
        d=minicap(t,[altered],after,{one["phase6Key"]:changed_raw})
        check("31-08",denied(lambda:m["validated_capture"](d)),{"resealedRootWitnessMismatchRejected":True})
    raw_m=read(args.handoff/"expansion.json");splits=read(args.handoff/"split.json");cs=prov.checksum_index(args.handoff)
    check("31-09",len({x["sha256"] for x in manifest})==31 and len({x["path"].casefold() for x in manifest})==31,{"uniqueFiles":31})
    check("31-10",denied(lambda:prov._validate_rows(raw_m+[raw_m[0]],splits,cs,args.handoff)),{"duplicateManifestRejected":True})
    rev=prov._validate_rows(list(reversed(raw_m)),list(reversed(splits)),cs,args.handoff)
    check("31-11",rev==manifest,{"reverseOrderCanonical":True})
    check("31-12",sha(canon(rev))==sha(canon(manifest)) and sha(canon(list(reversed(manifest))))!=sha(canon(manifest)),{"canonicalAdmissionDigestStable":True})
    check("31-13",all(r["sha_path"](args.candidate_source/path)==after["sourceHashes"][path] for path in after["sourceHashes"]),{"sourceHashes":len(after["sourceHashes"])})
    bad=copy.deepcopy(raw_m);bad[0]["path"]="expansion/django-cache/other.py"
    check("31-14",denied(lambda:prov._validate_rows(bad,splits,cs,args.handoff)),{"changedPathRejected":True})
    check("31-15",all(sha((args.candidate/"private"/(x["phase6Key"]+".json")).read_bytes())==x["rawStdoutSha256"] for x in A.values()),{"rawOutputs":len(A)})
    with tempfile.TemporaryDirectory() as t:
        d=minicap(t,[one],after,{one["phase6Key"]:raw_one+b" "})
        check("31-16",denied(lambda:m["validated_capture"](d)),{"rawTamperRejected":True})
    plan=[r["path_key"](j) for j in r["staged_jobs"](manifest,False)]
    check("31-17",plan==after["commands"],{"predeclaredCommands":len(plan),"digest":sha(canon(plan))})
    changed=one.copy();changed["command"]="nonexistent"
    check("31-18",changed["command"] not in runner.COMMANDS and denied(lambda:runner.run_one(args.handoff,[sample],changed["command"],one["mode"],source_root=ROOT,runtime_root=ROOT,node=Path(sys.executable),python=Path(sys.executable),identity={},manifest_sha=after["manifestSha256"])),{"unsupportedCommandRejected":True})
    check("31-19",all(x["mode"] in runner.MODES and x["mode"] in x["phase6Key"] for x in A.values()),{"modeSeparated":len(A)})
    ss=copy.deepcopy(one);ss["mode"]="unsupported"
    check("31-20",denied(lambda:runner.run_one(args.handoff,[sample],one["command"],ss["mode"],source_root=ROOT,runtime_root=ROOT,node=Path(sys.executable),python=Path(sys.executable),identity={},manifest_sha=after["manifestSha256"])),{"unsupportedModeRejected":True})
    _,_,repeated=m["compare"](args.baseline,args.repeat,True)
    check("31-21",len(repeated)==60 and all(x["state"]=="equal" for x in repeated),{"unchangedRepeated":sum(x["state"]=="equal" for x in repeated),"rawEqual":sum(x["baselineRawSha256"]==x["candidateRawSha256"] for x in repeated)})
    with tempfile.TemporaryDirectory() as t:
        # Internally consistent but censored sample (59 actual unchanged runs).
        # The predeclared matrix guard, not merely a raw hash, must reject.
        kept=list(BB.values())[:-1]
        raws={x["phase6Key"]:(args.repeat/"private"/(x["phase6Key"]+".json")).read_bytes() for x in kept}
        d=minicap(t,kept,copy_b,raws)
        check("31-22",len(m["validated_capture"](d)[1])==59 and denied(lambda:m["validated_projection"](d,args.handoff)),{"censoredButResealedSampleRejected":True})
    check("31-23",r["outer_identity"](args.outer,args.clean,args.clean_tree)==({p:r["sha_path"](args.clean/p) for p in r["SOURCE_PATHS"]}),{"cleanTree":args.clean_tree},partial=None if args.clean_tree==after["tree"] else "Immutable independent baseline reconstructed; final candidate reconstruction separately required.")
    check("31-24",denied(lambda:r["outer_identity"](args.outer,args.clean,"f"*64)),{"staleReconstructionDigestRejected":True})
    # Accuracy-methodology claims over the fixed label population.
    check("41-01",len(mf)==31 and len({f["repo"] for f in manifest})==6 and len(labels)==479,{"files":31,"repositories":6,"siteLabels":len(labels)})
    check("41-02",C(x["inclusion"] for x in labels)=={"eligible":315,"unknown":94,"excluded":70},dict(C(x["inclusion"] for x in labels)))
    overall=lambda q:next(x for x in q["summaries"]["strata"] if x["dimension"]=="overall")
    # Challenge seals are supplied independently by the challenge owner. Do
    # not present development replay as blind or independent challenge data.
    for id in ("41-03","41-04","41-05","41-06","41-23","41-24"):
        outcomes[id]={"test":id,"state":"partial","observed":"Exposed real-source replay; independent challenge receipt belongs to separate author.","reason":"Requires independent first-look/post-exposure receipts; this cohort is not blind."}
    if args.challenge_first:
        # Independent specialist sealed this oracle before candidate tuning.
        # Verify exact fixture and first-run membership, never import source.
        op=ROOT/"tests/xxl/phase6-family-oracle.json"
        seal="c837b62306346e33d14bc4788bc595ea66232b764ae803a08761310dcd9ebd2a"
        oracle_cases=read(op)["cases"]; first=read(args.challenge_first)
        expected={x["id"]:sha(x["source"].encode("utf-8")) for x in oracle_cases}
        actual={x["id"]:x["sourceSha256"] for x in first["tests"]}
        check("41-03",r["sha_path"](op)==seal and len(oracle_cases)==len(expected)==len(actual)==len(first["tests"])==408 and actual==expected,
              {"oracleSha256":seal,"baselineReceiptSha256":r["sha_path"](args.challenge_first),"exactSourceHashes":len(actual)})
        altered=next(iter(oracle_cases)).copy();altered["source"]+=" "
        check("41-04",sha(altered["source"].encode("utf-8"))!=expected[altered["id"]],{"changedFixtureHashDetected":True})
        states=C(x["status"] for x in first["tests"])
        check("41-23",dict(states)==first["counts"] and bool(states["fail"]) and bool(states["skip"]),
              {"firstLookNonpasses":{k:v for k,v in states.items() if k!="pass"},"firstLookFailuresSha256":sha(canon([x["id"] for x in first["tests"] if x["status"]!="pass"]))},
              partial="Initial nonpasses preserved; final author adjudication and independent human review pending.")
        disputed=[x for x in first["tests"] if x["status"]=="skip"]
        check("41-24",len(disputed)==states["skip"]==1 and states["pass"]+states["fail"]+states["skip"]==len(actual),{"syntaxSkipExcludedFromPass":len(disputed)})
        if args.post_first:
            post=read(args.post_first);ph={x["sourceSha256"] for x in post["tests"]}
            check("41-05",not ph&set(actual.values()) and len(ph)==len(post["tests"])==19,{"firstLook":408,"postExposureWebCases":len(ph),"sourceOverlap":0})
            if args.post_candidate:
                post2=read(args.post_candidate)
                p1={x["id"]:x["sourceSha256"] for x in post["tests"]};p2={x["id"]:x["sourceSha256"] for x in post2["tests"]}
                check("41-06",p1==p2 and sum(x["pass"] for x in post2["tests"])==post2["pass"] and sum(x["pass"] for x in post["tests"])==post["pass"],
                      {"pairedPostExposureCases":len(p1),"baselinePass":post["pass"],"candidatePass":post2["pass"],"neverFirstLookCredit":True})
    check("41-21",r["sha_path"](ROOT/"scripts/parity-crosswalk-v1.json")==r["sha_path"](args.base_source/"scripts/parity-crosswalk-v1.json"),
          {"fixedCrosswalkSha256":r["sha_path"](ROOT/"scripts/parity-crosswalk-v1.json"),"releaseQualityThreshold":"none specified for exposed cohort"},
          partial="No accuracy acceptance threshold specified for this selected development cohort; precision and release readiness unassessable.")
    check("41-22",all(overall(q)["precision"] is None and (overall(q)["conditionalAgreement"] is None if not overall(q)["evaluated"] else abs(overall(q)["conditionalAgreement"]-overall(q)["exact"]/overall(q)["evaluated"])<1e-12) for q in R.values()),
          {"conditionalAgreementRecount":len(R),"undefinedPrecision":len(R)})
    check("41-07",all(len(q["sites"])==315 for q in R.values()),{"eligibleDenominatorEachLane":315})
    check("41-08",all(sum(s["evaluated"] for s in q["sites"])==sum(s["state"] in ("exact","unmatched") for s in q["sites"]) for q in R.values()),{"evaluatedDenominatorsByLane":[sum(s["evaluated"] for s in q["sites"]) for q in R.values()]})
    negative=[l for l in labels if l["inclusion"]=="excluded"]
    check("41-09",all(l["id"] not in eligible for l in negative),{"eligibleNegativeControls":0,"excludedLabels":len(negative)})
    check("41-10",all(s["id"] not in {l["id"] for l in negative} for q in R.values() for s in q["sites"]),{"excludedSiteCredit":0})
    check("41-11",all(s["reason"] for q in R.values() for s in q["sites"] if s["state"]=="unavailable"),{"unavailableSites":sum(s["state"]=="unavailable" for q in R.values() for s in q["sites"])})
    check("41-12",all(s["prediction"] is None for q in R.values() for s in q["sites"] if s["state"]=="unavailable"),{"unavailableMatched":0})
    overall=lambda q:next(x for x in q["summaries"]["strata"] if x["dimension"]=="overall")
    check("41-13",all(overall(q)["unassessedPredictions"]==sum(p["state"]=="unassessed" for p in q["predictions"])+sum(x["count"] for x in q["unattributed"]) for q in R.values()),{"unassessedByLane":[overall(q)["unassessedPredictions"] for q in R.values()]})
    check("41-14",all(overall(q)["precision"] is None for q in R.values()),{"precisionWithheld":len(R)})
    check("41-15",len({matching.eligible_identity(l) for l in eligible.values()})==315,{"uniqueEligibleGeometryAndAttributes":315})
    check("41-16",denied(lambda:matching.ensure_unique_eligible(list(eligible.values())+[next(iter(eligible.values()))])),{"suppliedDuplicateEligibleRejected":True})
    def macro(q):
        repos=[s for s in q["summaries"]["strata"] if s["dimension"]=="repo" and s["eligible"]]
        vals=[s["exact"]/s["eligible"] for s in repos]
        return sum(vals)/len(vals)
    check("41-17",all(abs(macro(q)-q["summaries"]["repositoryMacro"]["endToEndEligibleSiteReach"]["value"])<1e-12 for q in R.values()),{"equalRepoWeightCalculated":len(R)})
    check("41-18",all(sum(x["eligible"] for x in q["summaries"]["strata"] if x["dimension"]=="repo")==315 for q in R.values()),{"repositoryPartition":315})
    check("41-19",all(x["after"].get("exact",0)-x["before"].get("exact",0)==len(x["gains"])-len(x["losses"]) for x in delta),{"pairedExactGains":[len(x["gains"]) for x in delta],"pairedExactLosses":[len(x["losses"]) for x in delta]})
    check("41-20",all(not set(x["gains"])&set(x["losses"]) and set(x["gains"]+x["losses"])<=set(eligible) for x in delta),{"disjointTransitions":len(delta)})
    return outcomes

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for f in ("baseline","candidate","repeat","handoff","outer","base-source","candidate-source","clean","output"):p.add_argument("--"+f,type=Path,required=True)
    p.add_argument("--clean-tree",required=True)
    p.add_argument("--case",action="append")
    for f in ("challenge-first","post-first","post-candidate","runtime-seal"):p.add_argument("--"+f,type=Path)
    a=p.parse_args()
    for k in ("baseline","candidate","repeat","handoff","outer","base_source","candidate_source","clean"):
        setattr(a,k,getattr(a,k).resolve(strict=True))
    m["validated_projection"](a.baseline,a.handoff)
    m["validated_projection"](a.candidate,a.handoff)
    m["validated_projection"](a.repeat,a.handoff)
    out=checks(a)
    if a.case:
        need(set(a.case)<=set(out),"unknown-case");out={k:out[k] for k in a.case}
    r["write_rows"](a.output,list(out.values()))
    print(dict(C(v["state"] for v in out.values())), "failures",[k for k,v in out.items() if v["state"]=="fail"])
    return int(any(v["state"]=="fail" for v in out.values()))
if __name__=="__main__":raise SystemExit(main())

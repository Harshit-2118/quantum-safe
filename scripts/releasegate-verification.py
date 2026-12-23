"""Closed verifier for the combined evaluator's scanner-owned child report."""
from collections import Counter
import hashlib
import json

HISTORICAL_ORACLE = "fb1862e25e9f6e29facb6b21be065130fae33f4b39bc2fca0ed253b35e8e4730"
LEGACY_IDS=frozenset(group+f"{i:02}" for group,count in (("RAP",6),("RNA",20),("RAD",6),("RWT",17))
                     for i in range(1,count+1))
KNOWN={"id":"RWT11","expected":"partial","coverage":"rejected","status":"fail"}
ORDINARY_ERRORS={"wrongCaller","wrongProvider","wrongSite","wrongConsumer","wrongRole","wrongSetting","wrongValue",
                 "missing","extra","conflicting","duplicateActual","unexpectedUnknown","unsupportedExplicitReviewTriggers"}

def require(test, message):
    if not test:
        raise ValueError(message)

def expectations(root):
    fixtures=root/"scripts"/"fixtures"
    identities={"historicalPythonSha256":HISTORICAL_ORACLE}
    units={}
    for short in ("mixed","node"):
        data=(fixtures/f"releasegate-{short}.json").read_bytes()
        identities[short+"Sha256"]=hashlib.sha256(data).hexdigest()
        for case in json.loads(data.decode("utf-8","strict")):
            for lang,plan in case["languages"].items():
                key=(case["id"],lang)
                require(key not in units and lang in {"python","node"},"duplicate or unknown authoritative fixture")
                units[key]=(plan["coverage"],len(plan["truth"]))
    return identities,units

def validate_combined(bundle, exit_code, *, identities, units, python_version, stdout_present):
    require(stdout_present and type(exit_code) is int and exit_code==1,"missing output or unexpected evaluator exit")
    require(type(bundle) is dict and bundle.get("version")=="releasegate-development-1" and
            bundle.get("matchingVersion")=="strict-unit-matching-2","malformed or stale summary")
    require(bundle.get("fixtureIdentities")==identities,"stale fixture identity")
    try:
        history=bundle["originalPython"]
        past=history["cases"]
        require(history["protocol"]=="v1" and history["exit"]==1 and history["oracleSha256"]==identities["historicalPythonSha256"],
                "historical protocol, exit or identity changed")
        require(isinstance(past,list) and len(past)==len(LEGACY_IDS) and {r["id"] for r in past}==LEGACY_IDS,
                "historical case rows are incomplete or duplicated")
        require(all(r["language"]=="python" for r in past),"historical row language invalid")
        counts=dict(Counter(r["status"] for r in past))
        require(counts==history["counts"]=={"pass":48,"fail":1},"historical counts disagree")
        failures=[r for r in past if r["status"]!="pass"]
        require(len(failures)==1 and all(failures[0].get(k)==v for k,v in KNOWN.items()),"unexpected historical disagreement")
        rows=bundle["cases"]
        require(isinstance(rows,list) and rows[:len(past)]==past,"historical rows disagree across envelopes")
        current=rows[len(past):]
        require(len(current)==len(units) and {(r["id"],r["language"]) for r in current}==units.keys(),
                "current case rows are missing, duplicated or unknown")
        runtimes=bundle["toolVersions"]
        require(runtimes["python"]==python_version,"Python runtime mismatch")
        node=runtimes["nodeRuntime"]
        native=node["status"]=="native"
        unavailable=node["status"]=="runtime-unavailable"
        require(native or unavailable,"Node evaluator unusable")
        if native:
            require(node["exit"]==0 and all(isinstance(node.get(key),str) and node[key] for key in ("node","typescript")),
                    "invalid native runtime proof")
        else:
            require(node.get("reason") in {"missing-node-or-local-tsx","missing-local-typescript"},"invalid runtime skip")
        for r in current:
            lang=r["language"]
            coverage,labeled=units[r["id"],lang]
            if lang=="node" and unavailable:
                require(r["status"]=="skipped" and r["coverage"]=="runtime-unavailable" and r["tally"] is None,
                        "missing Node runtime represented as usable")
                continue
            require(r["status"]=="pass" and r["coverage"]==coverage,"nonpassing or unexpectedly excluded current case")
            t=r["tally"]
            require(type(t) is dict and type(t.get("labeled")) is int and t["labeled"]==labeled and
                    all(type(v) is int and v>=0 for v in t.values()) and
                    not any(t.get(key,0) for key in ORDINARY_ERRORS) and
                    t.get("matchedDefinite",0)+t.get("matchedUnknown",0)==labeled,"contradictory actual tally")
        summary={}
        for lang in ("python","node"):
            selected=[r for r in current if r["language"]==lang]
            usable=[r for r in selected if r["tally"] is not None]
            summary[lang]={"authoredProjects":len(selected),"executedAndUsableProjects":len(usable),
                "counts":dict(Counter(r["status"] for r in selected)),
                "scopedLabeledUnits":sum(r["tally"]["labeled"] for r in usable) if usable else None}
        require(bundle["scopedDevelopment"]==summary,"development denominators disagree")
        return {"state":"skipped" if unavailable else "historical-disagreement",
                "historicalDisagreement":dict(KNOWN),"nested":summary,
                "reason":"Node evaluator unavailable; exact historical RWT11 exit 1 retained." if unavailable else
                         "Exact historical RWT11 disagreement retained; every current partition passed."}
    except (KeyError,TypeError,AttributeError) as error:
        raise ValueError("malformed evaluator evidence") from error

def validate_legacy_node_controls(detail, superseded, actual, receipt, run, identities, descriptions,
                                  canonical, sha_bytes):
    ids=tuple(f"EVD-N{i:02}" for i in range(13,27))
    fields={"version","revision","runSha256","provenance","runtime","processExit","state","reason",
            "registeredCount","controls","retired","sha256"}
    require(type(detail) is dict and set(detail)==fields and detail["version"]==1 and
            detail["registeredCount"]==11 and detail["provenance"]=="native-legacy-node-regression-only" and
            detail["revision"]==run["revision"] and detail["runSha256"]==run["runSha256"] and
            detail["processExit"]==receipt["processExit"] and detail["runtime"]==run["runtime"],
            "legacy controls detached from actual run")
    require(detail["sha256"]==sha_bytes(canonical({k:v for k,v in detail.items() if k!="sha256"})),
            "changed legacy controls digest")
    controls=detail["controls"]
    require(type(controls) is list and tuple(x["id"] for x in controls)==ids,"legacy auxiliary membership changed")
    retired=detail["retired"]
    require(set(retired)=={"id","replacement","historicalStatus","observation"} and
            retired["id"]=="EVD-N06" and retired["replacement"]=="COV-K01" and
            retired["historicalStatus"]=="fail" and "COV-K01" in actual,"superseded result metadata changed")
    obs=retired["observation"]
    require(type(superseded) is list and len(superseded)==1 and superseded[0]["id"]=="EVD-N06" and
            superseded[0]["replacement"]=="COV-K01" and superseded[0]["observations"]==([] if obs is None else [obs]),
            "conflicting retired legacy observation")
    for row in [*controls,*([obs] if obs is not None else [])]:
        reg={"id","status","fixtureSha256","harnessSha256","missed","unexpectedDefinite"}
        if row is not obs:reg.add("testIdentity")
        require(reg<=row.keys()<=reg|{"reason"} and
                row["fixtureSha256"]==identities["fixtureSha256"] and row["harnessSha256"]==identities["harnessSha256"],
                "legacy case identity mismatch")
        if row is not obs:require(row["testIdentity"]==descriptions[row["id"]],"legacy test identity renamed")
        else:require(row["id"]=="EVD-N06","wrong retired observation")
        score=(row["missed"],row["unexpectedDefinite"])
        require((row["status"] in {"pass","fail"} and all(type(v) is int and 0<=v<=1000000 for v in score)
                 and (row["status"]!="pass" or score==(0,0))) or
                (row["status"] in {"skipped","unusable"} and score==(None,None) and row.get("reason")),
                "invalid legacy case status")
    registered=[actual[f"EVD-N{i:02}"]["status"] for i in range(1,13) if i!=6]
    state=detail["state"]
    code=detail["processExit"]
    if state=="known-historical-disagreement":
        require(len(registered)==11 and set(registered)=={"pass"} and all(r["status"]=="pass" for r in controls)
                and code==1 and obs is not None and obs["status"]=="fail"
                and (obs["missed"],obs["unexpectedDefinite"])==(1,0) and detail["reason"] is None,
                "nonzero exit has no exact sole known conflict")
    elif state=="skipped":
        require(code is None and obs is None and set(registered)=={"skipped"} and
                all(r["status"]=="skipped" for r in controls) and detail["reason"] and run["unavailable"],
                "legacy lane misclassified as unavailable")
    elif state=="unusable":
        require(obs is None and set(registered)=={"unusable"} and
                all(r["status"]=="unusable" for r in controls) and detail["reason"],"malformed legacy failure")
    elif state=="fail":
        require(obs is not None and detail["reason"] and
                (obs["status"]!="fail" or (obs["missed"],obs["unexpectedDefinite"])!=(1,0) or
                 any(x["status"]!="pass" for x in controls) or set(registered)!={"pass"}),
                "missing actual legacy failure")
        require(code==(0 if obs["status"]=="pass" and set(registered)=={"pass"} and
                       all(x["status"]=="pass" for x in controls) else 1),"legacy process exit conflict")
    else:raise ValueError("unrecognized legacy control state")
    return state

def validate_coverage_registry(root, bundle, exit_code, stdout_present, *, artifact_paths=None):
    """Verify current runner handoff, not the historical comparison envelope."""
    import runpy
    require(stdout_present and type(exit_code) is int and exit_code in (0,1,2),"invalid registry process")
    i=runpy.run_path(str(root/"scripts/coverage-identity.py"))
    r=runpy.run_path(str(root/"scripts/scenario-registry.py"))
    c=runpy.run_path(str(root/"scripts/evidence-cohorts.py"))
    launcher=runpy.run_path(str(root/"scripts/run-development-evidence.py"))
    tree=i["scoped_tree"](root)
    ex=bundle["execution"]
    artifact=i["bound_artifacts"](root,*artifact_paths,r["read"]) if artifact_paths else None
    require(ex==i["request"](tree,ex["lanes"],artifact) and
            ex["contentSha256"]==bundle["postVerifiedContentSha256"]==tree["contentSha256"] and
            bundle["revision"]==(artifact["deltaSha256"] if artifact else tree["contentSha256"]),
            "current scoped or artifact identity mismatch")
    plans=[
        ("legacy-python",c["legacy"](root, metadata_only=True)[0]),
        ("python-existing",c["py_metadata"](root)),
        ("python-coverage",launcher["rows_for"](launcher["NEW_PY"],launcher["PY_TEST"],"python")),
        ("node-existing",[x for x in r["read"](root/"scripts/fixtures/evidence-node-registry.json")["scenarios"] if x["id"]!="EVD-N06"]),
        ("node-coverage",launcher["rows_for"](launcher["NEW_NODE"],launcher["NEW_NODE_TEST"],"node")),
        ("mixed",r["read"](root/"scripts/fixtures/evidence-mixed-registry.json")["scenarios"]),
    ]
    expected,roots=r["validate"]([{"version":1,"scenarios":x} for _,x in plans],root)
    require(set(ex["lanes"])=={n for n,_ in plans},"missing registry lane")
    records=bundle["cases"]
    require(len(records)==len(expected) and {x["id"] for x in records}==set(expected),"missing or duplicated scenario")
    actual={x["id"]:x for x in records}
    receipts=bundle["receipts"]
    require(len(receipts)==len(plans) and [x["cohort"] for x in receipts]==[n for n,_ in plans],
            "absent or reordered cohort receipts")
    # Detect short-circuit passes, returned rows under the wrong engine, or
    # nonsensical denominators. Children themselves are further checked by the launcher.
    for (name,entries),receipt in zip(plans,receipts):
        material=[]
        require(receipt["runSha256"]==ex["runSha256"] and r["sha"](receipt["evidenceSha256"]),
                "cohort receipt not tied to run")
        lane=ex["lanes"][name]
        require(lane["engine"]==("CPython" if name.startswith(("legacy","python")) else
                                  "TypeScript" if name.startswith("node") else "whole-mixed-consumer"),
                "wrong runtime lane")
        runtime={"engine":lane["engine"],"version":lane["version"] if lane["version"]!="None" else "unavailable",
                 "platform":lane["platform"]}
        if lane.get("node"):runtime["version"]+=" / Node "+lane["node"]
        for meta in entries:
            row=actual[meta["id"]]
            require(row["representative"]==roots[meta["id"]] and row["language"]==meta["language"],"wrong case attribution")
            if row["representative"]!=row["id"]:
                require(row["status"]=="duplicate" and not row["runs"],"incorrect duplicate result")
                continue
            runs=row["runs"]
            require(len(runs)==1 and runs[0]["id"]==row["id"] and runs[0]["lane"]=="native" and
                    runs[0]["runtime"]==runtime,
                    "fabricated or missing runtime row")
            run=runs[0]
            material.append({k:v for k,v in run.items() if k not in {"lane","runtime"}})
            require(run["fixtureSha256"]==meta["fixture"]["sha256"] and run["harnessSha256"]==meta["harness"]["sha256"] and
                    row["status"]==("disputed" if meta["review"]=="disputed" else run["status"]),"stale or contradictory case row")
            if row["status"]=="pass":
                require(run["missed"]==0 and run["unexpectedDefinite"]==0 and
                        (name=="legacy-python" or receipt["processExit"]==0 or name=="node-existing" and receipt["processExit"]==1
                         or receipt["processExit"]==1 and (any(actual[m["id"]]["status"]=="fail" for m in entries) or
                             name=="python-coverage" and any(e["status"]!="pass" for e in bundle["additionalRegressionControls"]))
                         or name=="mixed" and receipt["processExit"]==2 and any(actual[m["id"]]["status"] in ("skipped","unusable") for m in entries)),
                        "pass backed by invalid process or counts")
                if name=="mixed":
                    checks=receipt["checks"][row["id"]]
                    require(checks=={"projection":"pass","inventory":"pass","restricted":"pass",
                                     "web":"pass" if row["id"] in {"EMX04","EMX06","EMX08"} else "not-applicable"},
                            "mixed pass has no complete consumer record")
        # Duplicate representatives are validated separately; no current registrar emits aliases.
        require(not any("duplicateOf" in m for m in entries),"unverifiable alias receipt in strict gate")
        material.sort(key=lambda item:item["id"])
        envelope={"version":1,"lane":"native","revision":bundle["revision"],"runtime":runtime,"results":material}
        require(receipt["evidenceSha256"]==i["sha_bytes"](i["canonical"](envelope)),"cohort receipt bytes changed")
        if name=="node-existing":
            by=launcher["cases"](launcher["OLD_NODE"])
            ident={"fixtureSha256":launcher["digest"](root/launcher["OLD_NODE"]),
                   "harnessSha256":launcher["digest"](root/launcher["OLD_NODE_TEST"])}
            legacy_state=validate_legacy_node_controls(bundle["legacyNodeControls"],bundle["superseded"],actual,receipt,
                {"revision":bundle["revision"],"runSha256":ex["runSha256"],"runtime":runtime,
                 "unavailable": lane.get("nativeAvailable") is False},ident,
                {f["id"]:f["description"] for f in by},i["canonical"],i["sha_bytes"])
    counts=Counter(x["status"] for x in records)
    totals=bundle["totals"]
    for status,key in (("pass","passed"),("fail","failed"),("skipped","skipped"),("unusable","unusable"),
                       ("not-measured","notMeasured"),("disputed","disputed"),("duplicate","duplicates")):
        require(counts[status]==totals[key],"case totals disagree")
    require(counts["pass"]==bundle["verifiedDistinctNativeLowerBound"] and len(records)==totals["authored"],
            "registry denominator disagrees")
    controls=bundle["additionalRegressionControls"]
    require(len(controls)==len(launcher["PY_OVERLAP"]) and
            {x["id"]:x["exclusion"] for x in controls}==launcher["PY_OVERLAP"],"overlap controls missing")
    expected_f=launcher["digest"](root/launcher["NEW_PY"])
    expected_h=launcher["digest"](root/launcher["PY_TEST"])
    require(bundle["additionalRegressionControlsSha256"]==i["sha_bytes"](i["canonical"](
            {"runSha256":ex["runSha256"],"results":controls})), "Python auxiliary receipt altered")
    for control in controls:
        require(control["fixtureSha256"]==expected_f and control["harnessSha256"]==expected_h and
                (control["status"]=="unusable" and control["missed"] is None and control["unexpectedDefinite"] is None or
                 control["status"] in {"pass","fail"} and all(type(control[k]) is int and 0<=control[k]<=1000000
                    for k in ("missed","unexpectedDefinite")) and
                    (control["status"]=="fail" or control["missed"]==control["unexpectedDefinite"]==0)),
                "invalid Python auxiliary observation")
    native_failure=bool(counts["fail"] or counts["unusable"] or any(x["status"]!="pass" for x in controls) or legacy_state in {"unusable","fail"})
    unavailable=bool(counts["skipped"] or counts["not-measured"])
    require(exit_code==bundle["processExit"]==(1 if native_failure else 2 if unavailable else 0),
            "registry process exit disagrees with rows")
    return {"state":"fail" if native_failure else "skipped" if unavailable else "pass","registryTotals":dict(counts),
            "contentSha256":tree["contentSha256"],"runSha256":ex["runSha256"],
            "reason":"Current scoped registry has failures." if native_failure else
                     "One or more required native cohorts unavailable." if unavailable else
                     "All measured required native cohorts passed; disputed cases excluded."}

def validate_policy_challenge(root, value, *, child_exit, node_version, input_boundary):
    """Consume closed pure challenge output separately from actual report inlet."""
    require(type(child_exit) is int and child_exit==0 and type(value) is dict and
            set(value)=={"fidelity","runtime","artificialControls","rows"} and value["runtime"]==node_version and
            value["artificialControls"]==4 and isinstance(value["fidelity"],str)
            and "pure-module" in value["fidelity"],"unexpected PolicyDiff challenge transport")
    require(type(input_boundary) is dict and input_boundary.get("fidelity")=="installed-native"
            and input_boundary.get("policyDiff") is True,"required installed input controls absent")
    keys={"PD-A22","PD-H07"}
    sub=input_boundary["cases"]
    require(type(sub) is list and len(sub)==2 and {x["id"] for x in sub}==keys and
            all(x=={"id":x["id"],"validExit":0,"invalidExit":2,"leaked":False,"wroteOutput":False,"status":"pass"}
                for x in sub),"unexpected installed input control results")
    expected=[("semantic","policy-semantic-matrix.json",42),("independent","policy-independent-matrix.json",12)]
    require(type(value["rows"]) is list and len(value["rows"])==2,"missing challenge cohorts")
    totals={"pass":0,"installedInputBoundary":0}
    for measured,(name,file,size) in zip(value["rows"],expected):
        data=(root/"scripts/fixtures"/file).read_bytes()
        entries=json.loads(data.decode("utf-8","strict"))
        ids={x["id"] for x in entries}
        rejected={x["id"] for x in entries if x.get("expect",{}).get("state")=="reject"}
        require(measured["suite"]==name and measured["fixtureSha256"]==hashlib.sha256(data).hexdigest() and
                len(measured["cases"])==size==len(ids) and {x["id"] for x in measured["cases"]}==ids,
                "stale or incomplete policy challenge fixture")
        for row in measured["cases"]:
            base_fields={"id","baseline","candidate","checks"}
            flags={"missed","falsePositive","unsupportedRemediation"}
            valid_fields=base_fields if row["id"] in rejected or row["id"] in keys else base_fields|flags
            require(set(row)==valid_fields and row["checks"]==[] and
                    all(row[k] is False for k in row.keys()&flags) and
                    row["candidate"]==("blocked-native-input" if row["id"] in keys else "pass"),
                    "nonpassing or contradictory policy challenge case")
            totals["installedInputBoundary" if row["id"] in keys else "pass"]+=1
    require(totals=={"pass":52,"installedInputBoundary":2},"wrong challenge counts")
    return totals

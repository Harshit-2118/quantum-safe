"""Run scanner-owned PolicyDiff mini-apps, distinguishing native, raw and adapter evidence."""
import argparse
from copy import deepcopy
from collections import Counter
import hashlib
import json
import re
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
NEW_NAME="policy-diff-mini-apps.json"
NEW_SHA="26186cfe6f625624de042338231d406593028f0cb4535272ec59631f041a0277"
ORIGINAL_NAME="implementation-mini-apps.json"
FORBIDDEN=("POLICY_CANARY_QSK","APP_INERT_KEYVAL","private_cache.py","credentials/adapter.py",
           "legacy/_transport.py","warehouse/app.py","ship/client.py","ship/entry.py")
SUMMARY_FIELDS=("family","status","beforeCoverage","afterCoverage")
HISTORICAL={
 "MIN01":"Direct Python TLS trust disabled 1→0; enabled 1→2; one unknown persists.",
 "MIN02":"Second token call signature disabled→enabled; first call and explicit expiry flag persist.",
 "MIN03":"PBKDF2 explicitly 200000→300000 iterations; purpose is report projection, not the raw worker.",
 "MIN04":"AES configured key provenance literal→unknown, a loss of knowledge.",
 "MIN05":"Wrapper caller moves and becomes enabled; declaration and other callers stay.",
 "MIN06":"One shared wrapper caller switches to enabled; opposing caller stays enabled.",
 "MIN07":"Provider trust observation vanishes with greater parse loss; unrelated neighbor retained.",
 "MIN08":"Py and Node direct trust disabled→enabled; dynamic setting remains unknown in each lane.",
 "MIN09":"Bounded PyJWT mapping signature disabled→enabled amid an opaque expansion.",
 "MIN10":"Comments/TODOs add no modeled TLS or JWT activity; existing PBKDF2 setting stays.",
 "MIN11":"Node scrypt known N 16384→32768; opaque-spread N stays unmodeled.",
 "MIN12":"Moved token sites do not prove continuity; added direct observation remains partial-scope."
}


def require(q,code):
    if not q:raise ValueError(code)


def purpose_site(report,phase):
    locs=[x for a in report["inventory"] for x in a["locations"] if
          x.get("path")=="credentials/adapter.py" and x.get("line")==4 and
          x.get("dataFlow",{}).get("resolvedCallee")=="hashlib.pbkdf2_hmac" and
          x.get("dataFlow",{}).get("operation")=="key-derivation"]
    require(len(locs)==1,"purpose-site-missing-or-duplicate")
    x=locs[0]
    require(x["evidenceScope"]=="source-bound" and x.get("column")==12,"purpose-site-scope-or-column")
    expected=200000 if phase=="before" else 300000
    kdf=x["dataFlow"]["kdf"]
    require(kdf["purpose"]=="password-based-derivation" and kdf["parameters"]["iterations"]==expected,
            "purpose-policy-different")
    return {"purpose":kdf["purpose"],"iterations":kdf["parameters"]["iterations"],"scope":"source-bound","parser":"native-cli-ajv"}


def purpose_report_controls(report,phase):
    def owner(data):
        return next(a["locations"] for a in data["inventory"] if any(x.get("path")=="credentials/adapter.py" and
                    x.get("line")==4 and x.get("dataFlow",{}).get("resolvedCallee")=="hashlib.pbkdf2_hmac"
                    for x in a["locations"]))
    checks={
        "missing-purpose":lambda x,loc: x["dataFlow"]["kdf"].pop("purpose"),
        "contradictory-purpose":lambda x,loc: x["dataFlow"]["kdf"].update(purpose="key-expansion"),
        "wrong-location":lambda x,loc: x.update(line=6),
        "duplicate-operation-at-site":lambda x,loc: loc.append(deepcopy(x)),
        "wrong-provider":lambda x,loc: x["dataFlow"].update(resolvedCallee="hashlib.scrypt"),
        "not-source-bound":lambda x,loc: x.update(evidenceScope="metadata-only"),
    }
    for perturb in checks.values():
        check=deepcopy(report)
        loc=owner(check)
        target=next(x for x in loc if x.get("path")=="credentials/adapter.py" and x.get("line")==4 and
                    x.get("dataFlow",{}).get("resolvedCallee")=="hashlib.pbkdf2_hmac")
        perturb(target,loc)
        try:
            purpose_site(check,phase)
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError("purpose-negative-control-escaped")
    return sorted(checks)


def scanner(root):
    node=shutil.which("node")
    tsx=root/"node_modules/tsx/dist/cli.mjs"
    missing=[m for m in ("typescript","ajv") if not (root/"node_modules"/m/"package.json").is_file()]
    if not tsx.is_file():missing.append("tsx")
    if not node:missing.append("node")
    return node,tsx,missing


def choose(policy,family):
    found=[d for d in policy["sections"] if d["family"]==family]
    require(len(found)==1,"partitions-missing-or-duplicate")
    return found[0]


def matched_counts(section,setting,value,context=None,operation=None):
    rows=[r for r in section["rows"] if r["setting"]==setting and r["value"]==value and
          (context is None or r["context"]==context) and (operation is None or r["operation"]==operation)]
    return [sum(r[side] or 0 for r in rows) for side in ("before","after")],rows


def exact(policy,family,setting,values,*,direction=True,context=None,operation=None):
    section=choose(policy,family)
    count_checked=0
    for value,pair in values.items():
        observed,rows=matched_counts(section,setting,value,context,operation)
        require(observed==pair,"wrong-fact-count-"+family+"-"+setting)
        if any(pair):
            require(rows,"should-not-rely-on-empty-fact-row")
        for row in rows:
            if direction is True:
                require(row["delta"] == row["after"]-row["before"],"wrong-direction-"+family+"-"+setting)
            elif direction is False:
                require(row["delta"] is None,"misleading-direction-"+family)
        count_checked+=1
    return count_checked


def check_policy(id,policy):
    enabled={"disabled":[1,0],"enabled":[1,2],"unknown":[1,1]}
    trust="trust-chain"; jwt="verify-signature"; kdf="iterations"; scrypt="N"; aes="key-source"
    if id=="MIN01":
        return exact(policy,"python-tls",trust,enabled,context="direct-or-uncalled:high",operation="client")
    if id in ("MIN05","MIN06"):
        p=choose(policy,"python-tls")
        require(not p["siteChanges"],"wrapper-claimed-opaque-site-pair")
        return exact(policy,"python-tls",trust,enabled,context="cross-file-invocation:high",operation="client")
    if id=="MIN07":
        p=choose(policy,"python-tls")
        require(p["status"] in ("coverage-changed","insufficient-evidence"),"partial-disappearance-credited")
        require(not p["siteChanges"],"partial-site-pair-created")
        return exact(policy,"python-tls",trust,{"disabled":[1,0],"enabled":[1,1],"unknown":[1,1]},direction=False,operation="client")
    if id=="MIN08":
        v={"disabled":[1,0],"enabled":[0,1],"unknown":[1,1]}
        return sum(exact(policy,f,trust,v,operation="client") for f in ("python-tls","node-tls"))
    if id=="MIN02":
        return exact(policy,"python-jwt",jwt,{"disabled":[1,0],"enabled":[1,2],"unknown":[1,1]},direction=False)
    if id=="MIN09":
        # The unrelated sibling supplies only verify_aud, so its signature
        # flag is omitted, not enabled. Do not project provider defaults.
        return exact(policy,"python-jwt",jwt,{"disabled":[1,0],"enabled":[0,1],"unknown":[1,1],"omitted":[1,1]},direction=None)
    if id=="MIN03":
        return exact(policy,"python-kdf",kdf,{200000:[1,0],300000:[0,1]},direction=False)
    if id=="MIN04":
        k=choose(policy,"python-aes")
        require(not k["siteChanges"],"metadata-aes-site-pair-created")
        return exact(policy,"python-aes",aes,{"literal":[1,0],"unknown":[0,1]},context="configuration",direction=None)
    if id=="MIN10":
        for family in ("python-tls","python-jwt"):
            require(not choose(policy,family)["rows"],"comment-only-positive")
        p=choose(policy,"python-kdf")
        require(all(r["before"]==r["after"] for r in p["rows"]),"comment-only-kdf-effect")
        return 3
    if id=="MIN11":
        # Added lookalike changes scanned scope even when its own calls are
        # not recognized. Show observed bins without claiming direction.
        p=choose(policy,"node-kdf")
        require(p["status"] in ("coverage-changed","insufficient-evidence"),"added-file-scope-overclaim")
        return exact(policy,"node-kdf",scrypt,{16384:[1,0],32768:[0,1]},direction=False)
    if id=="MIN12":
        section=choose(policy,"python-jwt")
        require(section["status"] in ("coverage-changed","insufficient-evidence"),"partial-new-distribution-credited")
        require(not section["siteChanges"],"partial-moved-identity-created")
        return exact(policy,"python-jwt",jwt,{"disabled":[0,1],"enabled":[1,1],"unknown":[1,1]},direction=False)
    if id=="POL-M01":
        return exact(policy,"python-tls",trust,{"disabled":[1,0],"enabled":[1,2]},operation="client")
    if id=="POL-M02":
        p=choose(policy,"python-tls")
        require(not p["siteChanges"],"false-wrapper-correspondence")
        return exact(policy,"python-tls",trust,{"disabled":[1,1],"enabled":[1,1]},operation="client")
    if id=="POL-M03":
        p=choose(policy,"python-jwt")
        require(not p["siteChanges"] and p["status"] in ("coverage-changed","insufficient-evidence"),
                "renamed-site-paired-or-direction-credited")
        return exact(policy,"python-jwt",jwt,{"enabled":[1,1]},direction=False)
    if id=="POL-M04":
        p=choose(policy,"python-tls")
        require(p["status"] in ("coverage-changed","insufficient-evidence") and not p["siteChanges"],"lost-site-reported-as-resolution")
        return exact(policy,"python-tls",trust,{"disabled":[1,0],"enabled":[1,1]},direction=False,operation="client")
    if id=="POL-M05":
        p=choose(policy,"python-jwt")
        changed=[r for r in p["siteChanges"] if r["setting"]=="verify-signature" and
                 r["beforeValue"]=="disabled" and r["afterValue"]=="enabled" and r["count"]==1]
        require(len(changed)==1 and policy["inventory"]["mode"]=="sites","source-bound-positive-site-not-shown")
        return exact(policy,"python-jwt",jwt,{"disabled":[1,0],"enabled":[0,1]})
    if id=="POL-M06":
        p=choose(policy,"python-jwt")
        require(not p["siteChanges"] and policy["inventory"]["mode"]=="aggregate","private-addition-granted-site-identity")
        return exact(policy,"python-jwt",jwt,{"disabled":[1,1]},direction=False)
    raise ValueError("unknown policy mini-app id")


def assert_reverse(a,b):
    require(a["inventory"]["observationDelta"]==-b["inventory"]["observationDelta"],"inventory-reversal")
    for p in a["sections"]:
        q=choose(b,p["family"])
        require(p["beforeCoverage"]==q["afterCoverage"] and p["afterCoverage"]==q["beforeCoverage"],"coverage-reversal")
        key=lambda r:(r["provider"],r["operation"],r["context"],r["setting"],r["value"])
        cohorts={key(r):r for r in q["rows"]}
        require(len(cohorts)==len(p["rows"])==len(q["rows"]),"changed-row-membership-on-reversal")
        for r in p["rows"]:
            s=cohorts[key(r)]
            require(r["before"]==s["after"] and r["after"]==s["before"] and
                    (r["delta"] is None and s["delta"] is None or r["delta"] == -s["delta"]),"policy-reversal")


def cli(root,node,tsx,stage,invoke,decode,app,temp):
    project=temp/"mini"
    paths={}
    scan_info={}
    old_scope=app.get("sourceTls",True)
    for phase in ("before","after"):
        if project.exists():shutil.rmtree(project)
        stage(project,app[phase])
        paths[phase]={}
        for mode in ("inventory","restricted"):
            argv=[node,str(tsx),"scripts/cli.ts",str(project),"--format","json","--python-syntax",sys.executable]
            if old_scope:argv.extend(("--source-tls","--source-tls-project"))
            if mode=="restricted":argv.append("--redact")
            code,out,err,_=invoke(argv,root)
            require(code in (0,2) and not err,"native-scan-process")
            report=decode(out)
            require(code==2*int(report["summary"]["incomplete"]),"native-scan-exit-mismatch")
            destination=temp/f"{phase}-{mode}.json"
            destination.write_bytes(out)
            paths[phase][mode]=destination
            scan_info[f"{phase}-{mode}"]={"findings":report["summary"]["totalFindings"],"complete":code==0}
        if app["id"]=="MIN03":
            argv=[node,str(tsx),"scripts/cli.ts",str(project),"--format","json","--python-syntax",sys.executable]
            code,out,err,_=invoke(argv,root)
            require(code in (0,2) and not err,"native-purpose-cli-failed")
            purpose_report=decode(out)
            scan_info[f"{phase}-purpose"]=dict(purpose_site(purpose_report,phase),
                rejectedControls=purpose_report_controls(purpose_report,phase))
    def compare(a,b):
        code,out,err,_=invoke([node,str(tsx),"scripts/compare-reports.ts",str(a),str(b),"--policy-diff"],root)
        require(code==0 and not err,"policy-compare-process")
        require(not any(c.encode() in out for c in FORBIDDEN),"protected-canary-leak")
        policy=decode(out)
        require(policy["schemaVersion"]=="2.0" and policy["format"]=="quantumsafe-policy-diff","wrong-policy-format")
        return policy
    policy=compare(paths["before"]["inventory"],paths["after"]["inventory"])
    reverse=compare(paths["after"]["inventory"],paths["before"]["inventory"])
    redacted=compare(paths["before"]["restricted"],paths["after"]["restricted"])
    require(redacted["inventory"]["mode"]=="aggregate" and all(not x["rows"] and not x["siteChanges"] for x in redacted["sections"]),
            "restriction-disclosure")
    assert_reverse(policy,reverse)
    n=check_policy(app["id"],policy)
    focus={"trust-chain","verify-signature","verify-exp","iterations","N","key-source"}
    sections=[{**{k:section[k] for k in SUMMARY_FIELDS},
               "headlineFacts":[row for row in section["rows"] if row["setting"] in focus],
               "siteChanges":section["siteChanges"]}
              for section in policy["sections"]]
    return {"project":app["id"],"status":"pass","checkedFacts":n,"scan":scan_info,
            "inventoryMode":policy["inventory"]["mode"],"inventoryDelta":policy["inventory"]["observationDelta"],
            "sections":sections}


def historical(input_dir,native,projects):
    decode=native["decode"]
    found=decode((input_dir/"windows-mini-apps.json").read_bytes())
    require(found["fixtureSha256"]==native["FIXTURE_SHA"] and found["counts"]=={"pass":12},"bad-historical-mini-app-receipt")
    raw=decode((input_dir/"windows-measurement.json").read_bytes())
    require(raw["fixtureSha256"]==native["FIXTURE_SHA"] and raw["pairedUnits"]==60,"bad-historical-measurement")
    purpose=decode((input_dir/"windows-kdf.json").read_bytes())
    require(set(purpose)=={"before","after"} and all(
        [x for x in purpose[phase] if x[0]==4]==[[4,"password-based-derivation",number]]
        for phase,number in (("before",200000),("after",300000))),"wrong-historical-kdf")
    require(set(x["project"] for x in found["rows"])=={p["id"] for p in projects} and len(found["rows"])==12,
            "wrong-historical-project-membership")
    summary=[]
    for row in found["rows"]:
        comp=row["comparisons"]["inventory"]["result"]
        option=dict(project=row["project"],mode=comp["mode"],net=comp["observationDelta"],reasons=comp["reasons"],
                   coverage={side:("partial" if comp[side]["incomplete"] else "complete") for side in ("before","after")},
                   expectedPolicy=HISTORICAL[row["project"]])
        summary.append(option)
    require(all(x["mode"]=="aggregate" for x in summary) and sum(x["net"]==0 for x in summary)==11,
            "unexpected-historical-aggregate-count")
    return {"status":"historical-only","oldWindowsMiniApps":summary,"oldWindowsNativeMeasurement":{k:v["counts"] for k,v in raw["measurements"].items()},
            "oldWindowsPurposeManual":purpose,"addedNativeCredit":0}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--scanner",type=Path,default=HERE.parent)
    p.add_argument("--baseline",type=Path,help="Record the same 120 original site outcomes on exact baseline and candidate")
    p.add_argument("--historical-input",type=Path,help="Optional explicit historical Windows receipts; never native evidence")
    p.add_argument("--only",help="One mini-app ID for a focused native consumer replay")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    root=a.scanner.resolve()
    base=a.baseline.resolve() if a.baseline else None
    if a.output.resolve().is_relative_to(root) or (base and a.output.resolve().is_relative_to(base)):p.error("use fresh output outside source trees")
    # Source-code helper paths are scanner-owned. Fixture inputs are data only.
    native=runpy.run_path(str(root/"scripts/test-implementation-mini-apps.py"))
    old_cli=runpy.run_path(str(root/"scripts/test-implementation-mini-apps-cli.py"))
    projects=native["load"]()
    frozen=(HERE/"fixtures"/NEW_NAME).read_bytes()
    require(hashlib.sha256(frozen).hexdigest()==NEW_SHA,"new-mini-app-fixture-moved")
    new=native["decode"](frozen)["projects"]
    require(len(new)==6 and len({x["id"] for x in new})==6 and all(
            native["safe_name"](name) for app in new for snap in ("before","after") for name in app[snap]),
            "invalid-new-mini-app-membership")
    history=historical(a.historical_input,native,projects) if a.historical_input else None
    raw={k:native["compare"](v,projects) for k,v in (("baseline",base),("candidate",root)) if v is not None}
    rows=[]
    node,tsx,missing=scanner(root)
    for app in projects+new:
        if a.only and app["id"]!=a.only:continue
        if missing:
            rows.append({"project":app["id"],"status":"skipped","missing":missing})
            continue
        with tempfile.TemporaryDirectory(prefix="qs-policy-mini-") as temp:
            try:
                rows.append(cli(root,node,tsx,old_cli["stage"],old_cli["invoke"],native["decode"],app,Path(temp)))
            except (ValueError,OSError,KeyError,TypeError,subprocess.SubprocessError) as error:
                text=str(error)
                rows.append({"project":app["id"],"status":"fail",
                             "reason":text if isinstance(error,ValueError) and re.fullmatch(r"[a-z0-9-]{1,90}",text) else "native-consumer-unusable"})
    require(bool(rows),"empty-mini-app-selection")
    counts=dict(Counter(row["status"] for row in rows))
    code=1 if counts.get("fail") or raw["candidate"]["counts"].get("fail") else 2 if counts.get("skipped") else 0
    measured_purpose={phase:row["scan"][f"{phase}-purpose"] for phase in ("before","after") for row in rows
                      if row["project"]=="MIN03" and row["status"]=="pass"}
    merged=[]
    for record in raw["candidate"]["results"]:
        if record["id"]=="KDF-PURPOSE" and record["snapshot"] in measured_purpose:
            merged.append({**record,"status":"pass","lane":"native-cli-ajv","priorRawStatus":record["status"],
                           "observed":measured_purpose[record["snapshot"]]["purpose"]})
        else:
            merged.append(record)
    combined_count=dict(Counter(x["status"] for x in merged))
    if code==0 and not a.only and combined_count.get("skipped"):code=2
    output={"version":1,"nativeInstalledPolicyMiniApps":rows,"nativeInstalledCounts":counts,"historical":history,
            "pairedOriginalUnits":60,"originalSnapshotOutcomes":120,"rawAnalyzerAndNode":raw,
            "combinedOriginalOutcomes":merged,
            "combinedOriginalCounts":combined_count,
            "onlyObservedByInventoryPurpose":len(measured_purpose),
            "independentlyAssertedComparatorFactSlots":sum(x.get("checkedFacts",0) for x in rows),
            "newFixtureSha256":NEW_SHA,"exit":code}
    with a.output.open("x",encoding="utf8") as f:json.dump(output,f,indent=2,sort_keys=True);f.write("\n")
    print(json.dumps({"nativeInstalled":counts,"original":output["combinedOriginalCounts"],"exit":code},sort_keys=True))
    return code


if __name__=="__main__":raise SystemExit(main())

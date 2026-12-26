"""Run only scanner-owned local gates; no install hooks or repository-wide evaluation."""
import argparse
import json
import os
from pathlib import Path
import shutil
import runpy
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
BASE_PY=("test-python-tls-reliability.py","test-tls-worker-recovery.py",
         "test-python-project-tls.py","test-project-tls-hostile-python.py",
         "test-python-tls-wrapper-challenge.py","test-python-tls-flow.py",
         "test-python-tls-wrappers.py","test-python-aes.py","test-cross-python-aes.py","test-python-evidence-truth.py")
SAFE_PACKAGE_TESTS={
    'test:tls-reliability':(
        'scripts/test-tls-project-admission.ts',
        'scripts/test-tls-worker-transport.ts',
        'scripts/test-tls-admission-report.ts',
        'scripts/test-tls-admission-schema.ts',
        'scripts/test-javascript-tls-authority.ts',
        'scripts/test-javascript-tls-releasegate.ts',
    ),
    'test:tls-project':(
        'scripts/test-tls-project-graph.ts',
        'scripts/test-private-tls-pair.ts',
        'scripts/test-project-tls-report.ts',
        'scripts/test-project-tls-schema.ts',
        'scripts/test-project-tls-browser.ts',
        'scripts/test-javascript-project-tls.ts',
        'scripts/test-project-tls-pipeline.ts',
    ),
    'test:tls-source':(
        'scripts/test-source-tls-report.ts',
        'scripts/test-private-flow.ts',
        'scripts/test-private-site-lookup.ts',
        'scripts/test-private-review-identities.ts',
        'scripts/test-javascript-tls.ts',
        'scripts/test-source-tls-pipeline.ts',
    ),
    'test:tls-wrappers':(
        'scripts/test-tls-wrapper-report.ts',
        'scripts/test-tls-wrapper-schema.ts',
        'scripts/test-javascript-tls-wrappers.ts',
        'scripts/test-tls-wrapper-pipeline.ts',
    ),
    'test:aes:pipeline':(
        'scripts/test-cross-js-aes.ts',
        'scripts/test-aes-pipeline-cli.ts',
        'scripts/test-aes-pipeline-web.ts',
    ),
    'schemas:check':(
        'scripts/check-report-schemas.ts',
    ),
}
PACKAGES=tuple(SAFE_PACKAGE_TESTS)
POLICY_NODE_FAST=("test-policy-diff.ts","test-policy-diff-tls.ts","test-policy-diff-provider-facts.ts")
NODE_DEV=("test-report-comparison.ts",*POLICY_NODE_FAST,"test-policy-diff-tls-worker.ts","test-api-coverage.ts","test-implementation-paired-node.ts","test-implementation-coordinates.ts","test-evidence-reader.ts","test-javascript-flow.ts",
          "test-kdf.ts","test-kdf-constants.ts","test-kdf-dictionary-constants.ts",
          "test-kdf-factories.ts","test-kdf-modules.ts","test-kdf-options-functions.ts",
          "test-kdf-parameters.ts","test-kdf-spreads.ts","test-coverage-kdf-consumer.ts","test-python-providers.ts",
          "test-cross-aes-disclosure.ts","test-cross-report-schema.ts","test-web-report.ts",
          "test-web-coverage-schema.ts","test-web-scan-coverage.ts")
WORKER="src/lib/python-tls-flow.py"

def ts_commands():
    package=json.loads((ROOT/"package.json").read_text(encoding="utf-8"))
    for name,files in SAFE_PACKAGE_TESTS.items():
        if package["scripts"].get(name)!=" && ".join("tsx "+script for script in files):
            raise ValueError("unexpected script command in "+name)
    return SAFE_PACKAGE_TESTS


def current_protocol(raw, receipt):
    """Resolve only the known v0 expectation against a complete v1 run."""
    if raw["state"]!="historical-disagreement":
        return
    expected={"id":"RWT11","expected":"partial","coverage":"rejected","status":"fail"}
    checks=receipt["conformance"]
    if (raw.get("historicalDisagreement")!=expected or raw.get("exit")!=1
            or receipt.get("knownHistoricalDisagreement") is not True
            or len(checks)!=11 or {r["id"] for r in checks}!={f"RVC{i:02}" for i in range(1,12)}
            or any(r["status"]!="pass" for r in checks)
            or not any(r["id"]=="RVC02" and r["expected"]=="v1 rejects historical RWT11 non-string beside valid source" for r in checks)):
        raise ValueError("incomplete v1 migration evidence")
    raw.update(state="pass",historicalState=raw["state"],protocolDecision="RVC02",
               reason="Current partitions and v1 rejection verified. Legacy child exit and expectation preserved.")


def current_pair(child, records):
    original=child["challengeCases"]
    if child["exit"]!=0 or not child["counts"].get("skip"):
        return
    before={r["id"]:r["status"] for r in original}
    if (len(records)!=len(original) or len(before)!=len(original)
            or before!={r["id"]:r["original"] for r in records}
            or any(r["original"]=="skip" and r["fidelity"].endswith("-original") for r in records)):
        raise ValueError("incomplete pair crosswalk")
    from collections import Counter
    counts=dict(Counter(r["status"] for r in records))
    child.update(originalCounts=child["counts"],originalCases=original,
                 challengeCases=records,counts=counts,
                 state="fail" if counts.get("fail") else "pass" if counts=={"pass":101} else "skipped",
                 reason="Current challenge includes validated supplemental, installed and browser receipts.")


def main():
    # Windows isolated Python ignores PYTHONUTF8 on redirected build logs.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--require-installed-stack",action="store_true",help="Exit 2 if a requested native gate is unavailable; add --scoped-build to require lint, typecheck and build")
    p.add_argument("--scoped-build",action="store_true",
        help="Also lint, typecheck and build, only in a disposable development-only source tree with dependencies already installed")
    p.add_argument("--fast",action="store_true",help="Run focused verifier and v1 checks without full regression suites")
    p.add_argument("--json",type=Path,help="Write a structured execution record outside the scanner input")
    args=p.parse_args()
    if sys.version_info<(3,11): p.error("Python 3.11 or later is required")
    if args.fast and (args.require_installed_stack or args.scoped_build):p.error("--fast does not request installed or build verification")
    py=[sys.executable,"-I","-S","-B"]
    node=shutil.which("node")
    tsx=ROOT/"node_modules/tsx/dist/cli.mjs"
    env={**os.environ,"QS_TEST_PYTHON":sys.executable,"NEXT_TELEMETRY_DISABLED":"1"}
    results=[]
    workflow_ledger=None
    roots_verify=runpy.run_path(str(ROOT/"scripts/projectroots-receipts.py"))
    field_verify=runpy.run_path(str(ROOT/"scripts/field-receipts.py"))
    closure_verify=runpy.run_path(str(ROOT/"scripts/closure-receipts.py"))
    def skip(name, reason, planned=None):
        print("SKIP",name,reason,flush=True)
        results.append({"id":name,"state":"skipped","exit":None,"reason":reason,"argv":planned})
    def run(name, argv, *, extra_env=None, output_required=False, browser_receipt=False, browser_ids=None, pair_mini=False, timeout=360, pq_kind=None, stdin_data=None, capture_path=None, roots_kind=None, field_kind=None, closure_kind=None):
        print("RUN ",name,flush=True)
        try:
            child=subprocess.run(argv,cwd=ROOT,env=env if extra_env is None else {**env,**extra_env},timeout=timeout,input=stdin_data,capture_output=True,text=True,encoding="utf-8",errors="replace")
            print(child.stdout,end=""); print(child.stderr,end="",file=sys.stderr)
            empty=output_required and not child.stdout.strip()
            row={"id":name,"state":"pass" if child.returncode==0 and not empty else "fail","exit":child.returncode,"argv":argv}
            if empty:row["reason"]="Mandatory child did not produce verification evidence."
            if browser_receipt:
                try:
                    receipt=json.loads(child.stdout)
                    expected=browser_ids or {"browser-file-local","browser-restricted","browser-320","browser-zoom","browser-keyboard","browser-reset","browser-parity"}
                    records=receipt["results"]
                    if (type(records) is not list or len(records)!=len(expected) or
                        {r["id"] for r in records}!=expected or
                        not all(r["status"] in {"pass","fail","skip"} for r in records)):
                        raise ValueError("browser case membership")
                    states={r["status"] for r in records}
                    expected_exit=1 if "fail" in states else 2 if "skip" in states else 0
                    if child.returncode!=expected_exit or (any(r["status"]=="pass" for r in records) and
                        not isinstance(receipt.get("browser"),str)):
                        raise ValueError("browser exit or runtime contradiction")
                    row["browserCases"]=records
                    row["state"]={0:"pass",1:"fail",2:"skipped"}[expected_exit]
                    if expected_exit==2: row["reason"]="Local browser capability or required browser check unavailable."
                except (ValueError,KeyError,TypeError):
                    row.update(state="fail",reason="Missing or contradictory browser receipt.")
            if pair_mini:
                try:
                    receipt=json.loads(child.stdout)
                    records=receipt["results"]
                    expected={f"MIN{i:02}" for i in range(1,13)}|{f"POL-M{i:02}" for i in range(1,7)}
                    if (receipt["fidelity"]!="installed workflow" or len(records)!=18 or
                        {r["project"] for r in records}!=expected or
                        receipt["projectCounts"]!={"pass":18,"fail":0,"skip":0} or
                        receipt["reports"]!=54 or child.returncode!=0 or
                        any(r["status"]!="pass" or {v["phase"] for v in r["reports"]}!={"forward","reverse","restricted"} or
                            len(r["reports"])!=3 for r in records)):
                        raise ValueError("incomplete workflow receipt")
                    row["projectCounts"]=receipt["projectCounts"]
                    row["reports"]=receipt["reports"]
                except (ValueError,TypeError,KeyError):
                    row.update(state="fail",reason="Installed mini-app workflow receipt missing or contradictory.")
            if pq_kind:
                try:
                    from collections import Counter
                    if not 0<len(child.stdout.encode("utf8"))<4*1024*1024:raise ValueError("PQ receipt size")
                    receipt=json.loads(child.stdout)
                    plan_path=ROOT/"scripts/pq-challenge-plan.json"
                    import hashlib
                    plan= json.loads(plan_path.read_text(encoding="utf8"))
                    by_id=[x["id"] for x in plan["decision_units"]]
                    if pq_kind=="node":
                        rows=receipt["details"];statuses=[r["state"] for r in rows]
                        if len(rows)!=32 or len({r["id"] for r in rows})!=32 or any(s not in {"pass","fail","skip-missing-parser"} for s in statuses):raise ValueError("Node cases")
                        counts={"pass":statuses.count("pass"),"fail":statuses.count("fail"),"skip":statuses.count("skip-missing-parser")}
                        if any(receipt[k]!=v for k,v in counts.items()):raise ValueError("Node counts")
                        code=1 if counts["fail"] else 2 if counts["skip"] else 0
                        if child.returncode!=code:raise ValueError("Node exit")
                        row["extensionCounts"]=roots_verify["extensions"](receipt,counts)
                    elif pq_kind=="independent-worker":
                        rows=receipt["results"];statuses=[r["state"] for r in rows]
                        if receipt["planSha256"]!=hashlib.sha256(plan_path.read_bytes()).hexdigest() or len(rows)!=64 or {r["id"] for r in rows}!=set(by_id[:64]):raise ValueError("worker plan")
                        counts=dict(Counter(statuses))
                        if receipt["counts"]!=counts or not set(counts)<={"pass","skip","fail","disputed"}:raise ValueError("worker counts")
                        minis=receipt["miniProjects"];mini_counts=dict(Counter(m["state"] for m in minis))
                        if len(minis)!=12 or {m["id"] for m in minis}!={m["id"] for m in plan["mini_projects"]} or receipt["miniCounts"]!=mini_counts:raise ValueError("mini counts")
                        code=1 if counts.get("fail") or mini_counts.get("fail") else 2 if counts.get("skip") or counts.get("disputed") or mini_counts.get("skip") or mini_counts.get("disputed") else 0
                        if child.returncode!=code:raise ValueError("worker exit")
                        row["miniCounts"]=mini_counts
                    elif pq_kind=="independent-report":
                        rows=receipt;statuses=[r["state"] for r in rows]
                        expected={x for x in by_id if x.startswith(("PQC-S-","PQC-D-"))}|{"PQC-W-03","PQC-W-04"}
                        if len(rows)!=26 or {r["id"] for r in rows}!=expected or any(s not in {"pass","fail"} for s in statuses):raise ValueError("report plan")
                        counts=dict(Counter(statuses));code=1 if counts.get("fail") else 0
                        if child.returncode not in (0,code):raise ValueError("report exit")
                    elif pq_kind=="independent-cli":
                        mini=receipt["miniProjects"];controls=receipt["controls"]
                        if len(mini)!=12 or {m["id"] for m in mini}!={x["id"] for x in plan["mini_projects"]} or len(controls)!=6 or {v.get("id",v.get("control")) for v in controls}!={"PQC-W-01","PQC-W-08","restricted-local-text-canary","invalid-stdin","output-collision","worksheet-explain-compare"}:raise ValueError("CLI controls")
                        # The original byte-equality control is retained as a
                        # failed historical observation; Closure deliberately
                        # changes the general CLI. No other control may fail.
                        bad=[x for x in controls if x.get("pass") is not True]
                        if bad:
                            current=hashlib.sha256((ROOT/"scripts/cli.ts").read_bytes()).hexdigest()
                            if (len(bad)!=1 or bad[0].get("id")!="PQC-W-01" or bad[0].get("pass") is not False or
                                bad[0].get("actual")!={"newHelpExit":0,"legacyEntrypointBytesEqual":False} or
                                current!="849745728783e6e5a9bd2fd256e42c3aa0017c65c904e924a0fb41e50aca6913"):
                                raise ValueError("CLI controls")
                            row["historicalControls"]=[{"id":"PQC-W-01","state":"historical-disagreement","originalPass":False,
                                "expectedLegacyEntrypointSha256":"99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67",
                                "actualLegacyEntrypointSha256":current,"oldActual":bad[0]["actual"],"replacementGate":"closure-entrypoint"}]
                        states=[x["status"] for x in mini]
                        counts=dict(Counter(states));code=1 if counts.get("fail") else 2 if counts.get("skip") or counts.get("disputed") else 0
                        if child.returncode not in (0,code):raise ValueError("CLI exit")
                    else: # closed schema receipt
                        rows=receipt["results"];statuses=[r["status"] for r in rows]
                        if len(rows)!=9 or len({r["id"] for r in rows})!=9 or not set(statuses)<={"pass","fail","skip"}:raise ValueError("schema membership")
                        counts=dict(Counter(statuses));code=1 if counts.get("fail") else 2 if counts.get("skip") else 0
                        if child.returncode!=code:raise ValueError("schema exit")
                    row.update(state={0:"pass",1:"fail",2:"skipped"}[code],pqCounts=counts)
                    if code==2:row["reason"]="One or more PQ cases unavailable or disputed; no detection credit."
                    if capture_path is not None:Path(capture_path).write_text(child.stdout,encoding="utf8")
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    row.update(state="fail",reason="Missing or contradictory PQ receipt.")
            if roots_kind:
                try:
                    details,code=roots_verify["validate"](roots_kind,child.stdout,child.returncode)
                    row.update(state={0:"pass",1:"fail",2:"skipped"}[code],**details)
                    if code==2:row["reason"]="Required project-root control unavailable or disputed; no detection credit."
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    row.update(state="fail",reason="Missing or contradictory project roots receipt.")
            if field_kind:
                try:
                    details,code=field_verify["validate"](field_kind,child.stdout,child.returncode)
                    row.update(state={0:"pass",1:"fail",2:"skipped"}[code],**details)
                    if code==2:row["reason"]="Required FieldAccuracy control unavailable or disputed; no native detection credit."
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    row.update(state="fail",reason="Missing or contradictory FieldAccuracy receipt.")
            if closure_kind:
                try:
                    details,code=closure_verify["validate"](closure_kind,child.stdout,child.returncode)
                    row.update(state={0:"pass",1:"fail",2:"skipped"}[code],**details)
                    if code==2:row["reason"]="Required Closure parser or consumer unavailable; no installed semantic credit."
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    row.update(state="fail",reason="Missing or contradictory Closure receipt.")
            results.append(row)
            return bool(child.stdout.strip())
        except (OSError,subprocess.TimeoutExpired) as error:
            print("ERROR",name,type(error).__name__,flush=True)
            results.append({"id":name,"state":"fail","exit":None,"reason":type(error).__name__,"argv":argv})
            return False
    run("coverage-identity-controls",py+["scripts/test-coverage-identity.py"])
    run("coverage-mixed-transport-controls",py+["scripts/test-mixed-coverage-transport.py"])
    run("strict-evidence-verifier",py+["scripts/test-releasegate-verification.py"])
    run("strict-site-matcher",py+["scripts/test-releasegate-matcher.py"])
    run("evaluator-negative-controls",py+["scripts/test-releasegate-evaluator.py"])
    run("registry-negative-controls",py+["scripts/test-scenario-registry.py"])
    run("implementation-paired-python",py+["scripts/test-implementation-paired-python.py"])
    with tempfile.TemporaryDirectory(prefix="qs-implementation-jwt-") as path:
        harness=py+["scripts/test-coverage-independent-python.py","src/lib/python-flow.py"]
        run("original-jwt-challenge",harness+[str(Path(path)/"original.json")])
        run("independent-jwt-challenge",harness+[str(Path(path)/"second.json"),"--fixture",
            "scripts/fixtures/implementation-independent-python.json"])
        run("focused-jwt-boundaries",harness+[str(Path(path)/"focused.json"),"--fixture",
            "scripts/fixtures/implementation-python-jwt.json"])
        run("policy-named-jwt",harness+[str(Path(path)/"policy-named.json"),"--fixture",
            "scripts/fixtures/policy-diff-python-jwt-named.json"],output_required=True)

    for script in (() if args.fast else BASE_PY):
        extra=[WORKER] if script in {"test-tls-worker-recovery.py","test-project-tls-hostile-python.py"} else (
            [WORKER,"candidate"] if script=="test-python-tls-wrapper-challenge.py" else [])
        run(script,py+["scripts/"+script]+extra)
    # The conformance command preserves the historical RWT11 disagreement
    # and its real exit code as evidence, not an aggregate green legacy run.
    protocol={}
    with tempfile.TemporaryDirectory(prefix="qs-protocol-") as tmp:
        evidence=Path(tmp)/"v1.json"
        run("v1-conformance",py+["scripts/test-tls-v1-conformance.py","--output",str(evidence)])
        if results[-1]["state"]=="pass":
            protocol=json.loads(evidence.read_bytes())
    if not args.fast:
        with tempfile.TemporaryDirectory(prefix="qs-release-gates-") as scratch:
            registry_dir=Path(scratch)/"registry"
            has_registry_summary=run("development-registry",py+["scripts/run-development-evidence.py","--output-dir",str(registry_dir)])
            measurement=results[-1]
            try:
                verifier=runpy.run_path(str(ROOT/"scripts"/"releasegate-verification.py"))
                cases_file=registry_dir/"results.json"
                if cases_file.stat().st_size>4*1024*1024:raise ValueError("registry too large")
                current=json.loads(cases_file.read_text(encoding="utf-8"))
                measurement.update(verifier["validate_coverage_registry"](
                    ROOT,current,measurement["exit"],has_registry_summary))
                print(measurement["state"].upper(),measurement["reason"],flush=True)
            except (ValueError,OSError,TypeError,KeyError,AttributeError,RecursionError):
                measurement.update(state="fail",reason="Missing or contradictory development registry evidence.")
            output=Path(scratch)/"development.json"
            has_stdout=run("combined-development",py+["scripts/evaluate-releasegate.py","--output",str(output)])
            raw=results[-1]
            try:
                verifier=runpy.run_path(str(ROOT/"scripts"/"releasegate-verification.py"))
                fixture_hashes,units=verifier["expectations"](ROOT)
                # Keep the child isolated and bound the JSON loaded from its private output.
                if output.stat().st_size>4*1024*1024:raise ValueError("evaluator report too large")
                bundle=json.loads(output.read_text(encoding="utf-8"))
                raw.update(verifier["validate_combined"](bundle,raw["exit"],identities=fixture_hashes,
                    units=units,python_version=sys.version.split()[0],stdout_present=has_stdout))
                if protocol:current_protocol(raw,protocol)
                print(raw["state"].upper(),raw["reason"],flush=True)
            except (ValueError,OSError):
                raw.update(state="fail",reason="Missing, malformed, stale or unusable combined evidence.")
                print("FAIL combined-development:",raw["reason"],flush=True)
    missing=[module for module in ("typescript","tsx","ajv","next") if not (ROOT/"node_modules"/module/"package.json").is_file()]
    if args.fast:
        if node and tsx.is_file() and (ROOT/"node_modules/typescript/package.json").is_file():
            run("focused-report-comparison",[node,str(tsx),"scripts/test-report-comparison.ts"],output_required=True)
            for script in POLICY_NODE_FAST:
                run(script,[node,str(tsx),"scripts/"+script],output_required=True)
        else:
            skip("focused-report-comparison","local tsx/TypeScript required")
            for script in POLICY_NODE_FAST:
                skip(script,"local tsx/TypeScript required")
        skip("installed-regressions","not requested by --fast")
    elif not node or not tsx.is_file() or missing:
        for name in (*PACKAGES,*NODE_DEV,"admission-cli","releasegate-cli","evidence-consumers","implementation-demo","comparison-cli","comparison-schema","implementation-mini-app-consumers","policy-diff-schema","policy-diff-cli","policy-schema-actual","policy-native-mini-apps","policy-demo","policy-challenge","policy-input-boundary"):
            skip(name,"local installed stack required; missing: "+", ".join(([ "node" ] if not node else [])+missing))
    else:
        for name,files in ts_commands().items():
            for script in files:
                if script=="scripts/test-javascript-tls-wrappers.ts":
                    # Avoid a second process and inherited pipes in the tsx CLI.
                    # Never accept a silent exit or retry a broken assertion.
                    run(name+":"+script,[node,"--import","tsx",script],
                        extra_env={"TSX_DISABLE_CACHE":"1"},output_required=True)
                else:
                    run(name+":"+script,[node,str(tsx),script])
        for script in NODE_DEV:
            run(script,[node,str(tsx),"scripts/"+script])
        run("comparison-schema",[node,str(tsx),"scripts/generate-comparison-schema.ts","--check"])
        run("policy-diff-schema",[node,str(tsx),"scripts/generate-policy-diff-schema.ts","--check"])
        run("policy-diff-cli",py+["scripts/test-policy-diff-cli.py","--runner",json.dumps([node,str(tsx)])],output_required=True)
        run("comparison-cli",py+["scripts/test-report-comparison-cli.py","--runner",json.dumps([node,str(tsx)])])
        for script in ("test-tls-admission-cli.py","test-releasegate-cli.py"):
            run(script,py+["scripts/"+script,"--cli-command",json.dumps([node,str(tsx),"scripts/cli.ts"])])
        run("test-evidence-consumers.py",py+["scripts/test-evidence-consumers.py","--runner",json.dumps([node,str(tsx)])])
        with tempfile.TemporaryDirectory(prefix="qs-implementation-demo-") as path:
            run("implementation-demo",py+["scripts/demo-implementation.py","--output-dir",str(Path(path)/"results")])
            run("implementation-mini-app-consumers",py+["scripts/test-implementation-mini-apps-cli.py",
                "--output",str(Path(path)/"mini-apps.json")])
            policy_path=Path(path)/"policy-mini.json"
            run("policy-native-mini-apps",py+["scripts/test-policydiff-mini-apps.py","--output",str(policy_path)],output_required=True,timeout=900)
            measured=results[-1]
            try:
                from collections import Counter
                if policy_path.stat().st_size>2*1024*1024:raise ValueError("oversized evidence")
                result=json.loads(policy_path.read_bytes().decode("utf-8","strict"))
                cases=result["nativeInstalledPolicyMiniApps"]
                ids={x["id"] for filename in ("implementation-mini-apps.json","policy-diff-mini-apps.json")
                     for x in json.loads((ROOT/"scripts/fixtures"/filename).read_text(encoding="utf-8"))["projects"]}
                counts=dict(Counter(row["status"] for row in cases))
                if (len(cases)!=18 or {case["project"] for case in cases}!=ids or
                    result["version"]!=1 or result["exit"]!=measured["exit"] or counts!=result["nativeInstalledCounts"] or
                    counts!={"pass":18} or measured["state"]!="pass"):
                    raise ValueError("incomplete native policy evidence")
                measured["counts"]=counts
            except (ValueError,TypeError,KeyError,OSError):
                measured.update(state="fail",reason="Native policy mini-app evidence missing, skipped or contradictory.")
            demo=Path(path)/"policy-demo"
            run("policy-demo",py+["scripts/demo-policy-diff.py","--output-dir",str(demo)],output_required=True)
            run("policy-schema-actual",[node,str(tsx),"scripts/test-policy-diff-schema.ts",str(demo/"detailed.json")],output_required=True)
            challenge_path=Path(path)/"policy-challenge.json"
            boundary_path=Path(path)/"policy-boundary.json"
            run("policy-input-boundary",py+["scripts/test-policy-input-boundary.py","--runner",json.dumps([node,str(tsx)]),
                 "--fidelity","installed-native","--policy-diff","--output",str(boundary_path)],output_required=True)
            run("policy-challenge",[node,str(tsx),"scripts/test-policy-challenge.mjs"],
                extra_env={"QS_POLICY_CHALLENGE_OUTPUT":str(challenge_path)},output_required=True)
            try:
                for item in (challenge_path,boundary_path):
                    if not 0<item.stat().st_size<2*1024*1024:raise ValueError("oversized or empty policy receipt")
                closed=runpy.run_path(str(ROOT/"scripts/scenario-registry.py"))["read"]
                version=subprocess.run([node,"--version"],capture_output=True,check=True,timeout=10).stdout.decode("ascii").strip()
                validator=runpy.run_path(str(ROOT/"scripts/releasegate-verification.py"))
                results[-1]["counts"]=validator["validate_policy_challenge"](
                    ROOT,closed(challenge_path),child_exit=results[-1]["exit"],node_version=version,
                    input_boundary=closed(boundary_path))
            except (ValueError,OSError,TypeError,KeyError,AttributeError,subprocess.SubprocessError):
                results[-1].update(state="fail",reason="Structured policy challenge or installed input receipt unavailable or invalid.")

    # Review Desk: independent from the scanner/registry denominator. Native Node
    # stripping tests are not installed TypeScript, Ajv, or interactive browser tests.
    desk_scripts=("test-review-desk-reader.ts","test-review-desk-session.ts","test-review-desk-challenge.ts","test-review-desk-challenge-supplement.ts","test-review-desk-site-budget.ts")
    desk_supported=False
    if node:
        try:
            probe=subprocess.run([node,"--input-type=module","-e",
                "import {registerHooks,stripTypeScriptTypes} from 'node:module'; if(typeof registerHooks!=='function'||typeof stripTypeScriptTypes!=='function')process.exit(1)"],
                capture_output=True,timeout=10)
            desk_supported=probe.returncode==0
        except (OSError,subprocess.TimeoutExpired):
            desk_supported=False
    if desk_supported:
        for script in desk_scripts:
            run("desk-native-"+script,[node,"--import","./scripts/review-desk-register.mjs","scripts/"+script],output_required=True)
        run("desk-examples",[node,"--import","./scripts/review-desk-register.mjs","scripts/test-review-desk-examples.mjs"],output_required=True)
        run("desk-build-controls",[node,"scripts/test-review-desk-build.mjs"],output_required=True)
        run("desk-ui-dom-adapter",[node,"scripts/test-review-desk-ui-adapter.mjs"],output_required=True)
        with tempfile.TemporaryDirectory(prefix="qs-local-desk-") as path:
            preview=str(Path(path)/"Review Desk Ω.html")
            run("desk-build",[node,"scripts/build-review-desk.mjs",preview],output_required=True)
            if results[-1]["state"]=="pass":
                run("desk-static-structure",py+["scripts/test-review-desk-static.py",preview],output_required=True)
            else:
                skip("desk-static-structure","build failed; no artifact to inspect")
        if not args.fast:
            run("desk-browser",[node,"scripts/test-review-desk-browser.mjs"],output_required=True,browser_receipt=True)
        else:
            skip("desk-browser","not requested by --fast")
    else:
        for name in ("desk-native-test-review-desk-reader.ts","desk-native-test-review-desk-session.ts",
                     "desk-native-test-review-desk-challenge.ts","desk-native-test-review-desk-challenge-supplement.ts","desk-native-test-review-desk-site-budget.ts","desk-examples","desk-build-controls","desk-ui-dom-adapter","desk-build","desk-static-structure","desk-browser"):
            skip(name,"local Node with type stripping and registerHooks required")
    if not args.fast:
        if node and tsx.is_file() and not missing:
            for script in desk_scripts:
                run("desk-installed-"+script,[node,str(tsx),"scripts/"+script],output_required=True)
            run("desk-ajv",[node,str(tsx),"scripts/test-review-desk-ajv.ts"],output_required=True)
        else:
            for script in desk_scripts:skip("desk-installed-"+script,"installed stack required")
            skip("desk-ajv","installed Ajv/tsx/TypeScript required")

    # ReviewPair controls do not increase the frozen behavior registry.
    pair_scripts=("test-review-pair-fs.ts","test-review-pair-contract.ts","test-review-pair-cli.ts","test-review-pair-challenge.ts","test-review-pair-concurrency.ts")
    if desk_supported:
        for script in pair_scripts:
            if script=="test-review-pair-challenge.ts" and not args.fast:continue
            run("pair-native-"+script,[node,"--import","./scripts/review-desk-register.mjs","scripts/"+script],output_required=True)
    else:
        for script in pair_scripts:skip("pair-native-"+script,"local Node type stripping and scoped resolver required")
    if not args.fast:
        if desk_supported and not missing and tsx.is_file():
            run("pair-installed-contract",[node,str(tsx),"scripts/test-review-pair-contract.ts","--installed"],output_required=True)
            run("pair-installed-demo",[node,"--import","./scripts/review-desk-register.mjs","scripts/test-review-pair-demo.ts",sys.executable],output_required=True,timeout=1200)
            for script in ("test-review-pair-fs.ts","test-review-pair-cli.ts","test-review-pair-challenge.ts","test-review-pair-concurrency.ts"):
                run("pair-installed-"+script,[node,str(tsx),"scripts/"+script],output_required=True)
        else:
            for script in ("contract","demo","test-review-pair-fs.ts","test-review-pair-cli.ts","test-review-pair-challenge.ts","test-review-pair-concurrency.ts"):
                skip("pair-installed-"+script,"local installed stack required")

    # New explanation controls do not add scanner-behavior registry credit.
    run("explain-reviewer-controls",py+["scripts/test-review-explain.py"],output_required=True)
    run("explain-ledger-controls",py+["scripts/test-explain-ledger.py"],output_required=True)
    explain_tests=("test-explanation-core.ts","test-explanation-challenge.ts","test-explain-cli.ts")
    if desk_supported:
        for script in explain_tests:
            run("explain-native-"+script,[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs","scripts/"+script],output_required=True)
    else:
        for script in explain_tests:skip("explain-native-"+script,"local Node type stripping and scoped resolver required")
    if not args.fast:
        if desk_supported and not missing and tsx.is_file():
            run("explain-installed-ajv",[node,str(tsx),"scripts/test-explanation-ajv.ts","--historical",str(ROOT/"tests/explanation/windows-historical-example-v2.json")],output_required=True)
            run("explain-installed-regex",[node,str(tsx),"scripts/test-explain-capability.ts"],output_required=True)
        else:
            skip("explain-installed-ajv","installed Ajv/tsx/TypeScript required")
            skip("explain-installed-regex","installed TypeScript runner unavailable")
        if desk_supported:
            with tempfile.TemporaryDirectory(prefix="qs-explain-ledger-") as scratch:
                output=Path(scratch)/"ledger.json"
                run("explain-ledger",py+["scripts/explain-ledger.py","--output",str(output)],output_required=True,timeout=3600)
                row=results[-1]
                mapped={"original":"pair-native-test-review-pair-challenge.ts","installed":"pair-installed-mini-apps","browser":"pair-generated-browser","supplement":"explain-supplement"}
                try:
                    if not 0<output.stat().st_size<4*1024*1024:raise ValueError("ledger size")
                    engine=runpy.run_path(str(ROOT/"scripts/explain-ledger.py"))
                    payload=engine["load"](output.read_bytes())
                    candidate=engine["identity"](ROOT)
                    version=subprocess.run([node,"--version"],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
                    checked=engine["combine"](payload["receipts"],candidate,payload["run"],version,ROOT)
                    if checked!=payload or candidate!=payload["candidate"]:raise ValueError("ledger stale")
                    workflow_ledger=checked
                    expected_exit=1 if payload["counts"].get("fail") else 2 if payload["counts"].get("skip") else 0
                    if row["exit"]!=expected_exit:raise ValueError("ledger exit mismatch")
                    row.update(state={0:"pass",1:"fail",2:"skipped"}[expected_exit],nestedCounts=payload["counts"],candidate=payload["candidate"],
                        challengeCases=[{"id":x["id"],"status":x["status"],"fidelity":x["fidelity"]} for x in payload["records"]],
                        reason="Current workflow ledger has unavailable cases." if expected_exit==2 else "Current workflow ledger independently reconciled.")
                    for lane,name in mapped.items():
                        lane_receipt=payload["receipts"][lane];code=lane_receipt["exit"];receipt=lane_receipt["receipt"]
                        child={"id":name,"state":{0:"pass",1:"fail",2:"skipped"}[code],"exit":code,"sharedExecution":"explain-ledger","candidate":candidate}
                        if lane=="original":
                            child["challengeCases"]=receipt["results"];child["counts"]=receipt["counts"]
                            current_pair(child,checked["records"])
                        elif lane=="installed":child["projectCounts"]=receipt["projectCounts"];child["reports"]=receipt["reports"]
                        elif lane=="browser":child["browserCases"]=receipt["results"]
                        else:child["challengeCases"]=receipt["results"]
                        results.append(child)
                except (ValueError,KeyError,TypeError,OSError,AttributeError,subprocess.SubprocessError):
                    row.update(state="fail",reason="Missing, inconsistent or stale current workflow ledger.")
                    for name in mapped.values():results.append({"id":name,"state":"fail","exit":None,"reason":"No admissible linked child receipt."})
        else:
            skip("explain-ledger","local Node runtime unavailable")
            skip("pair-installed-mini-apps","local Node runtime unavailable")
            skip("pair-generated-browser","local Node runtime unavailable")
            skip("explain-supplement","local Node runtime unavailable")
    else:
        skip("explain-ledger","not requested by --fast")

    run("pq-python-worker",py+["scripts/test-python-pq-inventory.py"],output_required=True)
    run("pq-reviewer-controls",py+["scripts/test-review-explain.py"],output_required=True)
    if desk_supported:
        prefix=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs"]
        run("pq-node-parser",prefix+["scripts/test-pq-node.ts"],output_required=True,pq_kind="node")
        run("pq-report-controls",prefix+["scripts/test-pq-inventory-report.ts"],output_required=True)
        run("pq-cli-controls",prefix+["scripts/test-pq-inventory-cli.ts",sys.executable],output_required=True)
        run("pq-score-controls",[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/pq-test-register.mjs","scripts/test-pq-score.ts"],output_required=True)
        run("pq-viewer-static",[node,"scripts/test-pq-inventory-viewer.mjs"],output_required=True)
        if not args.fast:
            with tempfile.TemporaryDirectory(prefix="qs-pq-independent-") as scratch:
                output=Path(scratch)/"worker.json"
                run("pq-independent-worker",py+["scripts/test-pq-independent.py"],output_required=True,pq_kind="independent-worker",capture_path=output,timeout=900)
                if output.is_file():
                    run("pq-independent-report",prefix+["scripts/test-pq-independent-report.mjs"],output_required=True,pq_kind="independent-report",stdin_data=output.read_text(encoding="utf8"))
                else:skip("pq-independent-report","No admissible worker receipt")
            run("pq-independent-cli",py+["scripts/test-pq-independent-cli.py"],output_required=True,pq_kind="independent-cli",timeout=900)
            run("pq-viewer-browser",[node,"scripts/test-pq-inventory-browser.mjs"],output_required=True,browser_receipt=True,browser_ids={"file-import","global-coverage-filter","restricted-invalid-cancel-overlap","restricted-download","offline-privacy","keyboard-clear","viewport-320","measured-200-percent-zoom"},timeout=600)
            run("pq-installed-schema",prefix+["scripts/test-pq-inventory-schema.ts"],output_required=True,pq_kind="schema")
            if not missing and tsx.is_file():
                run("pq-installed-score-web",[node,str(tsx),"scripts/test-scoring.ts"],output_required=True)
            else:skip("pq-installed-score-web","installed Next/TypeScript/tsx/Ajv required")
        else:
            for name in ("pq-independent-worker","pq-independent-report","pq-independent-cli","pq-viewer-browser","pq-installed-schema","pq-installed-score-web"):skip(name,"not requested by --fast")
    else:
        for name in ("pq-node-parser","pq-report-controls","pq-cli-controls","pq-score-controls","pq-viewer-static","pq-independent-worker","pq-independent-report","pq-independent-cli","pq-viewer-browser","pq-installed-schema","pq-installed-score-web"):skip(name,"local Node loader required")

    # The reviewer controls above already include the new intake profile. One
    # execution feeds both gates, but this alias never counts as fresh work.
    prior_review=next(row for row in results if row["id"]=="pq-reviewer-controls")
    results.append({"id":"roots-reviewer","state":prior_review["state"],"exit":prior_review["exit"],"sharedExecution":"pq-reviewer-controls"})
    run("roots-receipt-controls",py+["scripts/test-projectroots-receipts.py"],output_required=True,roots_kind="receipt")
    run("roots-python",py+["scripts/test-python-pq-roots.py"],roots_kind="python",output_required=True)
    if desk_supported:
        prefix=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs"]
        run("roots-config",prefix+["scripts/test-pq-project-config.ts"],roots_kind="config",output_required=True)
        run("roots-node",prefix+["scripts/test-pq-node-roots.ts"],roots_kind="node",output_required=True)
        run("roots-report",prefix+["scripts/test-pq-project-report.ts"],roots_kind="report",output_required=True)
        run("roots-cli",prefix+["scripts/test-pq-project-cli.ts",sys.executable],roots_kind="cli",output_required=True)
        run("roots-schema",prefix+["scripts/test-pq-project-schema.ts"],roots_kind="schema",output_required=True)
        if args.fast:skip("roots-browser","not requested by --fast")
        else:run("roots-browser",[node,"scripts/test-pq-project-browser.mjs"],output_required=True,browser_receipt=True,browser_ids={"file-import","global-coverage-filter","restricted-invalid-cancel-overlap","restricted-download","offline-privacy","keyboard-clear","viewport-320","measured-200-percent-zoom"},timeout=600)
    else:
        for name in ("roots-config","roots-node","roots-report","roots-cli","roots-schema","roots-browser"):skip(name,"local Node loader required")
    if args.fast:skip("roots-independent","not requested by --fast")
    else:run("roots-independent",py+["scripts/test-projectroots-challenge.py"],roots_kind="independent",output_required=True,timeout=900)

    # One reviewer execution supplies all compatible intake profile controls.
    results.append({"id":"field-reviewer","state":prior_review["state"],"exit":prior_review["exit"],"sharedExecution":"pq-reviewer-controls"})
    for name,file in (
        ("evaluator","test-field-evaluator.py"),("receipt-controls","test-field-receipts.py"),
        ("python-digest","test-field-python-digests.py"),("python-nested","test-field-python-nested-digests.py"),
        ("python-pyca","test-field-pyca-methods.py"),("pyca-polymorphic","test-field-pyca-polymorphic.py")):
        run("field-"+name,py+["scripts/"+file],field_kind=name,output_required=True)
    if desk_supported:
        prefix=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(ROOT/"scripts/pq-test-register.mjs").as_uri()]
        run("field-purpose",prefix+["scripts/test-field-purpose.ts",sys.executable],field_kind="purpose",output_required=True)
        run("field-node",prefix+["scripts/test-field-js-digest-roles.mjs"],field_kind="node",output_required=True)
        run("field-pyca-buffer",prefix+["scripts/test-field-pyca-buffer.mjs"],field_kind="pyca-buffer",output_required=True)
        if args.fast:skip("field-challenge","not requested by --fast")
        else:run("field-challenge",py+["scripts/test-field-challenge.py"],field_kind="challenge",output_required=True,timeout=900)
    else:
        for name in ("field-purpose","field-node","field-pyca-buffer","field-challenge"):skip(name,"local Node loader required")

    # Reviewer already executed once above for all compatible intake profiles.
    results.append({"id":"closure-reviewer","state":prior_review["state"],"exit":prior_review["exit"],"sharedExecution":"pq-reviewer-controls"})
    run("closure-entrypoint",py+["scripts/test-closure-entrypoint-v2.py"],closure_kind="entrypoint-v2",output_required=True)
    run("closure-lead",py+["scripts/test-closure-checks.py"],closure_kind="lead",output_required=True,timeout=900)
    if desk_supported:
        prefix=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(ROOT/"scripts/pq-test-register.mjs").as_uri()]
        run("closure-js",prefix+["scripts/test-field-closure-js.mjs"],closure_kind="js",output_required=True)
        run("closure-js-pure",prefix+["scripts/test-field-closure-js-pure.mjs"],closure_kind="js-pure",output_required=True)
        run("closure-js-crosswalk",prefix+["scripts/test-field-closure-js.mjs"],extra_env={"FIELD_JS_CROSSWALK":"1"},closure_kind="js-crosswalk",output_required=True)
    else:
        for name in ("closure-js","closure-js-pure","closure-js-crosswalk"):skip(name,"local Node loader required")

    scoped=(
        ("lint","node_modules/eslint/bin/eslint.js",["."]),
        ("typecheck","node_modules/typescript/bin/tsc",["--noEmit","--incremental","false"]),
        ("webpack","node_modules/next/dist/bin/next",["build","--webpack"]),
    )
    for name,path,args_for_child in scoped:
        planned=["node",path,*args_for_child]
        if not args.scoped_build:
            skip(name,"requires --scoped-build in a disposable development-only source tree",planned)
        elif not node or not (ROOT/path).is_file():
            skip(name,"local dependency required",planned)
        else:
            run(name,[node,path,*args_for_child])
    if args.json:
        destination=args.json.resolve()
        if destination.is_relative_to(ROOT):p.error("output must be outside scanner tree")
        # Output is explicitly requested and created afresh; never overwrite.
        with destination.open("x",encoding="utf-8") as output:
            json.dump({"version":1,"runtime":{"python":sys.version.split()[0],"platform":sys.platform},
                       "results":results,**({"workflowLedger":workflow_ledger} if workflow_ledger is not None else {})},output,ensure_ascii=False,indent=2);output.write("\n")
    counts={state:sum(row["state"]==state for row in results) for state in ("pass","fail","skipped","historical-disagreement")}
    print(json.dumps(counts,sort_keys=True),flush=True)
    if counts["fail"]: return 1
    optional_build_ids={name for name,_,_ in scoped} if not args.scoped_build else set()
    if args.require_installed_stack and any(row["state"]=="skipped" and row["id"] not in optional_build_ids for row in results):
        return 2
    return 0

if __name__=="__main__":
    raise SystemExit(main())

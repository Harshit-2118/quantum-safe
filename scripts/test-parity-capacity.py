#!/usr/bin/env python3
"""Validate selected challenge/capacity assertions from actual redacted runtime receipts.

This is a replay verifier, not a substitute for a fresh command invocation.
Unselected tests are not marked pass. Nonpassing product expectations stay
visible in the original aggregate receipt and in an all-case run.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("parity_capacity",HERE/"parity_capacity.py")
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def load(path):
    rows={}
    with path.open(encoding="utf-8") as f:
        for line in f:
            row=json.loads(line,object_pairs_hook=m.unique)
            i=row["id"]
            assert i not in rows,"duplicate receipt id"
            rows[i]=row
    return rows


def check_run(row,files,expected_lane,mode=None,admitted=None):
    assert row["sourceTreeBefore"]==row["sourceTreeAfter"]==m.tree(files),"stale synthetic source"
    assert row["inputFiles"]==len(files) and row["inputBytes"]==sum(map(len,files.values())),"wrong source denominator"
    r=row["receipt"]
    assert r["lane"]==expected_lane,"wrong lane"
    assert r["tier"]==("node-type-stripping-adapter" if expected_lane=="default" else "native-node-with-supplied-parser-kit")
    for key in ("stdoutSha256","stderrSha256"):
        assert re.fullmatch("[a-f0-9]{64}",r[key]),"bad output digest"
    assert not r["timeout"] and not r["outputLimited"] and r["exit"] in (0,2),"unusable runtime receipt"
    if expected_lane=="default":
        expected=["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs",
                  "scripts/cli.ts","<fixture-root>","--format","json"]
        if r["parserRequested"]:
            expected += ["--python-syntax","<absolute-python>"]
        assert r["command"]==expected,"wrong default command"
    else:
        expected=["node","scripts/recovery-inventory.mjs","--root","<fixture-root>","--mode",mode]
        if r["parserRequested"]:
            expected += ["--python","<absolute-python>"]
        assert r["command"][:len(expected)]==expected,"wrong optional command"
        options=r["command"][len(expected):]
        assert len(options)%2==0 and all(options[i]=="--file" for i in range(0,len(options),2))
        supplied=options[1::2]
        assert len(supplied)==len(set(supplied)) and set(supplied)==(set(files) if admitted is None else set(admitted)),"wrong explicit file list"
    if expected_lane.startswith("source-"):
        if row["reduced"] is not None:
            assert row["reduced"]["mode"]==mode,"wrong source report mode"
            observed=row["reduced"]["rows"]
            assert len({x["file"] for x in observed})==len(observed),"duplicate source report row"
            expected=set(files) if admitted is None else set(admitted)
            assert {x["file"] for x in observed}==expected,"misadmitted source paths"
            assert all(x["sourceSha256"]==m.sha(files[x["file"]]) for x in observed),"wrong source digest"
            assert row["reduced"]["reportedFileOrderSha256"]==m.sha(m.canonical(supplied)),"wrong optional row order"
            assert row["reduced"]["fileCount"]==len(observed)
            assert row["reduced"]["facts"]==sum(len(x["factRows"]) for x in observed)
            assert row["reduced"]["sourceBytes"]==sum(len(files[x["file"]]) for x in observed)


def verify(rows):
    expected=json.loads(m.ORACLE.read_bytes(),object_pairs_hook=m.unique)
    assert m.sha(m.ORACLE.read_bytes())==m.ORACLE_SHA
    assert rows["P3-CHALLENGE-RUNTIME"]["oracleSha256"]==m.ORACLE_SHA
    cases=expected["cases"]
    outcome={}
    controls={}
    caps={}
    admission=None
    if "PC-SOURCE-BUNDLE" in rows:
        names={c["id"]+m.SUFFIX[c["language"]]:c["source"].encode() for c in cases}
        bundle=rows["PC-SOURCE-BUNDLE"]
        check_run(bundle,names,"source-isolated","isolated")
        opts={r["file"]:r for r in bundle["reduced"]["rows"]}
        bycase={}
        for c in cases:
            name=c["id"]+m.SUFFIX[c["language"]]
            d=rows[c["id"]+"-DEFAULT"]
            check_run(d,{name:names[name]},"default")
            bycase[c["id"]]=d["reduced"]
            v=m.evaluate_case(c,d["reduced"],opts[name])
            original=rows[c["id"]+"-EXPECTATION"]
            assert all(v[k]==original[k] or k in ("expectedPointsUTF16","expectedAnchorSpansCP","expectedCallSpanCP") and
                       m.canonical(v[k])==m.canonical(original[k]) for k in v),"changed case evaluation"
            outcome[c["id"]]=v
        extra=m.challenge_extra_controls(cases,bycase,opts)
        assert extra=={k:v for k,v in rows["PC-METHOD-CONTROLS"].items() if k!="id"},"methodology controls differ"
        controls.update(extra)
        p={"probe.py":b"import hashlib\nraise RuntimeError('P3_STATIC_ONLY_SENTINEL')\nhashlib.sha256(b'x')\n"}
        j={"probe.js":b"import {createHash} from 'node:crypto';\nthrow Error('P3_STATIC_ONLY_SENTINEL');\ncreateHash('sha256');\n"}
        for i,f,l,mode in [
             ("PC-NONEXEC-NATIVE",p,"source-isolated","isolated"),
             ("PC-NONEXEC-DEFAULT",p,"default",None),
             ("PC-NONEXEC-JS-NATIVE",j,"source-isolated","isolated"),
             ("PC-NONEXEC-JS-DEFAULT",j,"default",None),
             ("PC-MISSING-PARSER",p,"source-isolated","isolated"),
             ("PC-PY-AUTO",p,"default",None)]:
            check_run(rows[i],f,l,mode)
        controls["nonExecutionWitness"]=all(rows[i]["reduced"] is not None and rows[i]["receipt"]["exit"]==0 and rows[i]["reduced"].get("facts",rows[i]["reduced"].get("totalFindings",0))>0 for i in
                ["PC-NONEXEC-NATIVE","PC-NONEXEC-DEFAULT","PC-NONEXEC-JS-NATIVE","PC-NONEXEC-JS-DEFAULT"])
        controls["missingParserExplicit"]=rows["PC-MISSING-PARSER"]["reduced"]["statusCounts"].get("unavailable")==1
        dep=m.capacity_files("javascript",2)
        for rev in (0,1):
            check_run(rows["PC-DEP-ORDER-"+str(rev)],dep,"source-project","project")
        controls["dependencyOrderStable"]=m.source_order_equivalent(rows["PC-DEP-ORDER-0"]["reduced"],rows["PC-DEP-ORDER-1"]["reduced"],sorted(dep),sorted(dep,reverse=True))
    if "CAP-JS-63-0" in rows:
        supplemental={}
        for code,language,ns,cap in [("JS","javascript",(63,64,65),64),("PY","python",(127,128,129),128)]:
            for n in ns:
                f=m.capacity_files(language,n)
                ident=f"CAP-{code}-{n}"
                a,b=[rows[ident+"-"+str(x)] for x in (0,1)]
                for r in (a,b):
                    check_run(r,f,"default")
                s=a["reduced"]
                assert s is not None and b["reduced"] is not None
                modules=s["jsProjectModules"][0] if code=="JS" and len(s["jsProjectModules"])==1 else s["pythonProjectModules"]
                named=s["namedSourceScope"]
                final=f"f{n-1:03}"+m.SUFFIX[language]
                same,distinct,one_each,caller=m.capacity_site_counts(s,f,language)
                actual={"id":ident+"-CHECK","language":language,"files":n,"cap":cap,
                        "stable":s==b["reduced"] and a["receipt"]["exit"]==b["receipt"]["exit"],
                        "projectModules":modules,
                        "knownSameModuleBoundFindings":same,"sameModuleDistinctFiles":distinct,"sameModuleExactlyOneEach":one_each,
                        "knownCrossBoundaryBoundFindings":caller,
                        "namedSourceScope":named,"observedAllBytes":s["totalFilesScanned"]==len(f) and s["bytesScanned"]==sum(map(len,f.values())),
                        "projectModuleCountAsExpected":modules==min(n,cap),
                        "incompleteWhenAbove":s["incomplete"] is True and a["receipt"]["exit"]==2 if n>cap else None,
                        "timesSeconds":[r["receipt"]["elapsedSeconds"] for r in (a,b)],
                        "childSampleRssKiB":[r["receipt"]["sampledPeakChildTreeRssKiB"] for r in (a,b)],
                        "parentSampleRssKiB":[r["receipt"]["sampledPeakParentRssKiB"] for r in (a,b)]}
                assert actual==rows[ident+"-CHECK"],"changed capacity summary"
                caps[code+str(n)]=actual
                ident=f"CAP-OPTIONAL-{code}-{n}"
                opt=rows[ident]
                check_run(opt,f,"source-project","project")
                so=opt["reduced"]
                ob={"id":ident+"-CHECK","fullInputFiles":n,"returnedFiles":so["fileCount"] if so else None,
                    "admittedSourceBytes":so["sourceBytes"] if so else None,"statusCounts":so["statusCounts"] if so else None,
                    "sourceOnlyFacts":so["facts"] if so else None,"crossFileCallerSourceOnlySHA512Facts":m.capacity_source_cross(so,f,language),
                    "exit":opt["receipt"]["exit"]}
                if n==cap+1:
                    iso=rows[ident+"-CALLER-ISOLATED"]
                    check_run(iso,f,"source-isolated","isolated",[final])
                    ir=iso["reduced"]
                    ob.update({"isolatedCallerFiles":ir["fileCount"] if ir else None,
                        "isolatedCallerCrossFileSourceOnlySHA512Facts":m.capacity_source_cross(ir,f,language),
                        "isolatedCallerStatusCounts":ir["statusCounts"] if ir else None})
                assert ob==rows[ident+"-CHECK"],"changed optional capacity summary"
                supplemental[code+str(n)]=ob
        f=m.capacity_files("python",129)
        reject=rows["CAP-OPTIONAL-PY-129"]
        admitted=sorted(f)[:127]+[sorted(f)[-1]]
        limited=rows["CAP-OPTIONAL-128-ADMITTED"]
        check_run(reject,f,"source-project","project")
        check_run(limited,f,"source-project","project",admitted)
        full_ok=all(supplemental[k]["returnedFiles"]==supplemental[k]["fullInputFiles"] for k in ("JS63","JS64","JS65","PY127","PY128"))
        admission=reject["reduced"] is None and reject["receipt"]["exit"]==2 and full_ok and limited["reduced"]["fileCount"]==128
    calculated=m.task_results(outcome,controls,caps,admission)
    assert m.canonical(calculated)==m.canonical(rows["P3-TASK-RESULTS"]["tests"]),"task result differs from original"
    return calculated


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--receipt",type=Path,required=True)
    p.add_argument("--case",action="append",help="specific task ID; repeat; default all")
    p.add_argument("--list",action="store_true",help="list actual recomputed assertions (not a passing test receipt)")
    args=p.parse_args()
    outcomes=verify(load(args.receipt))
    if args.list:
        print(json.dumps(outcomes,sort_keys=True))
        return 0
    selected=args.case or sorted(outcomes)
    assert len(selected)==len(set(selected)) and set(selected)<=set(outcomes),"unknown or repeated test"
    print(json.dumps({i:"pass" if outcomes[i]["pass"] else "fail" for i in selected},sort_keys=True))
    return 0 if all(outcomes[i]["pass"] for i in selected) else 1


if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Offline challenge and bounded project-capacity experiments; never execute fixtures."""
from __future__ import annotations

import argparse
import collections
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent.parent
ORACLE = ROOT / "tests/xxl/parity-challenge-oracle.json"
ORACLE_SHA = "73a60cba93954dfaccfba84b2f43acbe54fd03417ac6c8ac061a15ac5b94c171"
NODE = shutil.which("node")
PYTHON = str(Path(sys.executable).resolve())
CAPTURE_BYTES = 16 * 1024 * 1024
DIAGNOSTIC_BYTES = 64 * 1024
SUFFIX = {"python": ".py", "javascript": ".js", "typescript": ".ts"}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def tree(files):
    return sha(canonical({name: sha(value) for name, value in sorted(files.items())}))


def stage(root, files, reverse=False):
    for name in sorted(files, reverse=reverse):
        p = root / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(files[name])
    return observed_tree(root, files)


def observed_tree(root, files):
    # Only inspect the closed, disposable synthetic input directory, not any product,
    # user workspace or protected evaluation path. No file is executed.
    names = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    assert names == sorted(files), "unexpected staged file"
    read = {}
    for name in names:
        p = root / name
        assert not p.is_symlink() and p.is_file(), "linked staged file"
        read[name] = p.read_bytes()
    return tree(read)


# Optional Windows working-set sampling. Never install packages during a run.
psutil = None
if os.name == "nt":
    try:
        import psutil
    except ImportError:
        pass


def rss(pid):
    if os.name == "nt":
        if psutil is None:
            return None
        try:
            return psutil.Process(pid).memory_info().rss // 1024
        except (psutil.Error, OSError):
            return None
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def tree_rss(pid):
    """Sample only descendants of the launched child. Not a machine-wide scan."""
    if os.name == "nt":
        if psutil is None:
            return None
        try:
            process = psutil.Process(pid)
            family = [process, *process.children(recursive=True)]
            if len(family) > 128:
                return None
            # Discard incomplete samples if a child exits during collection.
            return sum(p.memory_info().rss for p in family) // 1024
        except (psutil.Error, OSError):
            return None
    todo = [pid]
    seen = set()
    total = 0
    while todo:
        current = todo.pop()
        if current in seen or len(seen) >= 128:
            continue
        seen.add(current)
        value = rss(current)
        if value is not None:
            total += value
        try:
            todo.extend(int(v) for v in Path(f"/proc/{current}/task/{current}/children").read_text().split())
        except (OSError, ValueError):
            pass
    return total if total else None


def execute(args, timeout, env):
    """Bound each pipe, process duration, process group; record hashes not diagnostics."""
    if not NODE:
        return None, {"exit": None, "failure": "node-unavailable", "timeout": False}
    start = time.monotonic()
    p = subprocess.Popen(args, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         start_new_session=(os.name == "posix"))
    chunks = [bytearray(), bytearray()]
    overflow = threading.Event()

    def drain(stream, output, limit):
        with stream:
            while True:
                block = stream.read(65536)
                if not block:
                    break
                remaining = max(0, limit - len(output))
                output.extend(block[:remaining])
                if len(block) > remaining:
                    overflow.set()
                    # Stop reading; main thread kills process group.
                    break

    threads = [threading.Thread(target=drain, args=(p.stdout, chunks[0], CAPTURE_BYTES), daemon=True),
               threading.Thread(target=drain, args=(p.stderr, chunks[1], DIAGNOSTIC_BYTES), daemon=True)]
    for t in threads:
        t.start()
    timed = False
    peak = None
    parent_peak = rss(os.getpid())
    samples = 0
    while p.poll() is None:
        value = tree_rss(p.pid)
        parent = rss(os.getpid())
        if value is not None:
            samples += 1
            peak = max(peak or 0, value)
        if parent is not None:
            parent_peak = max(parent_peak or 0, parent)
        timed = time.monotonic() - start >= timeout
        if timed or overflow.is_set():
            try:
                if os.name == "posix":
                    os.killpg(p.pid, signal.SIGKILL)
                else:
                    p.kill()
            except ProcessLookupError:
                pass
            break
        time.sleep(0.05)
    p.wait(timeout=10)
    for t in threads:
        t.join(timeout=3)
    if any(t.is_alive() for t in threads):
        # A descendant could keep a pipe open. Kill group if possible, don't trust partial JSON.
        if os.name == "posix":
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        overflow.set()
    elapsed = round(time.monotonic() - start, 4)
    out, err = map(bytes, chunks)
    meta = {"exit": p.returncode, "elapsedSeconds": elapsed, "stdoutBytesRetained": len(out),
            "stderrBytesRetained": len(err), "stdoutSha256": sha(out), "stderrSha256": sha(err),
            "timeout": timed, "outputLimited": overflow.is_set(),
            "sampledPeakChildTreeRssKiB": peak, "sampledPeakParentRssKiB": parent_peak,
            "childMemorySamples": samples, "rssMethod": (("windows-psutil-" + psutil.__version__ + "-working-set" if os.name == "nt"
                           else "linux-proc") + "-descendant-sum-sampled-50ms-shared-pages-not-deduplicated"
                          if samples else "unavailable")}
    if timed or overflow.is_set():
        meta["failure"] = "time-limit" if timed else "output-limit"
        return None, meta
    try:
        if not out:
            meta["failure"] = "no-json-report"
            return None, meta
        parsed = json.loads(out, object_pairs_hook=unique)
        if type(parsed) is not dict:
            raise ValueError("object-required")
        return parsed, meta
    except (ValueError, UnicodeError):
        meta["failure"] = "invalid-json"
        return None, meta


def unique(items):
    d = {}
    for k, v in items:
        if k in d:
            raise ValueError("duplicate-key")
        d[k] = v
    return d


def run(root, lane, timeout, paths, runtime, py=True):
    env = {k: os.environ[k] for k in ("PATH", "SystemRoot", "SYSTEMROOT", "WINDIR") if k in os.environ}
    env["QS_PHASE1_RUNTIME"] = str(runtime.resolve())
    env["QS_PHASE1_SOURCE_ROOT"] = str(ROOT)
    if lane == "default":
        args = [NODE, "--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", "--import",
                "./scripts/test-phase1-writer-loader.mjs", "scripts/cli.ts", str(root), "--format", "json"]
        sanitized = ["node", "--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", "--import",
                     "./scripts/test-phase1-writer-loader.mjs", "scripts/cli.ts", "<fixture-root>", "--format", "json"]
        if py:
            args += ["--python-syntax", PYTHON]
            sanitized += ["--python-syntax", "<absolute-python>"]
        tier = "node-type-stripping-adapter"
    else:
        mode = lane.removeprefix("source-")
        args = [NODE, "scripts/recovery-inventory.mjs", "--root", str(root), "--mode", mode]
        sanitized = ["node", "scripts/recovery-inventory.mjs", "--root", "<fixture-root>", "--mode", mode]
        if py:
            args += ["--python", PYTHON]
            sanitized += ["--python", "<absolute-python>"]
        for name in paths:
            args += ["--file", name]
            sanitized += ["--file", name]
        tier = "native-node-with-supplied-parser-kit"
    data, meta = execute(args, timeout, env)
    meta.update({"lane": lane, "command": sanitized, "tier": tier, "parserRequested": py})
    return data, meta


def default_summary(report, files):
    if not report:
        return None
    syntax = report.get("syntaxAnalysis", {})
    statuses = collections.Counter(x.get("status", "unknown") for x in syntax.get("files", []))
    pyproject = syntax.get("pythonProject")
    jsprojects = [x.get("flow", {}).get("project", {}) for x in syntax.get("files", [])
                  if x.get("flow", {}).get("project")]
    modules = sorted(set(p.get("modules") for p in jsprojects if type(p.get("modules")) is int))
    verified_sources = report.get("provenance", {}).get("sourceFiles", [])
    paths = {x.get("path") for x in verified_sources}
    # Product CLI source digest normalizes CRLF. Do not treat as raw SHA equivalence.
    norm_matches = sum(x.get("path") in files and
                       x.get("sha256") == sha(files[x["path"]].replace(b"\r\n", b"\n"))
                       for x in verified_sources)
    source_public = paths == set(files)
    findings = []
    for a in report.get("inventory", []):
        for x in a.get("locations", []):
            flow = x.get("dataFlow")
            provider = None
            if isinstance(flow, dict):
                name = flow.get("resolvedCallee", "")
                if name.startswith("hashlib."):
                    provider = "hashlib"
                elif name.startswith("node:crypto.") or name.startswith("crypto."):
                    provider = "node:crypto"
                # The reduced synthetic summary records these closed categories only.
            path = x.get("path")
            findings.append({"file": path if path in files and source_public else None,
                             "family": a.get("algorithm") if a.get("algorithm") in {"SHA-256","SHA-512","MD5","SHA-1","SHA-384"} else "other",
                             "line": x.get("line"), "column": x.get("column"),
                             "provider": provider, "evidenceScope": x.get("evidenceScope"),
                             "binding": provider is not None})
    # Keep the native order of the safe reduction as a separate digest before
    # canonical sorting. Distinct private identities that the product withheld
    # cannot be recovered or tested via this digest.
    reported_findings_order=sha(canonical(findings))
    reported_syntax_order=sha(canonical([[x.get("path"),x.get("status")] for x in syntax.get("files",[])]))
    findings.sort(key=lambda f: canonical(f))
    s = report.get("summary", {})
    return {"version": report.get("schemaVersion"), "totalFilesScanned": s.get("totalFilesScanned"),
            "bytesScanned": s.get("bytesScanned"), "totalFindings": s.get("totalFindings"), "incomplete": s.get("incomplete"),
            "syntaxStatusCounts": dict(statuses), "verifiedSourceRows": len(verified_sources),
            "normalizedDigestMatches": norm_matches, "namedSourceScope": source_public,
            "pythonProjectModules": pyproject.get("modules") if isinstance(pyproject, dict) else None,
            "pythonProjectStatus": pyproject.get("status") if isinstance(pyproject, dict) else None,
            "jsProjectModules": modules, "jsProjectIncomplete": any(p.get("incomplete") is True for p in jsprojects),
            "omittedProjectContexts": (len(files)-modules[0] if len(modules)==1 else
                len(files)-pyproject["modules"] if isinstance(pyproject,dict) and type(pyproject.get("modules")) is int else None),
            "findings": findings, "reportedReducedFindingOrderSha256":reported_findings_order,
            "reportedSyntaxOrderSha256":reported_syntax_order, "coverageSkipped": len(report.get("coverage", {}).get("skipped", [])),
            "coverageErrors": len(report.get("coverage", {}).get("errors", []))}


def source_summary(report, files):
    if not report:
        return None
    rows = []
    for f in report.get("files", []):
        p = f.get("path")
        if p not in files or f.get("sha256") != sha(files[p]):
            raise AssertionError("source receipt does not match staged bytes")
        facts = []
        for v in f.get("facts", []):
            facts.append({k:v.get(k) for k in ("id","start","end","anchorStart","anchorEnd","family","operation","role","evidenceTier","provider")})
        rows.append({"file":p,"status":f.get("status"),"sourceSha256":f["sha256"],"factRows":sorted(facts,key=canonical),
                     "reasons":f.get("reasons",[])})
    return {"version":report.get("version"),"mode":report.get("mode"),"rows":sorted(rows,key=canonical),
            "reportedFileOrderSha256":sha(canonical([r["file"] for r in rows])),
            "fileCount":len(rows),"facts":sum(len(r["factRows"]) for r in rows),
            "sourceBytes":sum(len(files[r["file"]]) for r in rows),"statusCounts":dict(collections.Counter(r["status"] for r in rows))}


def source_order_equivalent(a,b,forward,reverse):
    if a is None or b is None:
        return False
    ignored="reportedFileOrderSha256"
    return (a[ignored]==sha(canonical(forward)) and b[ignored]==sha(canonical(reverse))
            and {k:v for k,v in a.items() if k!=ignored}=={k:v for k,v in b.items() if k!=ignored})


def expected_positions(case):
    source = case["source"]
    target = case["target"]
    start = source.rfind(target+"(")
    assert start >= 0
    end = start + len(target)
    selstart = start + target.rfind(".")+1
    spans = [(start,end),(selstart,end)]
    # An unknown-family expectation must also examine the literal/argument
    # location the default CLI uses. Otherwise a false binding at the literal
    # could escape a shadowing negative. The sealed synthetic calls contain
    # single-level arguments; delimit the first argument without heuristics
    # beyond this controlled fixture grammar.
    points = [start,selstart]
    arg = end+1
    while source[arg].isspace():
        arg += 1
    points.append(arg)
    if source[arg] in ("'","\""):
        points.append(arg+1)
    call_end = source.index(")",arg)+1
    def point(i):
        prefix=source[:i]
        line=prefix.count("\n")+1
        return line,len(prefix.split("\n")[-1].encode("utf-16-le"))//2+1
    return spans,{point(i) for i in points},(start,call_end)


def evaluate_case(case, default, optional):
    spans, points, extent = expected_positions(case)
    expectation = case["expectation"]
    provider = "hashlib" if case["language"] == "python" else "node:crypto"
    default_rows = [] if not default else [x for x in default["findings"] if
        (x["line"],x["column"]) in points and x["binding"] and x["provider"]==provider
        and x["evidenceScope"]=="source-bound"]
    optional_rows = [] if not optional else [x for x in optional["factRows"] if
        (x["anchorStart"],x["anchorEnd"]) in spans and (x["start"],x["end"])==extent
        and x["provider"]==provider and x["evidenceTier"]=="source-only"]
    if expectation=="explicit-provider-call":
        optional_rows=[x for x in optional_rows if x["operation"]=="digest"]
    expected = case["family"]
    if expectation=="explicit-provider-call":
        a=any(x["family"]==expected for x in default_rows)
        b=any(x["family"]==expected for x in optional_rows)
    elif expectation=="unknown-family":
        a=not any(x["family"] in {"SHA-256","SHA-512","MD5","SHA-1","SHA-384"} for x in default_rows)
        b=not any(x["family"] in {"SHA-256","SHA-512","MD5","SHA-1","SHA-384"} for x in optional_rows)
    else:
        a=not default_rows
        b=not optional_rows
    if case.get("forbidBoundFamily"):
        a=a and default is not None and not any(x["family"]==case["forbidBoundFamily"] and x["binding"] for x in default["findings"])
        b=b and optional is not None and not any(x["family"]==case["forbidBoundFamily"] for x in optional["factRows"])
    if default is None or not default["namedSourceScope"]:
        a=None # privacy suppression cannot certify a negative or failure
    if optional is None or optional["status"] not in {"parsed","partial"}:
        b=None
    return {"defaultExpectationMet":a,"optionalExpectationMet":b,
            "defaultComparableRows":len(default_rows),"optionalComparableRows":len(optional_rows),
            "expectedPointsUTF16":sorted(points),"expectedAnchorSpansCP":spans,"expectedCallSpanCP":extent,
            "expectation":expectation,"expectedFamily":expected}


def challenge_extra_controls(cases, bycase, optional_byfile):
    """Challenge the measurement, not the scanner, with in-memory wrong rows."""
    lookup={c["id"]:c for c in cases}
    shadow=lookup["PC-J09"]
    d=copy.deepcopy(bycase[shadow["id"]])
    o=optional_byfile[shadow["id"]+".js"]
    _,points,_=expected_positions(shadow)
    line,column=max(points) # first-argument content in this controlled fixture
    d["findings"].append({"file":shadow["id"]+".js","family":"SHA-256","line":line,
        "column":column,"provider":"node:crypto","evidenceScope":"source-bound","binding":True})
    literal_reject=evaluate_case(shadow,d,o)["defaultExpectationMet"] is False
    positive=lookup["PC-J01"]
    bad=copy.deepcopy(optional_byfile[positive["id"]+".js"])
    spans,_,extent=expected_positions(positive)
    changed=0
    for fact in bad["factRows"]:
        if (fact["start"],fact["end"])==extent and (fact["anchorStart"],fact["anchorEnd"]) in spans:
            fact["end"]+=1
            changed+=1
    extent_reject=changed>0 and evaluate_case(positive,bycase[positive["id"]],bad)["optionalExpectationMet"] is False
    t1,t2=lookup["PC-T01"],lookup["PC-T02"]
    d1,d2=bycase[t1["id"]],bycase[t2["id"]]
    o1,o2=optional_byfile[t1["id"]+".ts"],optional_byfile[t2["id"]+".ts"]
    a,b=evaluate_case(t1,d1,o1),evaluate_case(t2,d2,o2)
    same_count=(d1["totalFindings"]==d2["totalFindings"] and len(o1["factRows"])==len(o2["factRows"])
                and t1["family"]!=t2["family"] and all(x[k] is True for x in (a,b) for k in ("defaultExpectationMet","optionalExpectationMet")))
    return {"literalFalseBindingRejected":literal_reject,"wrongWholeCallExtentRejected":extent_reject,
        "sameCountDifferentFamilyDetected":same_count,"sameCountDefault":[d1["totalFindings"],d2["totalFindings"]],
        "sameCountSourceFacts":[len(o1["factRows"]),len(o2["factRows"])]}


def save_line(handle, row):
    handle.write(canonical(row).decode()+"\n")
    handle.flush()


def measurement(root, files, lane, args, handle, ident, reverse=False, paths=None, py=True):
    with tempfile.TemporaryDirectory(prefix="qs-p3-inert-") as td:
        d=Path(td)/"source"
        d.mkdir(mode=0o700)
        pre=stage(d,files,reverse)
        assert pre==tree(files)
        report,meta=run(d,lane,args.timeout,paths if paths is not None else sorted(files),args.runtime,py)
        post=observed_tree(d,files)
        assert post==pre,"source changed"
        reduced=default_summary(report,files) if lane=="default" else source_summary(report,files)
        row={"id":ident,"inputFiles":len(files),"inputBytes":sum(map(len,files.values())),
             "sourceTreeBefore":pre,"sourceTreeAfter":post,"reverseCreation":reverse,
             "receipt":meta,"reduced":reduced}
        save_line(handle,row)
        return row


def challenge(args, handle):
    data=ORACLE.read_bytes()
    assert sha(data)==ORACLE_SHA,"sealed oracle drift"
    cases=json.loads(data)["cases"]
    whole={c["id"]+SUFFIX[c["language"]]:c["source"].encode("utf-8") for c in cases}
    optional=measurement(ROOT,whole,"source-isolated",args,handle,"PC-SOURCE-BUNDLE")
    optby={r["file"]:r for r in (optional["reduced"] or {}).get("rows",[])}
    outcomes={}
    bycase={}
    for c in cases:
        name=c["id"]+SUFFIX[c["language"]]
        row=measurement(ROOT,{name:whole[name]},"default",args,handle,c["id"]+"-DEFAULT",py=c["language"]=="python")
        bycase[c["id"]]=row["reduced"]
        result=evaluate_case(c,row["reduced"],optby.get(name))
        result.update({"id":c["id"]+"-EXPECTATION","oracleSha256":ORACLE_SHA,
                       "fixtureSha256":sha(whole[name]),"sourceCase":c["id"],"pair":c["pair"],"language":c["language"]})
        outcomes[c["id"]]=result
        save_line(handle,result)
    extra=challenge_extra_controls(cases,bycase,optby)
    save_line(handle,{"id":"PC-METHOD-CONTROLS",**extra})
    # Explicit no-parser and non-execution witnesses.
    sample={"probe.py":b"import hashlib\nraise RuntimeError('P3_STATIC_ONLY_SENTINEL')\nhashlib.sha256(b'x')\n"}
    native=measurement(ROOT,sample,"source-isolated",args,handle,"PC-NONEXEC-NATIVE")
    default=measurement(ROOT,sample,"default",args,handle,"PC-NONEXEC-DEFAULT")
    no_parser=measurement(ROOT,sample,"source-isolated",args,handle,"PC-MISSING-PARSER",py=False)
    default_auto=measurement(ROOT,sample,"default",args,handle,"PC-PY-AUTO",py=False)
    # A harmless throwing JavaScript fixture provides a second non-execution sentinel.
    js={"probe.js":b"import {createHash} from 'node:crypto';\nthrow Error('P3_STATIC_ONLY_SENTINEL');\ncreateHash('sha256');\n"}
    nativejs=measurement(ROOT,js,"source-isolated",args,handle,"PC-NONEXEC-JS-NATIVE",py=False)
    defaultjs=measurement(ROOT,js,"default",args,handle,"PC-NONEXEC-JS-DEFAULT",py=False)
    dep=capacity_files("javascript",2)
    order=[]
    for rev in [False,True]:
        order.append(measurement(ROOT,dep,"source-project",args,handle,"PC-DEP-ORDER-"+str(int(rev)),
                    reverse=rev,paths=sorted(dep,reverse=rev),py=False))
    dep_equal=source_order_equivalent(order[0]["reduced"],order[1]["reduced"],sorted(dep),sorted(dep,reverse=True))
    missing_ok=no_parser["reduced"] is not None and no_parser["reduced"]["statusCounts"].get("unavailable")==1
    witnesses=[native,default,nativejs,defaultjs]
    nonexec=all(w["reduced"] is not None and w["sourceTreeBefore"]==w["sourceTreeAfter"] and
                w["receipt"]["exit"]==0 and (w["reduced"].get("facts",w["reduced"].get("totalFindings",0))>0) for w in witnesses)
    # Only classify as source-only evidence; no assertion that execution of a real app was impossible.
    save_line(handle,{"id":"PC-CONTROL-RESULT","dependencyOrderStable":dep_equal,
        "missingParserExplicit":missing_ok,"throwingFixtureReportsReturned":nonexec,
        "missingParserStatus":no_parser["reduced"],"defaultAutoSyntaxStatus":
        (default_auto["reduced"] or {}).get("syntaxStatusCounts")})
    return outcomes,{"dependencyOrderStable":dep_equal,"missingParserExplicit":missing_ok,"nonExecutionWitness":nonexec,**extra}


def capacity_files(language,n):
    if language=="javascript":
        files={f"f{i:03}.js":b"import {createHash} from 'node:crypto';\nexport function local(p){return createHash('sha256').update(p);}\n" for i in range(n)}
        files["f000.js"]+=b"export {createHash as externalDigest} from 'node:crypto';\n"
        files[f"f{n-1:03}.js"]+=b"import {externalDigest} from './f000.js';\nexport function cross(p){return externalDigest('sha512').update(p);}\n"
    else:
        files={f"f{i:03}.py":b"import hashlib\ndef local(p):\n    return hashlib.sha256(p)\n" for i in range(n)}
        files["f000.py"]+=b"from hashlib import sha512 as external_digest\n"
        files[f"f{n-1:03}.py"]+=b"from f000 import external_digest\ndef cross(p):\n    return external_digest(p)\n"
    return files


def capacity_site_counts(summary,files,language):
    # Exact one-per-file and exact caller point, not just pooled count.
    if not summary or not summary["namedSourceScope"]:
        return None,None,None,None
    provider="hashlib" if language=="python" else "node:crypto"
    local="hashlib.sha256" if language=="python" else "createHash"
    cross="external_digest" if language=="python" else "externalDigest"
    direct={}
    for name,source in files.items():
        _,points,_=expected_positions({"source":source.decode(),"target":local,"family":"SHA-256"})
        direct[name]=points
    matches=collections.Counter(x["file"] for x in summary["findings"] if x["family"]=="SHA-256"
        and x["binding"] and x["provider"]==provider and x["evidenceScope"]=="source-bound"
        and x["file"] in direct and (x["line"],x["column"]) in direct[x["file"]])
    final=sorted(files)[-1]
    _,points,_=expected_positions({"source":files[final].decode(),"target":cross,"family":"SHA-512"})
    caller=sum(x["family"]=="SHA-512" and x["binding"] and x["provider"]==provider and
               x["evidenceScope"]=="source-bound" and x["file"]==final and (x["line"],x["column"]) in points
               for x in summary["findings"])
    return sum(matches.values()),len(matches),all(matches[name]==1 for name in files),caller


def capacity_source_cross(report,files,language):
    if report is None:
        return None
    name=sorted(files)[-1]
    rows=[f for f in report["rows"] if f["file"]==name]
    if len(rows)!=1:
        return None
    target="external_digest" if language=="python" else "externalDigest"
    provider="hashlib" if language=="python" else "node:crypto"
    spans,_,extent=expected_positions({"source":files[name].decode(),"target":target,"family":"SHA-512"})
    return sum(v["family"]=="SHA-512" and v["operation"]=="digest" and v["evidenceTier"]=="source-only"
        and v["provider"]==provider and (v["start"],v["end"])==extent and (v["anchorStart"],v["anchorEnd"]) in spans
        for v in rows[0]["factRows"])


def capacity(args,handle):
    summary={}
    supplementary={}
    for language, counts in (("javascript",[63,64,65]),("python",[127,128,129])):
        code="JS" if language=="javascript" else "PY"
        for n in counts:
            files=capacity_files(language,n)
            rows=[]
            for reverse in (False,True):
                row=measurement(ROOT,files,"default",args,handle,f"CAP-{code}-{n}-{int(reverse)}",
                                reverse=reverse,py=language=="python")
                rows.append(row)
            a,b=rows
            sa,sb=a["reduced"],b["reduced"]
            stable=sa is not None and sa==sb and a["receipt"]["exit"]==b["receipt"]["exit"]
            cap=64 if code=="JS" else 128
            module_count=(sa["jsProjectModules"][0] if sa and len(sa["jsProjectModules"])==1 else
                          sa["pythonProjectModules"] if sa else None)
            # If project metadata suppresses named paths, do not reverse infer private identities.
            named=bool(sa and sa["namedSourceScope"])
            same,distinct,one_each,cross=capacity_site_counts(sa,files,language)
            check={"id":f"CAP-{code}-{n}-CHECK","language":language,"files":n,"cap":cap,
                   "stable":stable,"projectModules":module_count,"knownSameModuleBoundFindings":same,
                   "sameModuleDistinctFiles":distinct,"sameModuleExactlyOneEach":one_each,
                   "knownCrossBoundaryBoundFindings":cross,"namedSourceScope":named,
                   "observedAllBytes": bool(sa and sa["totalFilesScanned"]==n and sa["bytesScanned"]==a["inputBytes"]),
                   "projectModuleCountAsExpected": module_count==min(n,cap),
                   "incompleteWhenAbove": (sa["incomplete"] is True and a["receipt"]["exit"]==2) if sa and n>cap else None,
                   "timesSeconds":[r["receipt"]["elapsedSeconds"] for r in rows],
                   "childSampleRssKiB":[r["receipt"]["sampledPeakChildTreeRssKiB"] for r in rows],
                   "parentSampleRssKiB":[r["receipt"]["sampledPeakParentRssKiB"] for r in rows]}
            summary[code+str(n)]=check
            save_line(handle,check)
            # Optional CLI has independent admission and project semantics. A
            # single bounded process at each full cell (129 rejects) is a
            # scope witness, not a paired timing comparison.
            opt=measurement(ROOT,files,"source-project",args,handle,f"CAP-OPTIONAL-{code}-{n}",py=language=="python")
            so=opt["reduced"]
            finalname=f"f{n-1:03}"+SUFFIX[language]
            rec={"id":f"CAP-OPTIONAL-{code}-{n}-CHECK","fullInputFiles":n,
                 "returnedFiles":so["fileCount"] if so else None,"admittedSourceBytes":so["sourceBytes"] if so else None,
                 "statusCounts":so["statusCounts"] if so else None,"sourceOnlyFacts":so["facts"] if so else None,
                 "crossFileCallerSourceOnlySHA512Facts":capacity_source_cross(so,files,language),"exit":opt["receipt"]["exit"]}
            if n==cap+1:
                isolated=measurement(ROOT,files,"source-isolated",args,handle,f"CAP-OPTIONAL-{code}-{n}-CALLER-ISOLATED",
                    paths=[finalname],py=language=="python")
                iso=isolated["reduced"]
                rec.update({"isolatedCallerFiles":iso["fileCount"] if iso else None,
                    "isolatedCallerCrossFileSourceOnlySHA512Facts":capacity_source_cross(iso,files,language),
                    "isolatedCallerStatusCounts":iso["statusCounts"] if iso else None})
            supplementary[code+str(n)]=rec
            save_line(handle,rec)
    # Optional command cap rejects 129 explicit files; no broad enumeration. Show
    # limited explicit subset recovers usable facts, no false complete graph.
    files=capacity_files("python",129)
    admitted=list(sorted(files))[:127]+[sorted(files)[-1]]
    limited=measurement(ROOT,files,"source-project",args,handle,"CAP-OPTIONAL-128-ADMITTED",paths=admitted)
    rejected=supplementary["PY129"]["returnedFiles"] is None and supplementary["PY129"]["exit"]==2
    full_ok=all(supplementary[k]["returnedFiles"]==supplementary[k]["fullInputFiles"] for k in ("JS63","JS64","JS65","PY127","PY128"))
    ok=rejected and full_ok and limited["reduced"] is not None and limited["reduced"]["fileCount"]==128
    save_line(handle,{"id":"CAP-ADMISSION-CHECK","whole129Rejected":rejected,"fullOptionalCellsReturned":full_ok,
        "explicit128Returned":limited["reduced"] is not None and limited["reduced"]["fileCount"]==128,
        "inputFiles":129,"admittedFiles":128,"casePassed":ok})
    return summary,ok


def task_results(outcomes, controls, caps, admission):
    out={}
    def case_group(task,ids):
        vals=[(outcomes[i]["defaultExpectationMet"],outcomes[i]["optionalExpectationMet"]) for i in ids]
        success=all(a is True and b is True for a,b in vals)
        out[task]={"pass":success,"expected":"all independent sealed case expectations at exact sites on each distinct command",
                   "observed":{i:vals[j] for j,i in enumerate(ids)},"mode":"adapter",
                   "reason":None if success else "some source expectations did not match or command output withheld site authority"}
    if outcomes:
        for task,ids in [
            ("11-01",["PC-H01","PC-H02","PC-J01","PC-J02"]),
            ("11-02",["PC-H03","PC-J03"]),
            ("11-03",["PC-H04","PC-J04"]),
            ("11-04",["PC-H05","PC-J05"]),
            ("11-05",["PC-H06","PC-J06"]),
            ("11-06",["PC-H07","PC-J07","PC-T01","PC-T02"]),
            ("11-07",["PC-J08"]),
            ("11-08",["PC-H08","PC-J09"]),
            ("11-09",["PC-H09","PC-J10","PC-B01","PC-B02","PC-B03"]),
            ("11-10",["PC-H10","PC-J11"])]:
            case_group(task,ids)
        for task,extras in [("11-06",["sameCountDifferentFamilyDetected"]),
                            ("11-08",["literalFalseBindingRejected","wrongWholeCallExtentRejected"]),
                            ("11-09",["missingParserExplicit"])]:
            out[task]["observed"].update({k:controls[k] for k in extras})
            out[task]["pass"]=out[task]["pass"] and all(controls[k] is True for k in extras)
        for t,k in [("11-11","nonExecutionWitness"),("11-12","dependencyOrderStable")]:
            out[t]={"pass":controls[k],"expected":k,"observed":controls[k],"mode":"adapter" if t=="11-11" else "native"}
    if caps:
        for t,c in zip([f"12-{i:02}" for i in range(1,7)],["JS63","JS64","JS65","PY127","PY128","PY129"]):
            a=caps[c]
            ok=a["observedAllBytes"] and a["projectModuleCountAsExpected"] and (a["incompleteWhenAbove"] is not False)
            out[t]={"pass":ok,"expected":"exact staged file count/byte coverage; capped project module count; incomplete above cap",
                    "observed":{k:a[k] for k in ("files","projectModules","observedAllBytes","incompleteWhenAbove")},"mode":"measurement"}
        below=[caps[c] for c in ["JS63","JS64","PY127","PY128"]]
        above=[caps[c] for c in ["JS65","PY129"]]
        out["12-07"]={"pass":all(c["sameModuleExactlyOneEach"] is True for c in below),
             "expected":"one same-module source-bound SHA256 observation per file below project caps",
             "observed":{c["id"]:c["knownSameModuleBoundFindings"] for c in below},"mode":"adapter"}
        out["12-08"]={"pass":all(c["knownCrossBoundaryBoundFindings"]==1 for c in below) and all(c["knownCrossBoundaryBoundFindings"]==0 for c in above),
             "expected":"caller-bound sha512 cross-file observation below caps, no definite cross-file binding above",
             "observed":{c["id"]:c["knownCrossBoundaryBoundFindings"] for c in below+above},"mode":"adapter",
             "reason":"null indicates product privacy suppression, not absence"}
        out["12-09"]={"pass":all(c["stable"] for c in caps.values()),"expected":"same reduced observations, reported reduced-row/syntax order digests and exit when reversing file creation order",
             "observed":{c["id"]:c["stable"] for c in caps.values()},"mode":"measurement"}
        out["12-10"]={"pass":all(len(c["timesSeconds"])==2 and min(c["timesSeconds"])>0 for c in caps.values()),
             "expected":"two actual elapsed times per independent-process cell","observed":{c["id"]:c["timesSeconds"] for c in caps.values()},"mode":"measurement"}
        out["12-11"]={"pass":all(all(v is not None and v>0 for v in c["childSampleRssKiB"]+c["parentSampleRssKiB"]) for c in caps.values()),
             "expected":"sample own parent RSS and descendant-tree RSS for both runs; distinguish sampled RSS from hard peak",
             "observed":{"sampledChild":{c["id"]:c["childSampleRssKiB"] for c in caps.values()},
                         "sampledParent":{c["id"]:c["parentSampleRssKiB"] for c in caps.values()}},"mode":"measurement"}
        out["12-12"]={"pass":bool(admission),"expected":"129 explicit optional files rejected, exact 128-file subset returns partial report",
             "observed":bool(admission),"mode":"native"}
    return out


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True,help="fresh external evidence file")
    p.add_argument("--runtime",type=Path,default=ROOT,help="trusted supplied parser kit root")
    p.add_argument("--timeout",type=int,default=120)
    p.add_argument("--phase",choices=("all","challenge","capacity"),default="all")
    args=p.parse_args()
    assert 2<=args.timeout<=180,"bounded timeout"
    out=args.output.resolve()
    assert not out.is_relative_to(ROOT) and not out.exists(),"fresh external output only"
    # Explicit runtime identity; no dependency installation or environment probing.
    runtime=args.runtime.resolve()
    assert (runtime/"node_modules/typescript/package.json").is_file()
    assert not any("holdout" in part.casefold() or "freeze" in part.casefold() for part in out.parts),"protected output name"
    assert not any(out.is_relative_to(ROOT.parent / name) for name in ("input","p3-clean")),"immutable output location"
    out.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    # Output contains reduced rows only. All raw command output remains in process memory.
    outcomes={};controls={};caps={};admission=None
    fd=os.open(out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as handle:
        save_line(handle,{"id":"P3-CHALLENGE-RUNTIME","node":subprocess.check_output([NODE,"--version"],text=True).strip(),
            "python":sys.version.split()[0],"platform":sys.platform,"typescript":json.loads((runtime/"node_modules/typescript/package.json").read_text())["version"],
            "ajv":json.loads((runtime/"node_modules/ajv/package.json").read_text())["version"],"oracleSha256":ORACLE_SHA,
            "limits":{"stdoutBytes":CAPTURE_BYTES,"stderrBytes":DIAGNOSTIC_BYTES,"seconds":args.timeout}})
        if args.phase in ("all","challenge"):
            outcomes,controls=challenge(args,handle)
        if args.phase in ("all","capacity"):
            caps,admission=capacity(args,handle)
        result=task_results(outcomes,controls,caps,admission)
        save_line(handle,{"id":"P3-TASK-RESULTS","tests":result})
    bad=[k for k,v in result.items() if not v["pass"]]
    print(json.dumps({"checks":len(result),"passes":len(result)-len(bad),"nonpasses":bad},sort_keys=True))
    return 1 if bad else 0


if __name__=="__main__":
    raise SystemExit(main())

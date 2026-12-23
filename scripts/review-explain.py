"""Trusted offline review helper. Never execute anything from an incoming archive.
Checks consistency, not authorship, release approval or independent human review.
Run only on explicitly approved disposable scoped source trees.
"""
import argparse, collections, csv, hashlib, io, json, os, pathlib, platform, re, shutil, stat, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path
ROOT=P(__file__).resolve().parents[1]
BASE="749c68003d97f42256fb91e54ab37416243e8936"
BASE_PATCH="51048c86d6b131aaeb085a47f32cc707874932b43e551e24e8d171502211cf1d"
SCOPE="scripts/fixtures/coverage-execution-scope.txt"
LIMIT=64_000_000
FILE_LIMIT=8*1024*1024
MEMBERS={"explain.delta.patch":"delta","review.md":"review","results.json":"results","scenarios.csv":"scenarios","challenge.json":"challenge","explanation.json":"explanation","ledger.json":"ledger"}
BASE_MEMBERS={"pair-base.patch","pair-base.json","SPRINT.md","windows-browser.json","windows-challenge.json","windows-results.json","windows-scenarios.csv","example-v2.json","example-manifest.json","windows-demo.json","windows-mini.json","windows-audit.json","triage.py","reference.json"}
PQ_BASE_PATCH="9352ff64ede5eaaf2ec8f489699e29543d52d16798c0a2a8e528508e6a81984f"
PQ_BASE_MANIFEST="54e0b2fc5a6eb470dfe69d35f8b65b4fb334f9ce7ada3d4cb790681ae955f724"
PQ_MEMBERS={k:v for k,v in MEMBERS.items() if k not in ("explain.delta.patch","explanation.json")}
PQ_MEMBERS.update({"pq.delta.patch":"delta","inventory.json":"inventory"})
PQ_BASE_MEMBERS={"explain-base.patch","explain-base.json","SPRINT.md","reference.json","triage.py","windows-browser.json","windows-results.json","windows-scenarios.csv","windows-cli-retry.json","example-v2.json"}
ROOTS_BASE_PATCH="24ffd4df0c65869550be5ba4c403b649193a673f1a7bb8821aeea4a86dba228f"
ROOTS_BASE_MANIFEST="b1f23cf9fef84901f3442c74b74b1cdf21127f7ff75637280ce7000af83b31e0"
ROOTS_MEMBERS={k:v for k,v in MEMBERS.items() if k not in ("explain.delta.patch","explanation.json")}
ROOTS_MEMBERS.update({"roots.delta.patch":"delta","resolution.json":"resolution"})
ROOTS_BASE_MEMBERS={"pq-base.patch","pq-base.json","SPRINT.md","extra.json","shadow.json","layouts.json","triage.py","windows-browser.json","windows-worker.json","windows-node.json","windows-schema.json","windows-scoring.json","windows-cli.json","windows-report.json","windows-transport.json","windows-projection.json","windows-results.json","windows-scenarios.csv","windows-audit.json"}
ROOTS_GATE_TOTALS={"config":42,"python":57,"node":78,"report":23,"cli":13,"independent":120,"schema":7,"receipt-controls":18}
ROOTS_BROWSER_IDS={"file-import","global-coverage-filter","restricted-invalid-cancel-overlap","restricted-download","offline-privacy","keyboard-clear","viewport-320","measured-200-percent-zoom"}
ROOTS_REQUIRED_GATES={"roots-config","roots-python","roots-node","roots-report","roots-cli","roots-independent","roots-reviewer","roots-receipt-controls","roots-schema","roots-browser"}
FIELD_BASE_PATCH="f80ae73e30b1dd40965c20db58d141543bf32203eb7413790d4ebf7cdf784cc6"
FIELD_BASE_MANIFEST="a3bf54d8434d9a47924b3c15dda1da5c6d5ccb617ccf302304822e1dac1c0afa"
FIELD_SOURCE_INDEX="143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a"
FIELD_SOURCE_ARCHIVE="8cffab14c2eea9fc340f7e2010e75b85cb510e07c1af7f75a76a5911030e8609"
FIELD_QUEUE_SHA="2468369d673a6786fb7f79cf9edd063adc492f1230cee2ddcba483cb11c282b7"
FIELD_SOURCE_FIRST_PLAN="33083f4771ea55c0ff4740b6d3cd3f18320a149c8bf5bb5208e85b1ffa510c3e"
FIELD_SOURCE_FIRST_PLAN_CANONICAL="462c899d839bde5327c442adc70828e05b64d6df29902dfbfe3cd8b690b845e2"
FIELD_SOURCE_FIRST_LABELS="e4dbec5924254a1b85c1cbe023cb2cca7f85a3fb0a3e79f8cf5ee5bf6ea94424"
FIELD_SOURCE_FIRST_LABELS_CANONICAL="ce68c6e01ba07fa81f4d97cf3b1b3bca1260cff1075a3173323875c6eaeab466"
FIELD_PLAN="bf6c1637e9d87c0660de37fad8036905bb1d720b8f6f2422c2abb42f5409b54f"
FIELD_MEMBERS={k:v for k,v in MEMBERS.items() if k not in ("explain.delta.patch","explanation.json")}
FIELD_MEMBERS.update({"field.delta.patch":"delta","accuracy.json":"accuracy"})
FIELD_BASE_MEMBERS={"source-index.json","compact.py","reference.json","queue_check.py","queue.json","triage.py","roots-base.json","roots-base.patch","SPRINT.md","development-sources.zip","baseline-metrics.json","REVIEW.txt","SHA256SUMS"}
FIELD_BASE_DIGESTS={
    "source-index.json":FIELD_SOURCE_INDEX,"development-sources.zip":FIELD_SOURCE_ARCHIVE,
    "roots-base.patch":FIELD_BASE_PATCH,"roots-base.json":FIELD_BASE_MANIFEST,"queue.json":FIELD_QUEUE_SHA,
    "compact.py":"b75b73ee019debd60320ae36133de13c3f1a46f2acc038aa1d82d67f90ec8662",
    "reference.json":"0c12b21fa5cca3b16c2d6d863c3d925698be4edf9d6e52bd2dc9cdcd89a2a814",
    "queue_check.py":"ab4252436cc513e3d5213273215468d97672a071e96d9a864b361c26129cd24d",
    "triage.py":"e6093460e3dd77657907f04e1fef70e9ca5bfc7d82ecedee47687a88f367733e",
    "SPRINT.md":"36377ebd7f6fbdd931c1d48057a341568dea06b91392c88731e4bc5efa71fe0b",
    "baseline-metrics.json":"b2f79160e26da288748993891bcd7a56172fd6d903c9ba396d56be723c8b64c0",
    "REVIEW.txt":"bea9190de205969e78b044c9729882b9bdd6d517829a26001b37e8ddabfb72ba",
    "SHA256SUMS":"b5cbb6c3fa15a274f38c46469736b95b50915c2933247f0f5208d6e97aa65e9a",
}
FIELD_GATE_TOTALS={"field-evaluator":13,"field-purpose":14,"field-python-digest":18,"field-python-nested":20,"field-python-pyca":16,"field-pyca-polymorphic":8,"field-pyca-buffer":8,"field-node":34,"field-challenge":120,"field-receipt-controls":8}
FIELD_REQUIRED_GATES={*FIELD_GATE_TOTALS,"field-reviewer"}
CLOSURE_BASE_PATCH="bfd84babb54b7474fc9f53bc30e1b6a23b8febb7868dad841c6087027f078c3c"
CLOSURE_BASE_MANIFEST="31777e7078dabd279cedd220cffefc1bb93ab13ea64faca8af14a6c2772f1f40"
CLOSURE_MEMBERS={k:v for k,v in MEMBERS.items() if k not in ("explain.delta.patch","explanation.json")}
CLOSURE_MEMBERS.update({"closure.delta.patch":"delta","accuracy.json":"accuracy"})
CLOSURE_BASE_DIGESTS={
    "AUDIT.md": "c86653a3d9795632ab624fbda2fae826752421120f971038ce98da4830eb1cd4",
    "SHA256SUMS": "c0d04caae073a953a03f697274544f3ff10ee264bc3adeb38ad21e20c04c49c9",
    "SPRINT.md": "89ecc49d76444a91fdbf1a0703bdb2998a5c3c66bee8bf48fd74e986a771f143",
    "compact.py": "b75b73ee019debd60320ae36133de13c3f1a46f2acc038aa1d82d67f90ec8662",
    "development-sources.zip": "8cffab14c2eea9fc340f7e2010e75b85cb510e07c1af7f75a76a5911030e8609",
    "field-base.json": "31777e7078dabd279cedd220cffefc1bb93ab13ea64faca8af14a6c2772f1f40",
    "field-base.patch": "bfd84babb54b7474fc9f53bc30e1b6a23b8febb7868dad841c6087027f078c3c",
    "labels.json": "e4dbec5924254a1b85c1cbe023cb2cca7f85a3fb0a3e79f8cf5ee5bf6ea94424",
    "original-reviews.json": "37d4ea726b49866ea5800e08a9f909d402e804a700f8672afc5ee9a0a42ff6ca",
    "queue.json": "2468369d673a6786fb7f79cf9edd063adc492f1230cee2ddcba483cb11c282b7",
    "queue_check.py": "ab4252436cc513e3d5213273215468d97672a071e96d9a864b361c26129cd24d",
    "reference.json": "0c12b21fa5cca3b16c2d6d863c3d925698be4edf9d6e52bd2dc9cdcd89a2a814",
    "source-index.json": "143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a",
    "triage.py": "f16440c739b3d560ad19cec02119535efeb6b062751d4bd7058a26a0e506bfc3",
    "windows-after-metrics.json": "88ac517182d52760056fe671c83d8e346cb1d2844c147088ea013a3ddc458df8",
    "windows-api.json": "c4f46f3f3d804aa78f643a27ad4ba05c327623cf91507bb0d6417a8a0ffddc64",
    "windows-before-metrics.json": "e107ffe750d2646f37d73f716fe2ba3c032b7d1bb7a0ee26e935770452c82ffb",
    "windows-challenge.json": "e54264bef0e7ff67e43a7fbe9c7ad3f620c3533dd42f28a116fdfc6eba3f1db5",
    "windows-digest.json": "1b0f85f0487aef2be860fd2f6a57f94824dbb36973fbdbcb987006d80e8569de"
}
CLOSURE_BASE_MEMBERS=set(CLOSURE_BASE_DIGESTS)
CLOSURE_RUBRIC_SAFE_SHA="030cc32f0b52c43be29c11259b1e3684e3f38d6570e419e8721f94bb686c8dc6"
CLOSURE_RUBRIC_CANONICAL="817cf83a5c7618a21f1bfd2ef460abe23663fdb894ee2f26e077c03eb94c594d"
CLOSURE_RUBRIC_ORIGINAL_SHA="bed140c73919023c11a4bda5092cb60f87df7885fdcbc90183ba71a1968277d0"
CLOSURE_LEAD_PLAN_SHA="e1c4ea4d73d051783c28ce719c61443a22a6ea6a116970ede238a903b4e3ce61"
CLOSURE_JS_PLAN_SHA="0c18d49c1c48378a9e270b8080ffa0a2aab6d0c4f39fd743e236d9a98876f86f"
CLOSURE_SUPPLEMENTAL_PLAN_SHA="7a182c68a0f8d82e653df01ec38b3fe709532caa047efedec7f622c04ac8363c"
CLOSURE_GATE_TOTALS={"closure-lead":68,"closure-js":28,"closure-js-pure":35,"closure-js-crosswalk":16,"closure-entrypoint":1}
CLOSURE_REQUIRED_GATES={*CLOSURE_GATE_TOTALS,"closure-reviewer"}
VERSION="explain-review-5"
PRIOR_VERSION="explain-review-4"
RECEIPT_VERSIONS=(VERSION,PRIOR_VERSION,"explain-review-3","explain-review-2","explain-review-1")
# Core gates that the strict command must emit even when dependencies are absent.
PQ_MANDATORY_GATES={"coverage-identity-controls","coverage-mixed-transport-controls","strict-evidence-verifier","strict-site-matcher","evaluator-negative-controls","registry-negative-controls","development-registry","combined-development","explain-reviewer-controls","explain-ledger-controls","explain-ledger","pair-installed-mini-apps","pair-generated-browser","explain-supplement","lint","typecheck","webpack",
    "pq-python-worker","pq-node-parser","pq-report-controls","pq-cli-controls","pq-score-controls","pq-independent-worker","pq-independent-report","pq-independent-cli","pq-viewer-static","pq-viewer-browser","pq-reviewer-controls","pq-installed-schema","pq-installed-score-web"}
class ReviewError(ValueError): pass
def check(ok,code):
    if not ok: raise ReviewError(code)
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
def obj(pairs):
    d=dict(pairs);check(len(d)==len(pairs),"duplicate-json-key");return d
def decode(b):
    check(len(b)<=FILE_LIMIT,"json-budget")
    try:return json.loads(b.decode("utf8","strict"),object_pairs_hook=obj,parse_constant=lambda _:check(False,"nonfinite-json"),parse_float=finite_float)
    except (UnicodeError,json.JSONDecodeError,RecursionError,OverflowError):raise ReviewError("invalid-json") from None
def finite_float(s):
    import math
    f=float(s);check(math.isfinite(f),"nonfinite-json");return f
def hex64(s):return isinstance(s,str) and bool(re.fullmatch("[0-9a-f]{64}",s))
def path_ok(n):
    return isinstance(n,str) and bool(re.fullmatch(r"[A-Za-z0-9_./@+-]+",n)) and all(x not in ("",".","..",".git","node_modules","__pycache__","evaluation") and not x.startswith(".qs-") for x in n.casefold().split("/")) and not any(x in n.casefold() for x in ("holdout","reserved","reviewer-draft","private-project","frozen-evaluation"))
def unique(xs):return len(xs)==len(set(xs))
def readfile(p,cap=FILE_LIMIT):
    check(not p.is_symlink() and p.is_file() and p.stat().st_size<=cap,"file-budget")
    with p.open("rb") as f:b=f.read(cap+1)
    check(len(b)<=cap,"file-budget");return b
def readzip(p,expected):
    check(not p.is_symlink() and p.is_file() and p.stat().st_size<=LIMIT,"archive-budget")
    try:
        with zipfile.ZipFile(p) as z:
            items=z.infolist(); names=[x.filename for x in items]
            check(0<len(items)<=32 and sum(x.file_size for x in items)<=LIMIT,"archive-budget")
            check(unique([n.casefold() for n in names]),"duplicate-member")
            check(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}",n) for n in names),"unsafe-member")
            check(set(names)==set(expected),"wrong-member-set")
            check(all(not i.is_dir() and (i.external_attr>>16)&0o170000 in (0,stat.S_IFREG) and i.file_size<=FILE_LIMIT and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and not i.flag_bits&1 for i in items),"unsupported-member")
            out={}
            for i in items:
                with z.open(i) as f:b=f.read(i.file_size+1)
                check(len(b)==i.file_size,"truncated-member");out[i.filename]=b
            return out
    except (zipfile.BadZipFile,OSError,RuntimeError,EOFError):raise ReviewError("corrupt-archive") from None
def patch_paths(data):
    try:s=data.decode("utf8","strict")
    except UnicodeError:raise ReviewError("patch-encoding") from None
    check(s.endswith("\n") and "\r" not in s and "\x00" not in s,"patch-encoding")
    blocks=re.split(r"(?m)^diff --git ",s)
    check(blocks[0]=="" and len(blocks)>1,"patch-header")
    out={}
    for block in blocks[1:]:
        lines=block.splitlines();h=re.fullmatch(r"a/(\S+) b/(\S+)",lines[0]);check(h and h[1]==h[2] and path_ok(h[1]),"patch-path")
        n=h[1];check(n.casefold() not in {x.casefold() for x in out},"duplicate-path")
        old=new=False;kind="modify";pos=1
        if pos<len(lines) and lines[pos] in ("new file mode 100644","deleted file mode 100644"):
            kind="add" if lines[pos].startswith("new") else "delete";pos+=1
        if pos<len(lines) and re.fullmatch(r"index [0-9a-f]+\.\.[0-9a-f]+(?: 100644)?",lines[pos]):pos+=1
        check(pos+2<len(lines),"patch-headers")
        check(lines[pos]==("--- /dev/null" if kind=="add" else "--- a/"+n) and lines[pos+1]==("+++ /dev/null" if kind=="delete" else "+++ b/"+n),"patch-headers");pos+=2
        while pos<len(lines):
            hh=re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*",lines[pos]);check(hh,"patch-hunk");pos+=1
            a=int(hh[2] or 1);b=int(hh[4] or 1)
            while a or b:
                check(pos<len(lines) and lines[pos][:1] in (" ","+","-"),"patch-hunk")
                tag=lines[pos][0];a-=tag!="+";b-=tag!="-";check(a>=0 and b>=0,"patch-hunk");pos+=1
                if pos<len(lines) and lines[pos]=="\\ No newline at end of file":pos+=1
        out[n]=kind
    return out
def verified_manifest(m,bm,patch):
    check(isinstance(m,dict) and isinstance(bm,dict) and m.get("baseSha")==bm.get("baseSha")==BASE,"base-mismatch")
    check(hex64(m.get("baselinePatchSha256")) and m["baselinePatchSha256"]==bm.get("patchSha256"),"baseline-digest")
    rows=m.get("files");check(isinstance(rows,list) and 0<len(rows)<=1000,"file-count")
    out={}
    for row in rows:
        check(isinstance(row,dict) and set(row)=={"path","beforeSha256","afterSha256"},"file-row")
        n,a,c=row["path"],row["beforeSha256"],row["afterSha256"]
        check(path_ok(n) and n.casefold() not in {x.casefold() for x in out},"file-path")
        check(a!=c and (a is None or hex64(a)) and (c is None or hex64(c)),"file-digest")
        if n in bm["files"]:check(a==bm["files"][n],"before-digest")
        out[n]=("add" if a is None else "delete" if c is None else "modify")
    check(hex64(m.get("deltaSha256")) and sha(patch)==m["deltaSha256"],"delta-digest")
    check(out==patch_paths(patch),"patch-membership")
    return out
def validate_registry(r,csv_bytes,manifest):
    check(isinstance(r,dict) and r.get("revision")==manifest["deltaSha256"],"registry-revision")
    ex=r.get("execution");check(isinstance(ex,dict),"registry-execution")
    art=ex.get("artifacts");check(isinstance(art,dict) and art.get("deltaSha256")==manifest["deltaSha256"] and art.get("baselinePatchSha256")==manifest["baselinePatchSha256"],"registry-binding")
    cases=r.get("cases");check(isinstance(cases,list) and 0<len(cases)<=10000 and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("status") in ("pass","fail","skipped","disputed","duplicate","unusable") for x in cases),"registry-cases")
    ids=[x["id"] for x in cases];check(unique(ids),"registry-duplicates")
    totals=r.get("totals");check(isinstance(totals,dict),"registry-totals")
    statuses=collections.Counter(x["status"] for x in cases)
    for status,key in (("pass","passed"),("fail","failed"),("skipped","skipped"),("disputed","disputed"),("duplicate","duplicates"),("unusable","unusable")):
        check(type(totals.get(key)) is int and totals[key]==statuses[status],"registry-totals")
    reader=csv.DictReader(io.StringIO(csv_bytes.decode("utf8","strict")));rows=list(reader)
    check(len(rows)==len(cases) and unique([x.get("id") for x in rows]) and {x.get("id"):x.get("status") for x in rows}=={x["id"]:x["status"] for x in cases},"registry-csv")
def validate_workflow_ledger(wf,registry):
    records=wf.get("records")
    check(isinstance(records,list) and len(records)==101 and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("status") in ("pass","fail","skip","disputed") and isinstance(x.get("fidelity"),str) for x in records),"workflow-ledger")
    check(unique([x["id"] for x in records]),"workflow-duplicate")
    check(wf.get("candidate")==registry["execution"]["contentSha256"] and hex64(wf.get("planSha256")),"workflow-binding")
    check(wf.get("counts")==dict(collections.Counter(x["status"] for x in records)),"workflow-totals")
    check(wf.get("fidelityCounts")=={k:dict(collections.Counter(x["status"] for x in records if x["fidelity"]==k)) for k in sorted({x["fidelity"] for x in records})},"workflow-fidelity")
    # Recompute against the already-reviewed local module; do not import archive bytes.
    import runpy
    engine=runpy.run_path(str(ROOT/"scripts/explain-ledger.py"))
    runtime=wf["receipts"]["original"]["runtime"]
    check(isinstance(runtime,str) and bool(re.fullmatch(r"v\d+\.\d+\.\d+",runtime)),"workflow-runtime")
    check(engine["combine"](wf["receipts"],wf["candidate"],wf["run"],runtime,ROOT)==wf,"workflow-recompute")
def validate_challenge(c,registry,manifest,trusted_plan=None):
    check(isinstance(c,dict),"challenge-shape")
    check(c.get("deltaSha256")==manifest["deltaSha256"],"challenge-delta")
    trusted=trusted_plan if trusted_plan is not None else readfile(ROOT/"scripts/explanation-challenge-plan.json")
    digest=sha(trusted);plan=decode(trusted)
    check(c.get("planSha256")==digest and c.get("preregisteredPlan")==plan,"challenge-plan")
    cases=plan.get("cases");check(isinstance(cases,list) and len(cases)>=48 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in cases),"challenge-plan-ids")
    ids=[x["id"] for x in cases];check(unique(ids),"challenge-plan-ids")
    for key in ("firstRun","finalRun"):
        claim=c.get(key);check(isinstance(claim,dict) and claim.get("planSha256")==digest and isinstance(claim.get("results"),list) and len(claim["results"])==len(ids) and set(x.get("id") for x in claim["results"])==set(ids),"challenge-receipt-plan")
    for k,v in c.items():
        if not isinstance(v,dict) or not isinstance(v.get("results"),list) or "counts" not in v:continue
        rows=v["results"]
        check(all(isinstance(x,dict) and isinstance(x.get("id"),str) and isinstance(x.get("status"),str) for x in rows) and unique([x["id"] for x in rows]),"challenge-duplicate")
        counts=collections.Counter(x["status"] for x in rows)
        cv=v["counts"];check(isinstance(cv,dict) and all(type(n)is int and n>=0 and n==counts[state] for state,n in cv.items()) and sum(cv.values())==len(rows),"challenge-counts")
def validate_pq_challenge(c,manifest,trusted_plan=None):
    check(isinstance(c,dict) and c.get("deltaSha256")==manifest["deltaSha256"],"challenge-delta")
    trusted=trusted_plan if trusted_plan is not None else readfile(ROOT/"scripts/pq-challenge-plan.json")
    digest=sha(trusted);plan=decode(trusted)
    check(c.get("planSha256")==digest and c.get("preregisteredPlan")==plan,"challenge-plan")
    cases=plan.get("decision_units")
    check(isinstance(cases,list) and 96<=len(cases)<=1000 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in cases),"challenge-plan-ids")
    by_id={x["id"]:x for x in cases}
    check(len(by_id)==len(cases),"challenge-plan-ids")
    for key in ("firstRun","finalRun"):
        claim=c.get(key);check(isinstance(claim,dict) and claim.get("planSha256")==digest,"challenge-receipt-plan")
        rows=claim.get("results")
        check(isinstance(rows,list) and len(rows)==len(cases) and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("state") in ("pass","fail","skip","disputed") for x in rows),"challenge-receipt-plan")
        check({x["id"] for x in rows}==set(by_id),"challenge-receipt-plan")
        policies={"PY":{"native-python"},"JS":{"native-node-parser"},"X":{"native-python","native-node-parser","mixed-native"},"S":{"native-type-strip","native-cli"},"D":{"native-type-strip","native-cli"},"W":{"native-cli","native-type-strip","integration-receipt"}}
        for row in rows:
            case=by_id[row["id"]]
            allowed=policies.get(case.get("partition"))
            check(allowed is not None,"challenge-partition")
            if row["state"]=="skip":
                actual=row.get("actual")
                reason=row.get("reason") or (actual.get("reason") or actual.get("reasons") if isinstance(actual,dict) else None)
                check(row.get("fidelity")=="unavailable" and bool(reason),"challenge-lane")
            else:
                check(row.get("fidelity") in allowed,"challenge-lane")
        counts=claim.get("counts")
        expected=collections.Counter(x["state"] for x in rows)
        check(isinstance(counts,dict) and all(type(n)is int and n>=0 and n==expected[k] for k,n in counts.items()) and sum(counts.values())==len(rows),"challenge-counts")
def validate_pq_ledger(ledger,registry,manifest,stage_count=42):
    check(isinstance(ledger,dict) and ledger.get("deltaSha256")==manifest["deltaSha256"],"ledger-delta")
    strict=ledger.get("strictReceipt")
    check(isinstance(strict,dict),"strict-receipt")
    rows,_=rows_from(strict)
    if strict.get("version") in RECEIPT_VERSIONS:
        check(strict.get("mode")=="strict" and strict.get("candidate")==strict.get("postCandidate")==registry["execution"]["contentSha256"] and strict.get("reused")==0,"stale-receipt")
    check(PQ_MANDATORY_GATES<=set(rows),"mandatory-gate-missing")
    pq_gates={"pq-node-parser":32,"pq-independent-worker":64,"pq-independent-report":26,"pq-independent-cli":12,"pq-installed-schema":9}
    def count_states(value,total):
        check(isinstance(value,dict) and set(value)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 for n in value.values()) and sum(value.values())==total,"pq-gate-counts")
        return collections.Counter(value)
    for gate,total in pq_gates.items():
        row=rows[gate]
        if "pqCounts" not in row:
            check(row["state"] in ("skipped","fail") and row["exit"]!=0,"pq-gate-counts")
            continue
        counts=count_states(row["pqCounts"],total)
        if gate=="pq-independent-worker":counts+=count_states(row.get("miniCounts"),12)
        if gate=="pq-node-parser" and "extensionCounts" in row:counts+=count_states(row["extensionCounts"],6)
        expected="fail" if counts["fail"] else "skipped" if counts["skip"] or counts["disputed"] else "pass"
        check(row["state"]==expected,"pq-gate-counts")
    content=registry["execution"]["contentSha256"]
    parent=rows["explain-ledger"]
    check(parent.get("candidate")==content,"stale-receipt")
    wf=ledger.get("workflowLedger")
    check(isinstance(wf,dict) and ("workflowLedger" not in strict or strict["workflowLedger"]==wf),"workflow-ledger-missing")
    validate_workflow_ledger(wf,registry)
    check(parent.get("challengeCases")==[{"id":x["id"],"status":x["status"],"fidelity":x["fidelity"]} for x in wf["records"]] and parent.get("nestedCounts")==wf["counts"],"receipt-lane")
    expected_parent=1 if wf["counts"].get("fail") else 2 if wf["counts"].get("skip") else 0
    check(parent["exit"]==expected_parent and parent["state"]=={0:"pass",1:"fail",2:"skipped"}[expected_parent],"receipt-lane")
    for k,lane in (("pair-native-test-review-pair-challenge.ts","original"),("pair-installed-mini-apps","installed"),("pair-generated-browser","browser"),("explain-supplement","supplement")):
        check(k in rows and rows[k].get("sharedExecution")=="explain-ledger" and rows[k].get("candidate")==content,"receipt-lane")
        wrapped=wf["receipts"][lane]
        raw=wrapped["receipt"];code=wrapped["exit"]
        state="skipped" if lane=="original" and code==0 and raw["counts"].get("skip") else {0:"pass",1:"fail",2:"skipped"}[code]
        check(rows[k]["exit"]==code and rows[k]["state"]==state,"receipt-lane")
        if lane in ("original","supplement"):
            check(rows[k].get("challengeCases") in (raw["results"],[{key:x[key] for key in ("id","status","fidelity") if key in x} for x in raw["results"]]),"receipt-lane")
        elif lane=="browser":
            check(rows[k].get("browserCases") in (raw["results"],[{key:x[key] for key in ("id","status")} for x in raw["results"]]),"receipt-lane")
        else:
            check(rows[k].get("projectCounts")==raw["projectCounts"] and rows[k].get("reports")==raw["reports"],"receipt-lane")
    acceptance=ledger.get("acceptance")
    check(isinstance(acceptance,list) and len(acceptance)==stage_count and all(isinstance(x,dict) and type(x.get("stage")) is int and isinstance(x.get("status"),str) for x in acceptance) and {x["stage"] for x in acceptance}==set(range(1,stage_count+1)),"stage-acceptance")
def validate_roots_challenge(c,manifest,trusted_plan=None):
    check(isinstance(c,dict) and c.get("deltaSha256")==manifest["deltaSha256"],"challenge-delta")
    trusted=trusted_plan if trusted_plan is not None else readfile(ROOT/"scripts/projectroots-challenge-plan.json")
    digest=sha(trusted);plan=decode(trusted)
    check(c.get("planSha256")==digest and c.get("preregisteredPlan")==plan,"challenge-plan")
    cases=plan.get("decision_units")
    check(isinstance(cases,list) and 120<=len(cases)<=1000 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in cases),"challenge-plan-ids")
    by_id={x["id"]:x for x in cases}
    check(len(by_id)==len(cases),"challenge-plan-ids")
    check(collections.Counter(x.get("partition") for x in cases)=={"PY":30,"JS":30,"X":20,"B":12,"G":12,"C":8,"W":8},"challenge-partition")
    minis=plan.get("mini_projects")
    check(isinstance(minis,list) and len(minis)==18 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in minis) and unique([x["id"] for x in minis]),"challenge-mini-plan")
    mini_by_id={x["id"]:x for x in minis}
    check(all(x.get("sourceCase") in by_id for x in minis),"challenge-mini-plan")
    for key in ("firstRun","finalRun"):
        claim=c.get(key);check(isinstance(claim,dict) and claim.get("planSha256")==digest,"challenge-receipt-plan")
        rows=claim.get("results")
        check(isinstance(rows,list) and len(rows)==len(cases) and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("state") in ("pass","fail","skip","disputed") for x in rows),"challenge-receipt-plan")
        check({x["id"] for x in rows}==set(by_id),"challenge-receipt-plan")
        policies={"PY":{"native-python"},"JS":{"native-node-parser"},"X":{"native-python","native-node-parser","mixed-native"},"B":{"native-python","native-type-strip","native-cli"},"G":{"native-type-strip","native-cli"},"C":{"native-type-strip","native-cli"},"W":{"native-cli","native-type-strip","integration-receipt","native-browser"}}
        for row in rows:
            original=by_id[row["id"]];partition=original.get("partition")
            allowed=policies.get(partition)
            check(allowed is not None,"challenge-partition")
            if partition in ("PY","JS","X","B") and original.get("expectedCoverage")!="workflow-control":
                check(row.get("expected")=={"facts":original.get("expectedFacts"),"coverage":original.get("expectedCoverage")},"challenge-oracle")
            elif isinstance(original.get("behavior"),str):
                check(row.get("expected")==original["behavior"],"challenge-oracle")
            if row["state"]=="skip":
                actual=row.get("actual")
                reason=row.get("reason") or (actual.get("reason") or actual.get("reasons") if isinstance(actual,dict) else None)
                check(row.get("fidelity")=="unavailable" and bool(reason),"challenge-lane")
            else:
                check(row.get("fidelity") in allowed,"challenge-lane")
        mini_rows=claim.get("miniProjects")
        check(isinstance(mini_rows,list) and len(mini_rows)==18 and all(isinstance(x,dict) and x.get("state") in ("pass","fail","skip","disputed") and isinstance(x.get("id"),str) for x in mini_rows) and {x["id"] for x in mini_rows}==set(mini_by_id),"challenge-mini-receipt")
        for row in mini_rows:
            original=mini_by_id[row["id"]];allowed=policies[by_id[original["sourceCase"]]["partition"]]
            check(row.get("expected")=={"facts":original.get("expectedFacts"),"coverage":original.get("expectedCoverage")},"challenge-oracle")
            if row["state"]=="skip":
                actual=row.get("actual")
                reason=row.get("reason") or (actual.get("reason") or actual.get("reasons") if isinstance(actual,dict) else None)
                check(row.get("fidelity")=="unavailable" and bool(reason),"challenge-lane")
            else:check(row.get("fidelity") in allowed,"challenge-lane")
        mini_counts=claim.get("miniCounts");measured_mini=collections.Counter(x["state"] for x in mini_rows)
        check(isinstance(mini_counts,dict) and set(mini_counts)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 and n==measured_mini[k] for k,n in mini_counts.items()) and sum(mini_counts.values())==18,"challenge-mini-counts")
        counts=claim.get("counts");expected=collections.Counter(x["state"] for x in rows)
        check(isinstance(counts,dict) and set(counts)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 and n==expected[k] for k,n in counts.items()) and sum(counts.values())==len(rows),"challenge-counts")
def validate_roots_ledger(ledger,registry,manifest,stage_count=42):
    validate_pq_ledger(ledger,registry,manifest,stage_count)
    rows,_=rows_from(ledger["strictReceipt"])
    check(ROOTS_REQUIRED_GATES<=set(rows),"mandatory-gate-missing")
    # Cardinalities are fixed by the reviewed local gate plan. The producer
    # independently verifies exact child IDs before accepting its receipt.
    def checked_counts(value,total):
        check(isinstance(value,dict) and set(value)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 for n in value.values()) and sum(value.values())==total,"roots-gate-counts")
        return collections.Counter(value)
    for gate,total in ROOTS_GATE_TOTALS.items():
        row=rows["roots-"+gate]
        if "rootsCounts" not in row:
            check(row["state"] in ("skipped","fail") and row["exit"]!=0,"roots-gate-counts")
            continue
        counts=checked_counts(row["rootsCounts"],total)
        if gate=="independent":counts+=checked_counts(row.get("rootsMiniCounts"),18)
        disposition="fail" if counts["fail"] else "skipped" if counts["skip"] or counts["disputed"] else "pass"
        check(row["state"]==disposition,"roots-gate-counts")
    node=rows["pq-node-parser"]
    if "pqCounts" in node:
        ext=checked_counts(node.get("extensionCounts"),6)
        base=checked_counts(node["pqCounts"],32)
        check(base["skip"]!=32 or ext["skip"]==6,"roots-extension-counts")
        all_counts=base+ext
        disposition="fail" if all_counts["fail"] else "skipped" if all_counts["skip"] or all_counts["disputed"] else "pass"
        check(node["state"]==disposition,"roots-extension-counts")
    browser=rows["roots-browser"]
    if "browserCases" in browser:
        cases=browser["browserCases"]
        check(len(cases)==len(ROOTS_BROWSER_IDS) and {x["id"] for x in cases}==ROOTS_BROWSER_IDS,"roots-browser-ids")
        counts=collections.Counter(x["status"] for x in cases)
        state="fail" if counts["fail"] else "skipped" if counts["skip"] or counts["skipped"] or counts["disputed"] else "pass"
        check(browser["state"]==state,"roots-browser-counts")
    else:check(browser["state"] in ("skipped","fail") and browser["exit"]!=0,"roots-browser-ids")
    check(rows["roots-reviewer"].get("sharedExecution")=="pq-reviewer-controls","roots-reviewer-link")
    check(all(x["status"] in ("implemented/verified","implemented/unverified","blocked","deferred") and isinstance(x.get("evidence"),str) and bool(x["evidence"]) for x in ledger["acceptance"]),"stage-acceptance")
def validate_field_baseline_members(data,pins=None):
    expected=FIELD_BASE_DIGESTS if pins is None else pins
    check(isinstance(data,dict) and set(data)==set(expected),"field-baseline-members")
    for n,b in data.items():
        check(isinstance(b,bytes) and sha(b)==expected[n],"field-reference-digest" if n=="reference.json" else "field-baseline-digest")

def field_source_identities(index_bytes,archive_bytes,expected_sources=13,expected_members=35,expected_unique=12):
    """Hash only reviewed data; do not import or execute corpus code."""
    index=decode(index_bytes);entries=index.get("files")
    check(isinstance(entries,dict) and len(entries)==expected_members and all(path_ok(p) and hex64(h) for p,h in entries.items()),"field-source-index")
    check(unique([p.casefold() for p in entries]),"field-source-index")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as z:
            infos=z.infolist();names=[i.filename for i in infos]
            check(len(names)==expected_members and set(names)==set(entries) and unique([n.casefold() for n in names]),"field-source-members")
            check(sum(i.file_size for i in infos)<=LIMIT and all(not i.is_dir() and i.file_size<=FILE_LIMIT and ((i.external_attr>>16)&0o170000) in (0,stat.S_IFREG) and not i.flag_bits&1 and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) for i in infos),"field-source-budget")
            data={n:z.read(n) for n in names}
            check(all(sha(b)==entries[n] for n,b in data.items()),"field-source-digest")
    except (zipfile.BadZipFile,OSError,RuntimeError,EOFError):raise ReviewError("field-source-archive") from None
    identities={}
    for path in ("tests/real-sources/manifest.json","tests/api-sources/manifest.json"):
        cases=decode(data[path]).get("cases")
        check(isinstance(cases,list),"field-source-manifest")
        prefix=path.rsplit("/",1)[0]+"/"
        for row in cases:
            check(isinstance(row,dict) and isinstance(row.get("id"),str) and isinstance(row.get("file"),str),"field-source-identity")
            sid=row["id"];file=prefix+row["file"] if prefix+row["file"] in data else row["file"]
            check(sid not in identities and path_ok(file) and file in data,"field-source-identity")
            raw=data[file];blob=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
            check(row.get("gitBlobSha")==blob and isinstance(row.get("commit"),str) and bool(row.get("license")),"field-source-identity")
            identities[sid]={"sha256":sha(raw),"lines":len(raw.splitlines()),"file":file}
    check(len(identities)==expected_sources and len({r["sha256"] for r in identities.values()})==expected_unique,"field-source-identity")
    return identities
def validate_field_queue(queue,records,expected_digest=FIELD_QUEUE_SHA,expected_count=217):
    check(isinstance(queue,list) and len(queue)==expected_count and sha(canonical(queue))==expected_digest,"field-queue-digest")
    check(all(isinstance(r,dict) and isinstance(r.get("candidateId"),str) and type(r.get("lines")) is int and r["lines"]>0 for r in queue),"field-queue-identities")
    byid={r["candidateId"]:r for r in queue}
    check(len(byid)==expected_count and isinstance(records,list) and len(records)==expected_count,"field-queue-members")
    seen=set()
    for row in records:
        check(isinstance(row,dict) and set(row)=={"candidateId","label","recommendation","evidenceLine","reason","after"},"field-queue-row")
        k=row["candidateId"]
        check(isinstance(k,str) and k in byid and k not in seen,"field-queue-members")
        seen.add(k)
        check(type(row["evidenceLine"]) is int and 1<=row["evidenceLine"]<=byid[k]["lines"],"field-queue-line")
        check(row["label"] in ("correct","wrong-context","wrong-algorithm","duplicate","spurious","uncertain") and row["recommendation"] in ("none","supported","unsupported","uncertain") and row["after"] in ("retained","corrected","removed","unresolved","not-run") and row["reason"] in ("binding","purpose","operation","reference","test-only","example","comment","constant","wrong-provider","shadowed","duplicate","missing-context","unsupported","conflict","other"),"field-queue-label")
        check(row["label"]!="uncertain" or row["after"] in ("unresolved","not-run"),"field-queue-disposition")
    return {"candidateReviews":len(seen),"labels":dict(collections.Counter(x["label"] for x in records)),"recommendations":dict(collections.Counter(x["recommendation"] for x in records))}
def validate_field_review_notes(queue,records,notes,added,identities,labels):
    byid={r["candidateId"]:r for r in queue};reviewed={r["candidateId"]:r for r in records}
    check(isinstance(notes,dict) and set(notes)==set(byid)==set(reviewed),"field-post-review-missing")
    for k,row in reviewed.items():
        original=byid[k];note=notes[k];sid=original["caseId"]
        check(isinstance(note,dict) and note.get("entryId")==sid and note.get("after")==row["after"] and isinstance(note.get("originalRationale"),str) and bool(note["originalRationale"]) and bool(note.get("postReview")),"field-post-review-missing")
        refs=note.get("sourceLabelIds")
        check(isinstance(refs,list) and all(isinstance(x,str) for x in refs) and unique(refs),"field-review-source-links")
        check(sid in identities and all(x in labels and labels[x]["entryId"]==sid and labels[x]["sha256"]==identities[sid]["sha256"] for x in refs),"field-review-source-links")
    check(isinstance(added,list) and len(added)<=10000 and all(isinstance(x,dict) for x in added),"field-added-records")
    added_ids=[]
    for row in added:
        identifier=row.get("id",row.get("candidateId",row.get("addedId")))
        check(isinstance(identifier,str) and identifier not in byid and 0<len(identifier)<=180,"field-added-records")
        sid=row.get("entryId");identity=identities.get(sid)
        refs=row.get("sourceLabelIds")
        check(identity is not None and row.get("sha256")==identity["sha256"] and type(row.get("line")) is int and 1<=row["line"]<=identity["lines"] and type(row.get("column")) is int and row["column"]>0 and isinstance(row.get("rule"),str) and bool(row["rule"]) and isinstance(row.get("disposition"),str) and bool(row["disposition"]),"field-added-records")
        check(isinstance(refs,list) and all(isinstance(x,str) for x in refs) and unique(refs) and all(x in labels and labels[x]["entryId"]==sid and labels[x]["sha256"]==identity["sha256"] for x in refs),"field-added-records")
        added_ids.append(identifier)
    check(unique(added_ids),"field-added-records")
def validate_field_measurement(measured,identities,labels=None):
    """Independent arithmetic and matching-universe checks; no detector replay."""
    import math
    check(isinstance(measured,dict) and measured.get("version")==1,"field-measurement-shape")
    def amount(v):return type(v) is int and 0<=v<=100000
    keys=("broadUniquePositives","broadWithParsedLanguage","broadUnavailable","outsideSupportedOperationScope","eligibleSupported","boundRows")
    check(all(amount(measured.get(k)) for k in keys),"field-measurement-counts")
    broad,parsed,unavailable,outside,eligible,predicted=(measured[k] for k in keys)
    check(broad==parsed+unavailable and parsed==eligible+outside,"field-measurement-counts")
    def check_rates(metric,total_e,total_p,strict_context=False,need_pairs=True):
        check(isinstance(metric,dict) and all(amount(metric.get(k)) for k in ("tp","fp","fn")),"field-measurement-counts")
        tp,fp,fn=(metric[k] for k in ("tp","fp","fn"))
        check(tp+fn==total_e and tp+fp==total_p,"field-measurement-counts")
        if strict_context:
            check(metric.get("precision") is None and metric.get("recall") is None and metric.get("f1") is None and metric.get("unmeasuredContext")==total_p,"field-context-metric")
        else:
            pr=tp/total_p if total_p else None;rc=tp/total_e if total_e else None
            f1=(2*pr*rc/(pr+rc) if pr+rc else 0.0) if pr is not None and rc is not None else None
            for k,want in (("precision",pr),("recall",rc),("f1",f1)):
                actual=metric.get(k)
                check(actual is None if want is None else type(actual) in (int,float) and math.isfinite(actual) and math.isclose(actual,want,rel_tol=1e-12,abs_tol=1e-12),"field-measurement-rate")
        if not need_pairs:return
        matches=metric.get("matches");missed=metric.get("missed");extra=metric.get("extra")
        check(isinstance(matches,list) and len(matches)==tp and all(isinstance(r,dict) and set(r)=={"expectedId","predictionId"} and isinstance(r["expectedId"],str) and isinstance(r["predictionId"],str) for r in matches),"field-matching-members")
        check(isinstance(missed,list) and len(missed)==fn and all(isinstance(x,str) for x in missed) and isinstance(extra,list) and len(extra)==fp and all(isinstance(x,str) for x in extra),"field-matching-members")
        e=[r["expectedId"] for r in matches]+missed;p=[r["predictionId"] for r in matches]+extra
        check(unique(e) and unique(p),"field-matching-duplicate")
        return set(e),set(p)
    names=("exactCoreWithoutPurposeContext","relaxedFamilyRoleLine","relaxedLineOnly","strictFullContext")
    universes=[check_rates(measured.get(n),eligible,predicted,n=="strictFullContext") for n in names]
    check(all(x==universes[0] for x in universes),"field-matching-universe")
    tp=[measured[n]["tp"] for n in names]
    check(tp[3]<=tp[0]<=tp[1]<=tp[2],"field-contradictory-matches")
    if "analyzerAnchorCore" in measured or "anchorCoverage" in measured:
        coverage=measured.get("anchorCoverage");anchor=measured.get("analyzerAnchorCore")
        check(isinstance(coverage,dict) and amount(coverage.get("anchored")) and coverage.get("bound")==predicted and coverage["anchored"]<=predicted,"field-anchor-coverage")
        if coverage["anchored"]==predicted and predicted>0:
            anchor_universe=check_rates(anchor,eligible,predicted)
            check(anchor_universe==universes[0],"field-matching-universe")
        else:check(anchor is None,"field-anchor-coverage")
    slices=measured.get("perEntry")
    check(isinstance(slices,dict) and set(slices)<=set(identities) and len(slices)==len({r["sha256"] for r in identities.values()}),"field-measurement-scope")
    check(len({identities[k]["sha256"] for k in slices})==len(slices),"field-measurement-scope")
    s_broad=s_eligible=s_bound=s_parsed=0;totals=collections.Counter()
    for row in slices.values():
        check(isinstance(row,dict) and all(amount(row.get(k)) for k in ("broadPositives","eligibleSupported","boundRows")) and row["eligibleSupported"]<=row["broadPositives"],"field-measurement-slice")
        s_broad+=row["broadPositives"];s_eligible+=row["eligibleSupported"];s_bound+=row["boundRows"]
        if row.get("status")=="parsed":s_parsed+=row["broadPositives"]
        else:check(row["eligibleSupported"]==row["boundRows"]==0,"field-measurement-coverage")
        check_rates(row.get("relaxed"),row["eligibleSupported"],row["boundRows"],need_pairs=False)
        totals.update({k:row["relaxed"][k] for k in ("tp","fp","fn")})
    check((s_broad,s_parsed,s_eligible,s_bound)==(broad,parsed,eligible,predicted) and all(totals[k]==measured["relaxedFamilyRoleLine"][k] for k in ("tp","fp","fn")),"field-measurement-slice")
    if labels is not None:
        groups=collections.defaultdict(lambda:collections.defaultdict(list))
        for label in labels.values():
            if label["eligiblePositive"]:groups[label["sha256"]][label["entryId"]].append(label)
        canonical_count={};disputed_digests=set()
        def signature(rows):
            return collections.Counter((v["line"],v["column"],v["family"],v["provider"],v["role"],v["evidence"]) for v in rows)
        for digest,entries in groups.items():
            alternatives=list(entries.values())
            if any(signature(x)!=signature(alternatives[0]) for x in alternatives[1:]):
                disputed_digests.add(digest);continue
            canonical_count[digest]=len(alternatives[0])
        check(sum(canonical_count.values())==broad,"field-source-positive-denominator")
        disputes=measured.get("duplicateLabelDisputes")
        check(isinstance(disputes,list) and all(isinstance(x,dict) and hex64(x.get("sha256")) for x in disputes) and len(disputes)==len(disputed_digests) and {x["sha256"] for x in disputes}==disputed_digests,"field-source-duplicates")
        check(all(v["broadPositives"]==canonical_count.get(identities[sid]["sha256"],0) for sid,v in slices.items()),"field-source-positive-denominator")
        expected_ids,predicted_ids=universes[0]
        check(all(i in labels and labels[i]["eligiblePositive"] and labels[i]["sha256"] not in disputed_digests for i in expected_ids),"field-matching-source")
        check(all(":" in i and i.rsplit(":",1)[0] in slices and i.rsplit(":",1)[1].isdigit() for i in predicted_ids),"field-matching-source")
def validate_field_ledger(ledger,registry,manifest,queue,identities,labels,trusted_queue_digest=None,stage_count=60):
    validate_roots_ledger(ledger,registry,manifest,stage_count=stage_count)
    rows,_=rows_from(ledger["strictReceipt"])
    check(FIELD_REQUIRED_GATES<=set(rows),"mandatory-gate-missing")
    def checked_counts(value,total):
        check(isinstance(value,dict) and set(value)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 for n in value.values()) and sum(value.values())==total,"field-gate-counts")
        return collections.Counter(value)
    for gate,total in FIELD_GATE_TOTALS.items():
        row=rows[gate]
        if "fieldCounts" not in row:
            check(row["state"] in ("skipped","fail") and row["exit"]!=0,"field-gate-counts")
            continue
        counts=checked_counts(row["fieldCounts"],total)
        if gate=="field-challenge":
            counts+=checked_counts(row.get("fieldMiniCounts"),18)+checked_counts(row.get("fieldVariantCounts"),9)
        disposition="fail" if counts["fail"] else "skipped" if counts["skip"] or counts["disputed"] else "pass"
        check(row["state"]==disposition,"field-gate-counts")
    check(rows["field-reviewer"].get("sharedExecution")=="pq-reviewer-controls","field-reviewer-link")
    counts=validate_field_queue(queue,ledger.get("candidateReviews"),FIELD_QUEUE_SHA if trusted_queue_digest is None else trusted_queue_digest)
    validate_field_review_notes(queue,ledger["candidateReviews"],ledger.get("reviewNotes"),ledger.get("addedRecords"),identities,labels)
    return counts
def validate_field_source_first(source,identities,pins=None):
    # The independent internal ledger was sealed before the detector queue
    # was opened. Bind both the original raw-file hash and canonical JSON.
    plan_sha,plan_canon,label_sha,label_canon=pins or (
        FIELD_SOURCE_FIRST_PLAN,FIELD_SOURCE_FIRST_PLAN_CANONICAL,FIELD_SOURCE_FIRST_LABELS,FIELD_SOURCE_FIRST_LABELS_CANONICAL)
    check(isinstance(source,dict) and source.get("planSha256")==plan_sha and source.get("labelsSha256")==label_sha,"field-source-first-seal")
    plan=source.get("plan");labels=source.get("frozenLabels")
    check(isinstance(plan,dict) and isinstance(labels,dict) and sha(canonical(plan))==plan_canon and sha(canonical(labels))==label_canon,"field-source-first-seal")
    check(labels.get("planSha256")==plan_sha and labels.get("humanReview")=="pending" and labels.get("independentInternal") is True,"field-source-first-seal")
    rows=labels.get("labels");regions=labels.get("regions")
    fields={"certainty","column","context","eligiblePositive","entryId","evidence","family","id","line","provider","purpose","reason","role","sha256"}
    check(isinstance(rows,list) and 0<len(rows)<=10000 and all(isinstance(x,dict) and set(x)==fields and isinstance(x.get("id"),str) for x in rows) and unique([x["id"] for x in rows]),"field-label-duplicate")
    for row in rows:
        identity=identities.get(row["entryId"])
        check(identity is not None and row["sha256"]==identity["sha256"] and type(row["line"]) is int and 1<=row["line"]<=identity["lines"] and type(row["column"]) is int and row["column"]>0,"field-label-identity")
        check(type(row["eligiblePositive"]) is bool and (not row["eligiblePositive"] or row["certainty"]=="definite"),"field-label-certainty")
    check(isinstance(regions,list) and 0<len(regions)<=1000 and all(isinstance(x,dict) and isinstance(x.get("entryId"),str) for x in regions) and {x["entryId"] for x in regions}==set(identities),"field-label-coverage")
    for region in regions:
        identity=identities[region["entryId"]];check(region.get("sha256")==identity["sha256"],"field-label-identity")
        if "startLine" in region or "endLine" in region:
            check(type(region.get("startLine")) is int and type(region.get("endLine")) is int and 1<=region["startLine"]<=region["endLine"]<=identity["lines"],"field-label-coverage")
        else:check(type(region.get("lines")) is int and region["lines"]==identity["lines"],"field-label-coverage")
    duplicates=labels.get("duplicateMapping")
    check(isinstance(duplicates,list),"field-source-duplicates")
    used=set()
    for row in duplicates:
        check(isinstance(row,dict) and set(row)=={"canonicalEntryId","duplicateEntryId","sha256"},"field-source-duplicates")
        a,b=row["canonicalEntryId"],row["duplicateEntryId"]
        check(a in identities and b in identities and a!=b and b not in used and identities[a]["sha256"]==identities[b]["sha256"]==row["sha256"],"field-source-duplicates")
        used.add(b)
    check(len(used)==len(identities)-len({r["sha256"] for r in identities.values()}),"field-source-duplicates")
    return {row["id"]:row for row in rows}
def validate_field_challenge(c,manifest,identities,trusted_plan=None):
    check(isinstance(c,dict) and c.get("deltaSha256")==manifest["deltaSha256"],"challenge-delta")
    labels=validate_field_source_first(c.get("sourceFirst"),identities)
    trusted=trusted_plan if trusted_plan is not None else readfile(ROOT/"scripts/field-challenge-plan.json")
    digest=sha(trusted);plan=decode(trusted)
    if trusted_plan is None:check(digest==FIELD_PLAN,"challenge-plan")
    check(c.get("planSha256")==digest and c.get("preregisteredPlan")==plan,"challenge-plan")
    def indexed(rows,count):
        check(isinstance(rows,list) and len(rows)==count and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in rows) and unique([x["id"] for x in rows]),"challenge-plan-ids")
        return {x["id"]:x for x in rows}
    base=indexed(plan.get("decision_units"),120)
    minis=indexed(plan.get("mini_projects"),18)
    variants=indexed(plan.get("variants"),9)
    check(collections.Counter(x.get("partition") for x in base.values())=={"PY":30,"JS":30,"X":20,"P":16,"C":12,"E":12} and all(x.get("parent") in base for x in list(minis.values())+list(variants.values())),"challenge-partition")
    policies={"PY":{"native-python","native-cli"},"JS":{"native-node-parser"},"X":{"native-python","native-node-parser","mixed-native","native-cli","native-type-strip"},"P":{"native-python","native-type-strip","native-cli"},"C":{"native-python","native-type-strip","native-cli","native-node-parser","native-evaluator"},"E":{"native-evaluator","native-type-strip","native-cli","native-python","integration-receipt"}}
    for name in ("firstRun","finalRun"):
        receipt=c.get(name);check(isinstance(receipt,dict) and receipt.get("planSha256")==digest,"challenge-receipt-plan")
        for field,counts_field,expected in (("results","counts",base),("miniProjects","miniCounts",minis),("variants","variantCounts",variants)):
            rows=receipt.get(field)
            check(isinstance(rows,list) and len(rows)==len(expected) and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("state") in ("pass","fail","skip","disputed") for x in rows) and {x["id"] for x in rows}==set(expected),"challenge-receipt-plan")
            for row in rows:
                original=expected[row["id"]]
                ancestor=original if field=="results" else base[original["parent"]]
                check(row.get("expected")==original.get("expectedFacts"),"challenge-oracle")
                if "expectedCardinality" in row or name=="finalRun" and row["state"]!="skip":
                    check(row.get("expectedCardinality")==original.get("cardinality"),"challenge-oracle")
                if "expectedBehavior" in row:check(row["expectedBehavior"]==ancestor.get("behavior"),"challenge-oracle")
                if "expectedRequirements" in row:check(row["expectedRequirements"]==original.get("requirements",ancestor.get("requirements")),"challenge-oracle")
                policy=policies[ancestor["partition"]]
                if row["state"]=="skip":
                    actual=row.get("actual")
                    reason=row.get("reason") or (actual.get("reason") or actual.get("reasons") if isinstance(actual,dict) else None)
                    check(row.get("fidelity")=="unavailable" and bool(reason),"challenge-lane")
                else:check(row.get("fidelity") in policy,"challenge-lane")
            counts=receipt.get(counts_field);observed=collections.Counter(x["state"] for x in rows)
            check(isinstance(counts,dict) and set(counts)<={"pass","fail","skip","disputed"} and all(type(n)is int and n>=0 and n==observed[k] for k,n in counts.items()) and sum(counts.values())==len(rows),"challenge-counts")
    return labels
def validate_closure_baseline_members(data,pins=None):
    expected=CLOSURE_BASE_DIGESTS if pins is None else pins
    check(isinstance(data,dict) and set(data)==set(expected),"closure-baseline-members")
    for n,b in data.items():
        check(isinstance(b,bytes) and sha(b)==expected[n],"closure-reference-digest" if n.startswith("windows-") or n=="reference.json" else "closure-baseline-digest")
def validate_closure_rubric(value,identities,labels,pins=None):
    safe_sha,canon,original_sha=pins or (CLOSURE_RUBRIC_SAFE_SHA,CLOSURE_RUBRIC_CANONICAL,CLOSURE_RUBRIC_ORIGINAL_SHA)
    check(isinstance(value,dict) and value.get("safeSha256")==safe_sha and value.get("originalSha256")==original_sha,"closure-rubric-seal")
    r=value.get("rubric")
    check(isinstance(r,dict) and sha(canonical(r))==canon and r.get("originalRubricSha256")==original_sha,"closure-rubric-seal")
    entries=r.get("entries");rows=r.get("labels");eligible=r.get("eligibleLabelIds")
    check(isinstance(entries,list) and len(entries)==7 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in entries) and unique([x["id"] for x in entries]),"closure-rubric-entries")
    chosen={x["id"] for x in entries}
    check(chosen<=set(identities) and len({identities[k]["sha256"] for k in chosen})==6,"closure-rubric-entries")
    for row in entries:
        identity=identities[row["id"]]
        check(row.get("sha256")==identity["sha256"] and row.get("lines")==identity["lines"] and row.get("path")==identity["file"],"closure-rubric-source")
    check(isinstance(rows,list) and len(rows)==256 and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in rows) and unique([x["id"] for x in rows]),"closure-rubric-labels")
    for row in rows:
        old=labels.get(row["id"])
        check(old is not None and row.get("entryId") in chosen and all(row.get(k)==old.get(k) for k in ("entryId","sha256","line","column","family","provider","role","evidence","certainty","purpose")),"closure-rubric-source")
    check(isinstance(eligible,list) and len(eligible)==20 and unique(eligible) and set(eligible)=={x["id"] for x in rows if x.get("disposition")=="eligible-anchor"},"closure-rubric-eligibility")
    check(r.get("counts")==dict(collections.Counter(x.get("disposition") for x in rows)),"closure-rubric-counts")
    return {x["id"]:x for x in rows if x["id"] in eligible}
def validate_closure_transitions(value,queue,prior,windows_api,identities,labels):
    check(isinstance(value,dict),"closure-candidate-transitions")
    old={r["candidateId"]:r for r in queue};decisions={r["candidateId"]:r for r in prior["candidateReviews"]}
    installed={r["candidateId"]:(c["id"],r) for c in windows_api["cases"] for r in c["reviewCandidates"]}
    check(len(old)==217 and len(installed)==262 and len(set(old)&set(installed))==212,"closure-candidate-members")
    original=value.get("originalRows");new=value.get("newRows")
    check(isinstance(original,list) and len(original)==217 and all(isinstance(x,dict) for x in original) and {x.get("originalId") for x in original}==set(old),"closure-candidate-members")
    check(isinstance(new,list) and len(new)==50 and all(isinstance(x,dict) for x in new) and {x.get("candidateId") for x in new}==set(installed)-set(old),"closure-candidate-members")
    replacements={};missing=0;prior_added=set()
    retired={x for x in old if x not in installed}
    new_by_id={x["candidateId"]:x for x in new}
    def links(ids,sid):
        check(isinstance(ids,list) and all(isinstance(x,str) for x in ids) and unique(ids) and sid in identities and all(i in labels and labels[i]["sha256"]==identities[sid]["sha256"] for i in ids),"closure-candidate-source")
    def candidate_pointer(sid,i):return "windows-api.json/cases/"+sid+"/reviewCandidates/"+i
    for row in original:
        oid=row["originalId"];orig=old[oid];sid=orig["caseId"];cand=row.get("candidateId");transition=row.get("identityTransition")
        check(row.get("originalQueue")==orig and row.get("priorDecision")==decisions[oid],"closure-original-reviews")
        check(row.get("originalEvidencePointer")==("original-reviews.json/reviewNotes/"+oid) and isinstance(row.get("disposition"),str) and bool(row["disposition"]),"closure-candidate-transition")
        links(row.get("sourceLabelIds"),sid)
        if oid in installed:
            check(transition=="retained-id" and cand==oid,"closure-candidate-transition")
        elif transition=="same-coordinate-rule-replaced-id":
            check(isinstance(cand,str) and cand in new_by_id and cand not in replacements.values(),"closure-candidate-transition")
            replacements[oid]=cand
        else:
            check(transition=="missing-without-replacement" and cand is None and row.get("candidateEvidencePointer") is None,"closure-candidate-transition")
            missing+=1;continue
        case,actual=installed[cand]
        check(case==sid and row.get("candidateEvidencePointer")==candidate_pointer(case,cand),"closure-candidate-pointer")
        if transition=="same-coordinate-rule-replaced-id":
            check(all(actual[k]==orig[k] for k in ("line","column","rule")),"closure-candidate-transition")
    for row in new:
        cid=row["candidateId"];sid,actual=installed[cid]
        check(row.get("entryId")==sid and all(row.get(k)==actual[k] for k in ("line","column","rule")) and row.get("candidateEvidencePointer")==candidate_pointer(sid,cid),"closure-candidate-pointer")
        links(row.get("sourceLabelIds"),sid)
        oid=row.get("originalId")
        if row.get("status")=="replacement-id-not-new-site":
            check(oid in retired and replacements.get(oid)==cid,"closure-candidate-transition")
        else:
            check(row.get("status")=="added-bound-existing-source-label" and oid is None and row.get("priorAddedReview") in prior["addedRecords"],"closure-candidate-transition")
            old_added=row["priorAddedReview"]["id"];check(old_added not in prior_added,"closure-candidate-duplicate");prior_added.add(old_added)
    counts=value.get("counts")
    check(counts=={"candidate":262,"genuineAddedBoundRows":46,"missingIds":5,"missingWithoutReplacement":1,"newIds":50,"original":217,"retainedIds":212,"sameSiteReplacedIds":4} and len(replacements)==4 and missing==1 and len(prior_added)==46,"closure-candidate-counts")
    check(value.get("originalDecisionCounts")==dict(collections.Counter(x["label"] for x in decisions.values())) and value.get("originalRecommendationCounts")==dict(collections.Counter(x["recommendation"] for x in decisions.values())),"closure-original-reviews")
    hashes=value.get("receiptHashes");check(isinstance(hashes,dict) and all(CLOSURE_BASE_DIGESTS.get(n)==h for n,h in hashes.items()) and {"queue.json","original-reviews.json","windows-api.json","labels.json"}<=set(hashes),"closure-reference-digest")
    return counts
def validate_closure_js_reconciliation(value,windows_api,windows_digest,windows_before,windows_after,prior,identities,labels,eligible):
    check(isinstance(value,dict) and value.get("rubricSha256")==CLOSURE_RUBRIC_SAFE_SHA,"closure-rubric-seal")
    expected=windows_before["unscoredBoundRows"]
    check(expected==windows_after["unscoredBoundRows"]==value.get("historicalBaselineAndCandidateAggregateCounts") and sum(expected.values())==37,"closure-js-unscored")
    entries={r["candidateId"]:(c["id"],r) for c in windows_api["cases"] for r in c["reviewCandidates"]}
    digest={c["id"]:c["findingSites"] for c in windows_digest["cases"]}
    old={x["candidateId"]:x for x in prior["candidateReviews"]}
    rows=value.get("rows");check(isinstance(rows,list) and len(rows)==37 and value.get("count")==37 and all(isinstance(x,dict) and isinstance(x.get("rowId"),str) for x in rows) and unique([x["rowId"] for x in rows]),"closure-js-unscored")
    covered=[]
    for row in rows:
        i=row["rowId"];sid=row.get("entryId");canonical_sid=row.get("canonicalEntryId")
        check(sid in identities and canonical_sid in identities and identities[sid]["sha256"]==identities[canonical_sid]["sha256"],"closure-js-source")
        pointer=row.get("receiptPointer")
        if pointer==("windows-api.json/cases/"+sid+"/reviewCandidates/"+i):
            check(i in entries and entries[i][0]==sid,"closure-js-pointer")
            actual=entries[i][1];check(row.get("line")==actual["line"] and row.get("column")==actual["column"] and row.get("reportedRule")==actual["rule"] and row.get("originalReview")==old.get(i),"closure-js-pointer")
        else:
            parts=i.split("/")
            check(len(parts)==3 and parts[0]=="digest" and parts[1]==sid and parts[2].isdigit() and sid in digest and int(parts[2])<len(digest[sid]),"closure-js-pointer")
            ordinal=int(parts[2]);actual=digest[sid][ordinal]
            check(pointer==("windows-digest.json/cases/"+sid+"/findingSites/"+str(ordinal)) and row.get("line")==actual["line"] and row.get("column") is None and row.get("reportedRule")==actual["algorithm"] and row.get("reportCoordinateMatchesSource") is None,"closure-js-pointer")
        refs=row.get("sourceLabelIds")
        check(isinstance(refs,list) and all(isinstance(x,str) for x in refs) and unique(refs) and all(x in labels and labels[x]["sha256"]==identities[sid]["sha256"] for x in refs),"closure-js-source")
        check(type(row.get("sourceScopeEligible")) is bool,"closure-js-source")
        if row["sourceScopeEligible"]:
            lid=row.get("eligibleLabelId");check(lid in eligible and eligible[lid]["sha256"]==identities[sid]["sha256"],"closure-js-source");covered.append(lid)
        else:check(row.get("eligibleLabelId") is None,"closure-js-source")
    check(collections.Counter(x["canonicalEntryId"] for x in rows)==expected and unique(covered) and set(covered)==set(eligible),"closure-js-unscored")
    check(value.get("dispositions")==dict(collections.Counter(x["disposition"] for x in rows)),"closure-js-unscored")
    contexts=value.get("contextExpectations");check(isinstance(contexts,list) and len(contexts)==20 and all(isinstance(x,dict) and x.get("sourceLabelId") in eligible for x in contexts) and {x["sourceLabelId"] for x in contexts}==set(eligible),"closure-js-context")
    for row in contexts:
        original=eligible[row["sourceLabelId"]]
        check(all(row.get(k)==original.get(k) for k in ("entryId","line","column","purpose")),"closure-js-context")
    hashes=value.get("historicalReceiptHashes");check(isinstance(hashes,dict) and all(CLOSURE_BASE_DIGESTS.get(n)==h for n,h in hashes.items()) and {"windows-api.json","windows-digest.json","windows-before-metrics.json","windows-after-metrics.json"}<=set(hashes),"closure-reference-digest")
def validate_closure_js_endpoint(value,eligible,rubric_entries,identities):
    """Check installed/unavailable JS metric arithmetic without scoring a missing parser."""
    import math
    check(isinstance(value,dict) and type(value.get("version")) is int and value["version"]==2,"closure-js-endpoint")
    def amount(n):return type(n) is int and 0<=n<=100000
    expected=value.get("expectedAnchors");parsed=value.get("eligibleParsed");pred=value.get("scoredPredictions")
    unavailable=value.get("unavailableAnchorIds")
    check(expected==len(eligible)==20 and amount(parsed) and amount(pred) and parsed<=expected and isinstance(unavailable,list) and all(isinstance(x,str) for x in unavailable) and unique(unavailable) and set(unavailable)<=set(eligible) and len(unavailable)==expected-parsed,"closure-js-denominator")
    def metric(row,ne,np,pairs=True):
        check(isinstance(row,dict) and all(amount(row.get(k)) for k in ("tp","fp","fn")),"closure-js-counts")
        tp,fp,fn=(row[k] for k in ("tp","fp","fn"))
        check(tp+fn==ne and tp+fp==np,"closure-js-denominator")
        pr=tp/np if np else None;rc=tp/ne if ne else None;f1=(2*pr*rc/(pr+rc) if pr+rc else 0.0) if pr is not None and rc is not None else None
        for k,want in (("precision",pr),("recall",rc),("f1",f1)):
            v=row.get(k);check(v is None if want is None else type(v) in (int,float) and math.isfinite(v) and math.isclose(v,want,rel_tol=1e-12,abs_tol=1e-12),"closure-js-rate")
        if not pairs:return
        matches=row.get("matches");missed=row.get("missed");extra=row.get("extra")
        check(isinstance(matches,list) and len(matches)==tp and all(isinstance(x,dict) and set(x)=={"expectedId","predictionId"} and isinstance(x["expectedId"],str) and isinstance(x["predictionId"],str) for x in matches),"closure-js-matches")
        check(isinstance(missed,list) and len(missed)==fn and all(isinstance(x,str) for x in missed) and isinstance(extra,list) and len(extra)==fp and all(isinstance(x,str) for x in extra),"closure-js-matches")
        a=[x["expectedId"] for x in matches]+missed;b=[x["predictionId"] for x in matches]+extra
        check(unique(a) and unique(b),"closure-js-duplicate")
        return set(a),set(b)
    names=("displayExactCore","relaxedFamilyRoleLine","relaxedLineOnly")
    universes=[metric(value.get(k),parsed,pred) for k in names]
    check(all(x==universes[0] for x in universes) and universes[0][0]==set(eligible)-set(unavailable),"closure-js-universe")
    check(value[names[0]]["tp"]<=value[names[1]]["tp"]<=value[names[2]]["tp"],"closure-js-contradictory-matches")
    coverage=value.get("anchorCoverage");anchor=value.get("analyzerAnchorCore")
    check(isinstance(coverage,dict) and amount(coverage.get("anchored")) and coverage.get("bound")==pred and coverage["anchored"]<=pred,"closure-js-anchor")
    if pred and coverage["anchored"]==pred:check(metric(anchor,parsed,pred)==universes[0],"closure-js-universe")
    else:check(anchor is None,"closure-js-anchor")
    context=value.get("fullPurposeContext");check(isinstance(context,dict) and all(k in context and context[k] is None for k in ("precision","recall","f1")),"closure-context-null")
    extra=value.get("unscoredBoundRows")
    check(isinstance(extra,list) and all(isinstance(x,dict) and isinstance(x.get("predictionId"),str) and isinstance(x.get("reason"),str) for x in extra) and unique([x["predictionId"] for x in extra]) and not ({x["predictionId"] for x in extra}&universes[0][1]),"closure-js-unscored")
    slices=value.get("perEntry");known={x["id"] for x in rubric_entries}
    check(isinstance(slices,dict) and set(slices)<=known and len(slices)==6 and len({identities[k]["sha256"] for k in slices})==6,"closure-js-scope")
    n_expected=n_parsed=n_pred=n_extra=0;counts=collections.Counter()
    for sid,row in slices.items():
        check(isinstance(row,dict) and row.get("knownSource") is True and all(amount(row.get(k)) for k in ("expected","eligibleParsed","predictions","unscored")) and row["eligibleParsed"]<=row["expected"],"closure-js-slice")
        e,p,x=row["eligibleParsed"],row["predictions"],row["unscored"]
        want=sum(v["sha256"]==identities[sid]["sha256"] for v in eligible.values())
        check(row["expected"]==want,"closure-js-slice")
        if row.get("status")!="parsed":check(e==p==0,"closure-js-coverage")
        metric(row.get("relaxed"),e,p,pairs=False);counts.update({k:row["relaxed"][k] for k in ("tp","fp","fn")})
        n_expected+=row["expected"];n_parsed+=e;n_pred+=p;n_extra+=x
    check((n_expected,n_parsed,n_pred,n_extra)==(expected,parsed,pred,len(extra)) and all(counts[k]==value["relaxedFamilyRoleLine"][k] for k in ("tp","fp","fn")),"closure-js-slice")
def validate_closure_location_policy(value,identities,labels):
    check(isinstance(value,dict) and value.get("version")=="closure-location-1" and value.get("allAnchorMatched") is True and value.get("displayDiscrepancies")==9 and value.get("exactReportMatches")==144 and value.get("exactAnchorMatches")==153,"closure-location-policy")
    rows=value.get("rows")
    check(isinstance(rows,list) and len(rows)==9 and all(isinstance(x,dict) and isinstance(x.get("sourceLabelId"),str) for x in rows) and unique([x["sourceLabelId"] for x in rows]),"closure-location-members")
    for row in rows:
        original=labels.get(row["sourceLabelId"]);sid=row.get("entryId")
        check(original is not None and sid in identities and original["entryId"]==sid and original["sha256"]==identities[sid]["sha256"]==row.get("sha256"),"closure-location-source")
        position={"line":original["line"],"column":original["column"]}
        display=row.get("display")
        check(row.get("sourceLabel")==row.get("anchor")==position and isinstance(display,dict) and set(display)=={"line","column"} and display["line"]==position["line"] and type(display["column"]) is int and display["column"]>0 and display!=position,"closure-location-source")
        check(row.get("displayKind")=="callee-member-token" and row.get("anchorKind")=="AST-call-start" and row.get("identityPolicy")=="old display and IDs preserved","closure-location-policy")
def validate_closure_context(value,labels):
    check(isinstance(value,dict) and type(value.get("version")) is int and value["version"]==1 and value.get("fullPurposeAccuracy") is None,"closure-context-null")
    rows=value.get("rows");check(isinstance(rows,list) and value.get("eligibleSourceContextLabels")==len(rows) and all(isinstance(x,dict) and isinstance(x.get("sourceLabelId"),str) for x in rows) and unique([x["sourceLabelId"] for x in rows]),"closure-context-rows")
    for row in rows:
        label=labels.get(row["sourceLabelId"]);check(label is not None and label.get("eligiblePositive") is True,"closure-context-source")
        context=label.get("context")
        check(isinstance(context,str) and (context=="expected-error-test" or context.startswith(("test body;","test fixture;"))),"closure-context-source")
        want="expected-error-test" if context=="expected-error-test" else "test-body"
        got=row.get("actual");state="match" if got==want else "unknown" if got=="unknown" else "mismatch"
        check(row.get("expected")==want and row.get("state")==state,"closure-context-source")
    check(value.get("counts")==dict(collections.Counter(x["state"] for x in rows)),"closure-context-counts")
def validate_closure_entrypoint(rows,manifest):
    # The old byte-identity oracle remains false after authorized CLI work.
    # Never silently turn it into an old pass or import a new claim into prior profiles.
    prior="99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67"
    current="279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b"
    changed=[x for x in manifest.get("files",[]) if x.get("path")=="scripts/cli.ts"]
    check(len(changed)==1 and changed[0].get("beforeSha256")==prior and changed[0].get("afterSha256")==current,"closure-entrypoint-scope")
    expected={"id":"PQC-W-01","state":"historical-disagreement","actualLegacyEntrypointSha256":current,"expectedLegacyEntrypointSha256":prior,"originalPass":False,"replacementGate":"closure-entrypoint","oldActual":{"newHelpExit":0,"legacyEntrypointBytesEqual":False}}
    check(rows.get("pq-independent-cli",{}).get("historicalControls")==[expected],"closure-entrypoint-history")
    replacement=rows.get("closure-entrypoint",{})
    check(replacement.get("state")=="pass" and replacement.get("exit")==0 and replacement.get("closureCounts")=={"pass":1} and replacement.get("entrypointReceipt")=={"currentSha256":current,"priorSha256":prior,"optInHelpExit":0,"optInHelpPresent":True,"scope":"approved-byte-revision-and-opt-in-sidecar-help-only"},"closure-entrypoint-replacement")
def validate_closure_ledger(ledger,registry,manifest,queue,identities,labels,prior,windows_api,windows_digest,windows_before,windows_after,eligible):
    check(isinstance(ledger,dict) and ledger.get("originalReviews")==prior,"closure-original-reviews")
    # Validate legacy gate and original queue contracts without accepting any
    # amended label as a replacement for the supplied prior decision.
    combined={**ledger,**{k:prior[k] for k in ("candidateReviews","reviewNotes","addedRecords")}}
    counts=validate_field_ledger(combined,registry,manifest,queue,identities,labels,stage_count=15)
    rows,_=rows_from(ledger["strictReceipt"])
    check(CLOSURE_REQUIRED_GATES<=set(rows),"mandatory-gate-missing")
    for gate,total in CLOSURE_GATE_TOTALS.items():
        row=rows[gate];counts=row.get("closureCounts")
        if counts is None:
            check(row["state"] in ("skip","skipped","fail") and row["exit"]!=0,"closure-gate-counts")
            continue
        check(isinstance(counts,dict) and set(counts)<={"pass","fail","skip","disputed"} and all(type(v)is int and v>=0 for v in counts.values()) and sum(counts.values())==total,"closure-gate-counts")
        expected="fail" if counts.get("fail") else "skipped" if counts.get("skip") or counts.get("disputed") else "pass"
        check(row["state"]==expected,"closure-gate-counts")
    check(rows["closure-reviewer"].get("sharedExecution")=="pq-reviewer-controls","closure-reviewer-link")
    validate_closure_entrypoint(rows,manifest)
    validate_closure_transitions(ledger.get("candidateTransitions"),queue,prior,windows_api,identities,labels)
    validate_closure_js_reconciliation(ledger.get("jsRecordReconciliation"),windows_api,windows_digest,windows_before,windows_after,prior,identities,labels,eligible)
    return counts
def validate_closure_challenge(challenge,manifest,identities,labels,old_installed,trusted_plan=None):
    check(isinstance(challenge,dict) and challenge.get("deltaSha256")==manifest["deltaSha256"],"challenge-delta")
    check(challenge.get("oldInstalledChallenge")==old_installed,"closure-old-challenge")
    eligible=validate_closure_rubric(challenge.get("jsRubric"),identities,labels)
    lead=readfile(ROOT/"scripts/closure-check-plan.json")
    js=readfile(ROOT/"scripts/field-closure-js-plan.json")
    supplemental=readfile(ROOT/"scripts/field-closure-js-crosswalk.json")
    lp=decode(lead);jp=decode(js);sp=decode(supplemental)
    check(sha(lead)==CLOSURE_LEAD_PLAN_SHA and sha(js)==CLOSURE_JS_PLAN_SHA and challenge.get("leadPlanSha256")==CLOSURE_LEAD_PLAN_SHA and challenge.get("jsPlanSha256")==CLOSURE_JS_PLAN_SHA and challenge.get("leadPlan")==lp and challenge.get("jsPlan")==jp,"challenge-plan")
    check(sha(supplemental)==CLOSURE_SUPPLEMENTAL_PLAN_SHA and sp.get("postUnblindSupplemental") is True,"closure-supplemental-plan")
    if "supplementalPlan" in challenge or "supplementalPlanSha256" in challenge:
        check(challenge.get("supplementalPlan")==sp and challenge.get("supplementalPlanSha256")==CLOSURE_SUPPLEMENTAL_PLAN_SHA,"closure-supplemental-plan")
    def indexed(raw,count):
        check(isinstance(raw,list) and len(raw)==count and all(isinstance(x,dict) and isinstance(x.get("id"),str) for x in raw) and unique([x["id"] for x in raw]),"challenge-plan-ids")
        return {x["id"]:x for x in raw}
    lead_cases=indexed(lp.get("decision_units"),68);js_cases=indexed(jp.get("cases"),28);supp_cases=indexed(sp.get("cases"),16)
    check(collections.Counter(x.get("partition") for x in lead_cases.values())=={"EVAL":20,"LOC":16,"CTX":16,"CLI":8,"RECEIPT":8},"challenge-partition")
    check(len(set(lead_cases)|set(js_cases)|set(supp_cases))==112,"challenge-plan-ids")
    for phase in ("firstRun","finalRun"):
        receipt=challenge.get(phase);check(isinstance(receipt,dict),"challenge-receipt-plan")
        for lane,cases,count_key in (("lead",lead_cases,"counts"),("js",js_cases,"summary"),("supplemental",supp_cases,"summary")):
            run=receipt.get(lane);check(isinstance(run,dict),"challenge-receipt-plan")
            if lane=="lead":check(run.get("planSha256")==CLOSURE_LEAD_PLAN_SHA,"challenge-plan")
            rows=run.get("results")
            check(isinstance(rows,list) and len(rows)==len(cases) and all(isinstance(x,dict) and isinstance(x.get("id"),str) and x.get("state") in ("pass","fail","skip","disputed") for x in rows) and {x["id"] for x in rows}==set(cases),"challenge-receipt-plan")
            for row in rows:
                expected=cases[row["id"]]
                oracle=expected["expected"] if lane=="lead" else expected["expect"]
                if lane!="lead" or "expected" in row:check(row.get("expected")==oracle,"challenge-oracle")
                if lane=="lead":
                    case_id=row["id"]
                    if case_id.startswith("CLOSURE-LOC-") and 9<=int(case_id.rsplit("-",1)[1])<=14:want="native-python-scanner"
                    elif case_id.startswith("CLOSURE-CTX-") and 7<=int(case_id.rsplit("-",1)[1])<=15:want="native-type-strip-policy"
                    elif case_id=="CLOSURE-CTX-16":want="installed-ajv"
                    else:want=expected["fidelity"]
                    check(row.get("fidelity")==want,"challenge-lane")
                    if row["state"]=="skip":
                        check(want in ("installed-cli","installed-ajv") or bool(row.get("reason")),"challenge-lane")
                elif row["state"]=="skip":
                    check(row.get("fidelity")=="unavailable" and bool(row.get("reason")),"challenge-lane")
                else:check(row.get("fidelity")=="native-node-parser","challenge-lane")
            counts=run.get(count_key);actual_counts=collections.Counter(x["state"] for x in rows)
            check(isinstance(counts,dict) and set(counts)<={"pass","fail","skip","disputed"} and all(type(v)is int and v>=0 and v==actual_counts[k] for k,v in counts.items()) and sum(counts.values())==len(rows),"challenge-counts")
    old_rows={x["id"]:x for x in old_installed["results"]+old_installed["miniProjects"]}
    required={"FIELD-JS-19","FIELD-JS-23","FIELD-JS-27","FIELD-X-13","FIELD-X-14","FIELD-X-19","FIELD-X-20","FIELD-MINI-11","FIELD-MINI-16"}
    cross=challenge.get("crosswalk")
    check(isinstance(cross,list) and len(cross)==len(required) and all(isinstance(x,dict) and isinstance(x.get("oldId"),str) for x in cross) and {x["oldId"] for x in cross}==required,"closure-crosswalk")
    for row in cross:
        oid=row["oldId"];new=row.get("newIds");pointer=row.get("oldReceiptPointer")
        check(row.get("oldState")==old_rows[oid]["state"] and isinstance(pointer,str) and pointer.startswith("windows-challenge.json") and oid in pointer,"closure-crosswalk-old-state")
        check(isinstance(new,list) and bool(new) and all(isinstance(x,str) for x in new) and unique(new) and set(new)<=set(lead_cases)|set(js_cases)|set(supp_cases),"closure-crosswalk-new-id")
        check(isinstance(row.get("disposition"),str) and bool(row["disposition"]) and isinstance(row.get("reason"),str) and bool(row["reason"]) and row.get("nativeOutcome") is not None,"closure-crosswalk")
        wanted={"FIELD-JS-19":"CLOSURE-XW-JS-19","FIELD-JS-23":"CLOSURE-XW-JS-23","FIELD-JS-27":"CLOSURE-XW-JS-27","FIELD-X-13":"CLOSURE-XW-X-13","FIELD-X-14":"CLOSURE-XW-X-14","FIELD-MINI-11":"CLOSURE-XW-JS-27","FIELD-MINI-16":"CLOSURE-XW-X-13"}.get(oid)
        if wanted:check(wanted in new,"closure-crosswalk-new-id")
        if oid in ("FIELD-X-19","FIELD-X-20"):check(any(x.startswith("CLOSURE-CLI-") for x in new),"closure-crosswalk-new-id")
    return eligible
def inspect_package(path,baseline,expected_base=None,profile="explain",trusted_plan=None):
    check(profile in ("explain","pq","roots","field","closure"),"profile")
    is_pq=profile=="pq";is_roots=profile=="roots";is_field=profile=="field";is_closure=profile=="closure"
    members,base_members,prefix,default_digest,base_manifest_digest={
        "explain":(MEMBERS,BASE_MEMBERS,"pair-base",BASE_PATCH,None),
        "pq":(PQ_MEMBERS,PQ_BASE_MEMBERS,"explain-base",PQ_BASE_PATCH,PQ_BASE_MANIFEST),
        "roots":(ROOTS_MEMBERS,ROOTS_BASE_MEMBERS,"pq-base",ROOTS_BASE_PATCH,ROOTS_BASE_MANIFEST),
        "field":(FIELD_MEMBERS,FIELD_BASE_MEMBERS,"roots-base",FIELD_BASE_PATCH,FIELD_BASE_MANIFEST),
        "closure":(CLOSURE_MEMBERS,CLOSURE_BASE_MEMBERS,"field-base",CLOSURE_BASE_PATCH,CLOSURE_BASE_MANIFEST),
    }[profile]
    baseline_digest=expected_base if expected_base is not None else default_digest
    delta_name=profile+".delta.patch"
    f=readzip(path,{"manifest.json",*members});b=readzip(baseline,base_members)
    m=decode(f["manifest.json"]);bm=decode(b[prefix+".json"])
    check(isinstance(m,dict) and isinstance(bm,dict),"manifest-shape")
    check(sha(b[prefix+".patch"])==bm["patchSha256"]==baseline_digest and bm["baseSha"]==BASE,"trusted-baseline")
    if base_manifest_digest is not None and expected_base is None:check(sha(b[prefix+".json"])==base_manifest_digest,"trusted-baseline-manifest")
    if is_pq or is_roots or is_field or is_closure:check(set(m)=={"baseSha","baselinePatchSha256","files",*(v+"Sha256" for v in members.values())},"manifest-fields")
    for n,k in members.items():
        check(sha(f[n])==m.get(k+"Sha256"),"payload-digest")
        if n.endswith(".json"):decode(f[n])
    kinds=verified_manifest(m,bm,f[delta_name]);registry=decode(f["results.json"]);validate_registry(registry,f["scenarios.csv"],m)
    ledger=decode(f["ledger.json"]);challenge=decode(f["challenge.json"])
    check(isinstance(ledger,dict) and ledger.get("deltaSha256")==m["deltaSha256"],"ledger-delta")
    if is_closure:
        validate_closure_baseline_members(b)
        identities=field_source_identities(b["source-index.json"],b["development-sources.zip"])
        frozen=decode(b["labels.json"]);labels={x["id"]:x for x in frozen["labels"]}
        check(len(labels)==len(frozen["labels"]) and all(row["entryId"] in identities and row["sha256"]==identities[row["entryId"]]["sha256"] for row in labels.values()),"field-source-first-seal")
        queue=decode(b["queue.json"]);prior=decode(b["original-reviews.json"])
        accuracy=decode(f["accuracy.json"])
        check(isinstance(accuracy,dict) and type(accuracy.get("version")) is int and accuracy["version"]==1 and accuracy.get("deltaSha256")==m["deltaSha256"],"accuracy-binding")
        eligible=validate_closure_challenge(challenge,m,identities,labels,decode(b["windows-challenge.json"]),trusted_plan)
        counts=validate_closure_ledger(ledger,registry,m,queue,identities,labels,prior,decode(b["windows-api.json"]),decode(b["windows-digest.json"]),decode(b["windows-before-metrics.json"]),decode(b["windows-after-metrics.json"]),eligible)
        validate_closure_location_policy(accuracy.get("locationPolicy"),identities,labels)
        for key in ("measurement","jsEndpoint","contextEndpoint"):
            pair=accuracy.get(key);check(isinstance(pair,dict) and set(pair)=={"before","after"},"closure-measurement-shape")
            for side in ("before","after"):
                if key=="measurement":validate_field_measurement(pair[side],identities,labels)
                elif key=="jsEndpoint":validate_closure_js_endpoint(pair[side],eligible,challenge["jsRubric"]["rubric"]["entries"],identities)
                else:validate_closure_context(pair[side],labels)
    elif is_field:
        validate_field_baseline_members(b)
        identities=field_source_identities(b["source-index.json"],b["development-sources.zip"])
        accuracy=decode(f["accuracy.json"])
        check(isinstance(accuracy,dict) and accuracy.get("version")==1 and accuracy.get("deltaSha256")==m["deltaSha256"],"accuracy-binding")
        labels=validate_field_challenge(challenge,m,identities,trusted_plan)
        queue=decode(b["queue.json"])
        check(isinstance(queue,list) and all(isinstance(x,dict) and x.get("caseId") in identities and x.get("lines")==identities[x["caseId"]]["lines"] and type(x.get("line")) is int and 1<=x["line"]<=x["lines"] and type(x.get("column")) is int and x["column"]>0 for x in queue),"field-queue-source")
        counts=validate_field_ledger(ledger,registry,m,queue,identities,labels)
        measured=accuracy.get("measurement")
        check(isinstance(measured,dict) and set(measured)=={"before","after"},"field-measurement-shape")
        for side in ("before","after"):validate_field_measurement(measured[side],identities,labels)
    elif is_roots:
        resolution=decode(f["resolution.json"])
        check(isinstance(resolution,dict) and resolution.get("version")==1 and resolution.get("deltaSha256")==m["deltaSha256"],"resolution-binding")
        validate_roots_challenge(challenge,m,trusted_plan)
        validate_roots_ledger(ledger,registry,m)
    elif is_pq:
        validate_pq_challenge(challenge,m,trusted_plan)
        validate_pq_ledger(ledger,registry,m)
    else:
        validate_challenge(challenge,registry,m,trusted_plan)
        # Never import archive bytes.
        wf=ledger.get("workflowLedger");check(isinstance(wf,dict),"workflow-ledger-missing");validate_workflow_ledger(wf,registry)
    pkg={"manifest":m,"baseline":bm,"patch":f[delta_name],"basePatch":b[prefix+".patch"],"components":sorted(set(component(n) for n in kinds))}
    if is_field or is_closure:pkg["submittedCandidateReviews"]=counts
    if is_pq or is_roots or is_field or is_closure:
        pkg["submittedGateCounts"]=dict(collections.Counter(r["state"] for r in ledger["strictReceipt"]["results"]))
    return pkg
def component(n):
    if n.startswith("docs/") or n=="README.md":return "docs"
    if "review-explain" in n:return "review-tool"
    if n.startswith("src/review-desk/") or "review-desk" in n:return "viewer"
    if "review-pair" in n or "explain-" in n:return "workflow"
    if "ledger" in n or "challenge" in n:return "ledger"
    if n.startswith("schemas/") or "contract" in n:return "public-contract"
    if "python" in n:return "python-analysis"
    if "javascript" in n or "kdf" in n or "aes" in n:return "analysis"
    if "policy" in n or "comparison" in n:return "comparison"
    if "score" in n:return "scoring"
    return "shared-or-unknown"
def plan(paths):
    check(isinstance(paths,list) and paths and all(path_ok(n) for n in paths),"plan-paths")
    groups={component(n) for n in paths}
    if groups=={"docs"}:return {"suites":["docs"],"reason":"documentation-only"}
    if groups<={"review-tool","docs"}:return {"suites":["reviewer"],"reason":"stdlib-reviewer-only"}
    narrow={"scripts/test-explanation-core.ts":"explanation-core","scripts/test-explanation-challenge.ts":"explanation-challenge","scripts/test-explain-cli.ts":"explain-cli","scripts/test-explain-ledger.py":"explain-ledger-tests"}
    if all(n in narrow or component(n)=="docs" for n in paths):
        return {"suites":sorted({narrow[n] for n in paths if n in narrow}),"reason":"explicit-test-only-leaf"}
    if all(n=="src/review-desk/style.css" or component(n)=="docs" for n in paths):
        return {"suites":["viewer-build","viewer-adapter","viewer-browser"],"reason":"style-only viewer consumers"}
    # Shared entry points and unknown dependencies expand conservatively.
    return {"suites":["strict-gates"],"reason":"conservative-transitive-expansion"}
def safe(root,n,require=True):
    check(path_ok(n),"unsafe-scope")
    v=root
    for part in n.split("/"):
        v=v/part
        check(not v.is_symlink() and not getattr(v,"is_junction",lambda:False)(),"linked-scope")
        check(v.resolve().is_relative_to(root),"external-scope")
    if require:check(v.is_file(),"missing-scope")
    return v
def fingerprint(root,paths=None):
    check(not root.is_symlink(),"linked-root");root=root.resolve()
    if paths is None:paths=readfile(safe(root,SCOPE)).decode("ascii").splitlines()
    check(paths==sorted(set(paths)) and 0<len(paths)<=2000,"invalid-scope")
    files={n:sha(readfile(safe(root,n))) for n in paths}
    return {"files":files,"digest":sha(canonical(files))}
def reconstruct(pkg,source,original_hashes,dest):
    # original_hashes is a reviewer-owned explicit scope for pristine original Git LF bytes.
    check(not dest.exists() and not dest.is_symlink(),"destination-exists")
    check(isinstance(original_hashes,dict) and all(path_ok(n) and hex64(h) for n,h in original_hashes.items()),"original-scope")
    check(fingerprint(source,sorted(original_hashes))["files"]==original_hashes,"original-mismatch")
    basepaths=patch_paths(pkg["basePatch"]);delta=patch_paths(pkg["patch"])
    expect=dict(original_hashes)
    for n,kind in basepaths.items():
        if kind=="delete":expect.pop(n,None)
        else:expect[n]=pkg["baseline"]["files"][n]
    final=dict(expect)
    for row in pkg["manifest"]["files"]:
        n,a,c=row["path"],row["beforeSha256"],row["afterSha256"];check(final.get(n)==a,"reconstruction-before")
        if c is None:final.pop(n)
        else:final[n]=c
    dest.mkdir(mode=0o700)
    try:
        for n in original_hashes:
            p=safe(dest.resolve(),n,False);p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(readfile(safe(source.resolve(),n)))
        for data,want,paths in ((pkg["basePatch"],expect,basepaths),(pkg["patch"],final,delta)):
            for flag in (["--check"],[]):
                p=subprocess.run(["git","apply","--whitespace=error",*flag,"-"],cwd=dest,input=data,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=120,env={**os.environ,"GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull})
                check(p.returncode==0,"patch-apply")
            check(fingerprint(dest,sorted(want))["files"]==want,"reconstruction-hashes")
            for n in paths:
                if n not in want:check(not safe(dest.resolve(),n,False).exists(),"reconstruction-deletion")
        if SCOPE in final:
            execution=readfile(safe(dest.resolve(),SCOPE)).decode("ascii").splitlines()
            check(execution==sorted(set(execution)) and set(execution)<=set(final) and SCOPE in execution,"reconstruction-scope")
        return {"files":len(final),"digest":sha(canonical(final))}
    except Exception:
        shutil.rmtree(dest);raise
def rows_from(d):
    rows=d.get("results") if isinstance(d,dict) else None
    check(isinstance(rows,list) and 0<len(rows)<=2000,"receipt-rows")
    ids=[];nested=0
    for r in rows:
        check(isinstance(r,dict) and isinstance(r.get("id"),str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,160}",r["id"])),"receipt-id")
        ids.append(r["id"]);s=r.get("state");e=r.get("exit")
        check(s in ("pass","fail","skipped","disputed","historical-disagreement") and (e is None or type(e)is int),"receipt-state")
        check((s!="pass" or e==0) and (s!="fail" or e!=0) and (s!="historical-disagreement" or e==1),"receipt-exit")
        for key in ("pqCounts","miniCounts","extensionCounts","rootsCounts","rootsMiniCounts","fieldCounts","fieldMiniCounts","fieldVariantCounts","closureCounts"):
            if key in r:
                counts=r[key]
                check(isinstance(counts,dict) and set(counts)<={"pass","fail","skip","disputed"} and all(type(n)is int and 0<=n<=2000 for n in counts.values()),"nested-receipt")
                bad=sum(n for k,n in counts.items() if k!="pass")
                if not r.get("sharedExecution"):nested+=bad
                check(s!="pass" or not bad,"nested-inconsistent-pass")
        for key in ("browserCases","challengeCases"):
            if key in r:
                children=r[key];check(isinstance(children,list) and 0<len(children)<=2000 and all(isinstance(c,dict) and isinstance(c.get("id"),str) and c.get("status") in ("pass","fail","skip","skipped","disputed") for c in children),"nested-receipt")
                check(unique([c["id"] for c in children]),"nested-duplicate")
                bad=sum(c["status"]!="pass" for c in children)
                if not r.get("sharedExecution"):nested+=bad
                check(s!="pass" or not bad,"nested-inconsistent-pass")
    check(unique(ids),"receipt-duplicate")
    by_id={r["id"]:r for r in rows}
    for r in rows:
        if "sharedExecution" in r:
            parent=by_id.get(r["sharedExecution"])
            if r["id"] in ("roots-reviewer","field-reviewer","closure-reviewer"):
                check(r["sharedExecution"]=="pq-reviewer-controls" and parent and not parent.get("sharedExecution") and r["state"]==parent["state"] and r["exit"]==parent["exit"] and r.get("candidate")==parent.get("candidate") and not any(k in r for k in ("browserCases","challengeCases","rootsCounts","rootsMiniCounts","pqCounts","miniCounts","extensionCounts","fieldCounts","fieldMiniCounts","fieldVariantCounts","closureCounts")),"receipt-shared-execution")
            else:
                check(r["sharedExecution"]=="explain-ledger" and parent and hex64(r.get("candidate")) and r["candidate"]==parent.get("candidate"),"receipt-shared-execution")
    return {x["id"]:x for x in rows},nested
def differential(current,reference=None):
    cur,nested=rows_from(current);old,_=rows_from(reference) if reference else ({},0)
    output=collections.Counter();counts=collections.Counter(r["state"] for r in cur.values())
    for key,row in cur.items():
        prior=old.get(key)
        if prior is None:
            if reference:output[{"pass":"newlyExecuted","fail":"newlyFailing","skipped":"newlySkipped","historical-disagreement":"newlyHistorical","disputed":"newlyDisputed"}[row["state"]]]+=1
            continue
        a,b=prior["state"],row["state"]
        if a==b:output["unchanged"]+=1
        elif b=="fail":output["newlyFailing"]+=1
        elif b=="skipped":output["newlySkipped"]+=1
        elif b=="historical-disagreement":output["newlyHistorical"]+=1
        elif b=="disputed":output["newlyDisputed"]+=1
        elif a=="fail" and b=="pass":output["recovered"]+=1
        elif a=="skipped" and b=="pass":output["newlyExecuted"]+=1
        else:output["otherChanged"]+=1
    return {"counts":dict(counts),"changes":dict(output),"missing":len(set(old)-set(cur)),"nestedUnresolved":nested,"linked":sum(bool(r.get("sharedExecution")) for r in cur.values()),
            "browserCoverage":sum(x.get("status")=="pass" for r in cur.values() if not r.get("sharedExecution") for x in r.get("browserCases",[]))+sum(x.get("status")=="pass" and x.get("fidelity")=="real-browser" for r in cur.values() if not r.get("sharedExecution") for x in r.get("challengeCases",[]))}
def summary(mode,candidate=None,diff=None,package="not-checked",fresh=0,reused=0,diagnostics=()):
    d=diff or {"counts":{},"changes":{},"missing":0,"nestedUnresolved":0,"browserCoverage":0}
    check(candidate is None or hex64(candidate),"candidate-digest")
    check(type(fresh)is int and 0<=fresh<=2000 and type(reused)is int and 0<=reused<=2000,"receipt-work-counts")
    c=d["counts"];out={"version":VERSION,"mode":mode,"candidate":candidate[:16] if candidate else None,"package":package,
        "fresh":fresh,"reused":reused,"passed":c.get("pass",0),"skipped":c.get("skipped",0),"failed":c.get("fail",0),"disputed":c.get("disputed",0),"historical":c.get("historical-disagreement",0),"linked":d.get("linked",0),
        "missing":d["missing"],"changed":sum(v for k,v in d["changes"].items() if k!="unchanged"),"nestedUnresolved":d["nestedUnresolved"],"browserCoverage":d["browserCoverage"],"diagnostics":sorted(set(diagnostics))[:3]}
    check(len(canonical(out))<1200,"summary-budget");return out
def emit(path,body,root=None):
    path=path.resolve()
    check(root is None or not path.is_relative_to(root.resolve()),"receipt-inside-source")
    check(not path.exists() and path.parent.is_dir(),"receipt-exists")
    with path.open("xb") as f:f.write(canonical(body)+b"\n")
def reuse_key(tree,suite,argv,environment,tool):
    return sha(canonical({"version":VERSION,"source":tree["files"],"suite":suite,"argv":argv,"environment":environment,"tools":tool,"failurePolicy":"closed-1","platform":platform.platform()}))
def valid_cache(raw,key):
    return isinstance(raw,dict) and set(raw)=={"version","key","state","exit","assertions"} and raw["version"]==VERSION and raw["key"]==key and raw["state"]=="pass" and type(raw["exit"])is int and raw["exit"]==0 and type(raw["assertions"])is int and raw["assertions"]>=24
def run_mode(args):
    root=args.root.resolve();check(root!=ROOT or args.mode=="focused","strict-disposable-root")
    pre=fingerprint(root);start=time.monotonic();reuse=0;fresh=0;logs=0;processes=0;diag=[];gate=None
    chosen={"suites":["strict-gates"],"reason":"strict-fresh"}
    if args.mode=="focused":
        rows=decode(readfile(args.manifest))["files"]
        paths=[x["path"] for x in rows]
        # Narrow execution requires a trusted full reference for this scope, not
        # a submitter's changed-file list alone.
        if args.baseline_tree:
            old=decode(readfile(args.baseline_tree))
            check(isinstance(old,dict) and all(path_ok(k) and hex64(v) for k,v in old.items()),"reference-scope")
            diff={k for k in set(old)|set(pre["files"]) if old.get(k)!=pre["files"].get(k)}
            check(diff==set(paths) and all(x["beforeSha256"]==old.get(x["path"]) and x["afterSha256"]==pre["files"].get(x["path"]) for x in rows),"focused-path-mismatch")
            chosen=plan(paths)
        else:chosen={"suites":["strict-gates"],"reason":"no-trusted-reference-scope"}
    with tempfile.TemporaryDirectory(prefix="qs-explain-review-") as tmp:
        td=P(tmp)
        if chosen["suites"]==["docs"]:
            results=[{"id":"docs-scope","state":"pass","exit":0}];fresh=1
        elif chosen["suites"]==["reviewer"]:
            # Only the standalone stdlib controls qualify for local reuse. All
            # scanner/installed/browser/race modes remain fresh.
            argv=[sys.executable,"-I","-S","-B","scripts/test-review-explain.py"]
            tools={"python":sys.version,"executableDigest":sha(readfile(P(sys.executable).resolve(),LIMIT))}
            flags={k:os.environ.get(k,"") for k in ("PYTHONHASHSEED","LC_ALL","LANG","TZ")}
            key=reuse_key(pre,"reviewer",argv,flags,tools)
            cached=False
            if args.reuse_dir:
                # Explicit private directory, never accepted from incoming archive.
                cache=args.reuse_dir.resolve();check(not cache.is_relative_to(root) and args.reuse_dir.is_dir() and not args.reuse_dir.is_symlink(),"cache-root")
                path=cache/(key+".json")
                if path.is_file() and not path.is_symlink():
                    try:cached=valid_cache(decode(readfile(path,4096)),key)
                    except ReviewError:cached=False
            if cached:reuse=1;results=[{"id":"reviewer-controls","state":"pass","exit":0,"reuse":True}]
            else:
                with (td/"stdout").open("wb") as out,(td/"stderr").open("wb") as err:
                    p=subprocess.run(argv,cwd=root,stdout=out,stderr=err,timeout=120)
                processes+=1;logs=sum(x.stat().st_size for x in (td/"stdout",td/"stderr"));fresh=1
                try:
                    value=decode(readfile(td/"stdout",65536));assertions=value.get("passed",0)
                except (ReviewError,AttributeError):assertions=0
                ok=p.returncode==0 and type(assertions)is int and assertions>=24
                results=[{"id":"reviewer-controls","state":"pass" if ok else "fail","exit":0 if ok else 1,"assertions":assertions}]
                if ok and args.reuse_dir and not path.exists():emit(path,{"version":VERSION,"key":key,"state":"pass","exit":0,"assertions":assertions})
        elif chosen["suites"]!=["strict-gates"]:
            node=shutil.which("node");results=[]
            commands={
                "explanation-core":["scripts/test-explanation-core.ts"],
                "explanation-challenge":["scripts/test-explanation-challenge.ts"],
                "explain-cli":["scripts/test-explain-cli.ts"],
                "explain-ledger-tests":["scripts/test-explain-ledger.py"],
                "viewer-build":["scripts/test-review-desk-build.mjs"],
                "viewer-adapter":["scripts/test-review-desk-ui-adapter.mjs"],
                "viewer-browser":["scripts/test-review-desk-browser.mjs"]}
            probe_ok=False
            if node:
                probe=subprocess.run([node,"--input-type=module","-e","import {registerHooks,stripTypeScriptTypes} from 'node:module';if(typeof registerHooks!=='function'||typeof stripTypeScriptTypes!=='function')process.exit(1)"],capture_output=True,timeout=10)
                processes+=1;logs+=len(probe.stdout)+len(probe.stderr);probe_ok=probe.returncode==0
            for suite in chosen["suites"]:
                entry=commands[suite][0]
                if entry.endswith(".py"):argv=[sys.executable,"-I","-S","-B",entry]
                elif not probe_ok:results.append({"id":suite,"state":"skipped","exit":None});fresh+=1;continue
                elif entry.endswith(".ts"):argv=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/review-desk-register.mjs",entry]
                else:argv=[node,entry]
                p=subprocess.run(argv,cwd=root,capture_output=True,timeout=600)
                processes+=1;logs+=len(p.stdout)+len(p.stderr);fresh+=1
                exitcode=p.returncode;state="pass" if exitcode==0 and p.stdout.strip() else "skipped" if exitcode==2 and suite=="viewer-browser" else "fail"
                row={"id":suite,"state":state,"exit":exitcode if state!="fail" or exitcode!=0 else 1}
                if suite=="viewer-browser":
                    b=decode(p.stdout);row["browserCases"]=b["results"]
                    rows_from({"results":[row]})
                results.append(row)
        else:
            argv=[sys.executable,"-I","-S","-B","scripts/run-release-gates.py","--require-installed-stack","--scoped-build","--json",str(td/"gates.json")]
            with (td/"stdout").open("wb") as out,(td/"stderr").open("wb") as err:
                p=subprocess.run(argv,cwd=root,stdout=out,stderr=err,timeout=3600)
            processes+=1;logs=sum(x.stat().st_size for x in (td/"stdout",td/"stderr"))
            gate=decode(readfile(td/"gates.json"));
            rows,_=rows_from(gate);results=list(rows.values());fresh=sum(not r.get("sharedExecution") for r in results)
            states=collections.Counter(r["state"] for r in results)
            check(p.returncode==(1 if states["fail"] else 2 if states["skipped"] else 0),"gate-exit-mismatch")
        post=fingerprint(root)
        check(pre==post,"stale-inputs")
        # Retain IDs/outcomes but not raw command paths, child logs or diagnostics.
        safe_rows=[{k:r[k] for k in ("id","state","exit","reuse","assertions","sharedExecution","candidate","nestedCounts","reports","projectCounts","counts","pqCounts","miniCounts","rootsCounts","rootsMiniCounts","extensionCounts","fieldCounts","fieldMiniCounts","fieldVariantCounts","closureCounts","historicalControls","entrypointReceipt") if k in r} for r in results]
        for r,s in zip(results,safe_rows):
            if "browserCases" in r:s["browserCases"]=[{k:x[k] for k in ("id","status")} for x in r["browserCases"]]
            if "challengeCases" in r:s["challengeCases"]=[{k:x[k] for k in ("id","status","fidelity") if k in x} for x in r["challengeCases"]]
        receipt={"version":VERSION,"mode":args.mode,"candidate":pre["digest"],"postCandidate":post["digest"],"plan":chosen,"fresh":fresh,"reused":reuse,"subprocesses":processes,"outputBytes":logs,"elapsedMs":round((time.monotonic()-start)*1000),"results":safe_rows}
        if gate is not None:
            if "workflowLedger" in gate:receipt["workflowLedger"]=gate["workflowLedger"]
            if args.gate_output:emit(args.gate_output,gate,root)
        diff=differential(receipt);emit(args.output,receipt,root)
    return summary(args.mode,pre["digest"],diff,fresh=fresh,reused=reuse,diagnostics=diag),1 if diff["counts"].get("fail") else 2 if diff["counts"].get("skipped") else 0
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="mode",required=True)
    i=sub.add_parser("intake");i.add_argument("--result",type=P,required=True);i.add_argument("--baseline",type=P,required=True)
    i.add_argument("--profile",choices=("explain","pq","roots","field","closure"),default="explain");i.add_argument("--pinned-source",type=P);i.add_argument("--pinned-manifest",type=P);i.add_argument("--reconstruct",type=P)
    for mode in ("focused","strict"):
        f=sub.add_parser(mode);f.add_argument("--root",type=P,required=True);f.add_argument("--output",type=P,required=True);f.add_argument("--gate-output",type=P,help="Optional local raw gate receipt, never share without review")
        if mode=="focused":f.add_argument("--manifest",type=P,required=True);f.add_argument("--reuse-dir",type=P);f.add_argument("--baseline-tree",type=P)
        else:f.set_defaults(reuse_dir=None)
    s=sub.add_parser("summarize");s.add_argument("--current",type=P,required=True);s.add_argument("--reference",type=P)
    a=p.parse_args()
    try:
        if a.mode=="intake":
            pkg=inspect_package(a.result,a.baseline,profile=a.profile);out=summary(a.mode,pkg["manifest"]["deltaSha256"],package="consistent")
            out["components"]=pkg["components"];out["profile"]=a.profile
            if a.profile in ("pq","roots","field","closure"):out["execution"]="unverified";out["submittedGateCounts"]=pkg["submittedGateCounts"]
            if a.profile in ("field","closure"):out["submittedCandidateReviews"]=pkg["submittedCandidateReviews"]
            if any((a.pinned_source,a.pinned_manifest,a.reconstruct)):
                check(all((a.pinned_source,a.pinned_manifest,a.reconstruct)),"reconstruction-arguments")
                out["reconstruction"]=reconstruct(pkg,a.pinned_source,decode(readfile(a.pinned_manifest)),a.reconstruct)
            code=0
        elif a.mode=="summarize":
            d=decode(readfile(a.current));ref=decode(readfile(a.reference)) if a.reference else None
            if d.get("version") in RECEIPT_VERSIONS:
                check(hex64(d.get("candidate")) and d.get("postCandidate")==d["candidate"] and d.get("mode") in ("focused","strict"),"stale-receipt")
                check(d.get("fresh",0)+d.get("reused",0)==sum(not r.get("sharedExecution") for r in d["results"]),"receipt-work-counts")
                check(d["mode"]!="strict" or d.get("reused")==0,"strict-reused")
            diff=differential(d,ref);out=summary(a.mode,d.get("candidate"),diff,fresh=d.get("fresh",0),reused=d.get("reused",0))
            if ref:out["comparisonScope"]="id-state-only; reference not current evidence"
            code=1 if diff["missing"] or diff["counts"].get("fail") else 2 if diff["counts"].get("skipped") else 0
        else:out,code=run_mode(a)
    except (ReviewError,OSError,TypeError,KeyError,AttributeError,ValueError,subprocess.SubprocessError,RecursionError) as e:
        out=summary(a.mode,package="rejected" if a.mode=="intake" else "not-checked",diagnostics=[str(e) if type(e)is ReviewError else "invalid-or-unavailable"]);code=1
    if len(canonical(out))>=1200:out=summary(a.mode,package="rejected" if a.mode=="intake" else "not-checked",diagnostics=["summary-budget"]);code=1
    print(canonical(out).decode("ascii"));return code
if __name__=="__main__":sys.exit(main())

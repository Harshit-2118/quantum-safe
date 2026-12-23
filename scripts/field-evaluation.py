"""Offline field development evaluator. Never executes corpus source or reads a holdout."""
import argparse, collections, hashlib, json, math, os, re, shutil, subprocess, sys
from pathlib import Path, PurePosixPath

ROOT=Path(__file__).resolve().parents[1]
INDEX_SHA="143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a"
LABELS_SHA="e4dbec5924254a1b85c1cbe023cb2cca7f85a3fb0a3e79f8cf5ee5bf6ea94424"
REV="749c68003d97f42256fb91e54ab37416243e8936"
REVIEW_KEYS={"candidateId","label","recommendation","evidenceLine","reason","after"}
safe_id=re.compile(r"^[A-Za-z0-9_.:-]{1,180}$")
def need(ok):
    if not ok:raise ValueError("invalid field evaluation input")
def sha(b):return hashlib.sha256(b).hexdigest()
def hexhash(s):return type(s)is str and re.fullmatch("[a-f0-9]{64}",s) is not None
def items_unique(rows,key):
    need(type(rows)is list and all(type(v)is dict and isinstance(v.get(key),str) and safe_id.fullmatch(v[key]) for v in rows))
    out={v[key]:v for v in rows};need(len(out)==len(rows));return out
def read_json(raw):
    need(len(raw)<16*1024*1024)
    def pairs(xs):
        d={}
        for k,v in xs:need(k not in d);d[k]=v
        return d
    return json.loads(raw.decode("utf8"),object_pairs_hook=pairs,parse_constant=lambda _:need(False))
def read_path(path,limit=16*1024*1024):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size<=limit)
    b=path.read_bytes();need(len(b)<=limit);return b
def safe_file(root,name):
    need(type(name)is str and len(name)<512 and not re.search(r'[\\\0:\x00-\x20]',name))
    p=PurePosixPath(name);need(not p.is_absolute() and name==str(p) and all(x not in ("",".","..") for x in name.split("/")))
    need(not any(x.casefold() in {"holdout","holdouts","reserved","evaluation","evaluation-freeze","node_modules",".git"} for x in p.parts))
    current=root
    for x in p.parts:
        current=current/x
        need(not current.is_symlink() and not getattr(current,"is_junction",lambda:False)() and current.resolve().is_relative_to(root))
    return current
def _validate_index(root,index):
    root=Path(root)
    need(root.is_absolute() and root.is_dir() and root.resolve()==root and not root.is_symlink())
    need(type(index)is dict and set(index)=={"rev","files","rows"} and index["rev"]==REV)
    files=index["files"];need(type(files)is dict and 0<len(files)<=128 and len({k.casefold() for k in files})==len(files))
    cache={};total=0
    for name,digest in files.items():
        need(hexhash(digest));b=read_path(safe_file(root,name),2*1024*1024);total+=len(b);need(total<=5*1024*1024 and sha(b)==digest);cache[name]=b
    rows=index["rows"];ids=items_unique(rows,"id");need(0<len(ids)<=32 and len({r.get("path") for r in rows})==len(rows))
    for r in rows:
        need(set(r)=={"id","path","repo","commit","sha256","lines"} and r["path"] in cache and r["sha256"]==files[r["path"]] and
             type(r["lines"])is int and r["lines"]>0 and len(cache[r["path"]].decode("utf8").splitlines())==r["lines"] and
             re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",r["repo"]) and re.fullmatch(r"[a-f0-9]{40}",r["commit"]))
    return rows,cache
def validate_index(root,index):
    return _validate_index(Path(root).absolute(),index)[0]
def validate_reviews(queue,records,notes,index,labels):
    q=items_unique(queue,"candidateId");rr=items_unique(records,"candidateId");ss=items_unique(labels,"id")
    byentry=items_unique(index["rows"],"id")
    need(q and set(q)==set(rr) and type(notes)is dict and set(notes)==set(q))
    for k,r in rr.items():
        a=q[k];n=notes[k];entry=byentry.get(a.get("caseId"))
        need(entry is not None and a["lines"]==entry["lines"] and type(a["line"])is int and 1<=a["line"]<=entry["lines"] and set(r)==REVIEW_KEYS)
        need(r["label"] in ("correct","wrong-context","wrong-algorithm","duplicate","spurious","uncertain") and
             r["recommendation"] in ("none","supported","unsupported","uncertain") and
             r["after"] in ("retained","corrected","removed","unresolved","not-run") and
             type(r["evidenceLine"])is int and 1<=r["evidenceLine"]<=entry["lines"])
        need(r["reason"] in ("binding","purpose","operation","reference","test-only","example","comment","constant","wrong-provider","shadowed","duplicate","missing-context","unsupported","conflict","other"))
        need(r["label"]!="uncertain" or r["after"] in ("unresolved","not-run"))
        need(type(n)is dict and n.get("entryId")==a["caseId"] and n.get("after")==r["after"] and type(n.get("sourceLabelIds"))is list and len(set(n["sourceLabelIds"]))==len(n["sourceLabelIds"]))
        need(all(z in ss and ss[z]["entryId"]==a["caseId"] and ss[z]["sha256"]==entry["sha256"] for z in n["sourceLabelIds"]))
    return {"valid":True,"records":len(q),"labels":dict(collections.Counter(r["label"] for r in records)),"recommendations":dict(collections.Counter(r["recommendation"] for r in records))}
def metrics(tp,fp,fn):
    pr=tp/(tp+fp) if tp+fp else None;rc=tp/(tp+fn) if tp+fn else None
    return {"tp":tp,"fp":fp,"fn":fn,"precision":pr,"recall":rc,"f1":(2*pr*rc/(pr+rc) if pr+rc else 0.0) if pr is not None and rc is not None else None}
def match_sites(expected,predictions,relaxed=False):
    e=items_unique(expected,"id");p=items_unique(predictions,"id")
    need(type(relaxed)is bool)
    keys=("sha256","line","family","role") if relaxed else ("sha256","line","column","family","provider","role","evidence","context")
    def key(row):
        need(all(k in row for k in keys) and hexhash(row["sha256"]) and type(row["line"])is int and row["line"]>0)
        if not relaxed:need(row["column"] is None or type(row["column"])is int and row["column"]>0)
        vals=tuple(row[k] for k in keys)
        need(all(v is None or type(v) in (str,int) for v in vals))
        return None if any(v is None or isinstance(v,str) and v.casefold() in {"unknown","unavailable","uncertain",""} for v in vals) else vals
    buckets=collections.defaultdict(collections.deque)
    for i,row in sorted(p.items()):
        k=key(row)
        if k is not None:buckets[k].append(i)
    matches=[];miss=[]
    for i,row in sorted(e.items()):
        k=key(row)
        if k is not None and buckets[k]:matches.append({"expectedId":i,"predictionId":buckets[k].popleft()})
        else:miss.append(i)
    extra=sorted(set(p)-{m["predictionId"] for m in matches})
    return {**metrics(len(matches),len(extra),len(miss)),"matches":matches,"missed":miss,"extra":extra}

# Declared canonicalization applied to the immutable source-first ledger and
# actual scanner findings. It does not infer implementation or execution.
def label_unit(v):
    family=v["family"];role=v["role"]
    # Mode comes from source-first explicit reviewed constructor/receiver purpose.
    if family=="AES":
        mode=v["purpose"].split()[0]
        family="AES-"+mode if mode in ("GCM","CCM","GCM-SIV","OCB3","SIV") else "AES"
    return {**v,"family":family,"role":role,"evidence":"call"}
def supported(unit):
    # Current API surface, not every upstream method. Keep broad positives as
    # separate scope: old contracts do not model serialization, X509 builders,
    # random bytes, all AES modes, digest output/update or generic key objects.
    f,role,p=unit["family"],unit["role"],unit["provider"]
    if p=="hashlib":return f in {"MD5","SHA-1","SHA-256","SHA-512","SHA-224","SHA-384"} and role=="hash"
    if p=="cryptography":
        if f in {"AES-GCM","ChaCha20-Poly1305"}:return role in {"constructor","key-generation","encrypt","decrypt","encrypt-into","decrypt-into"}
        if f in {"RSA","X448"}:return role=="key-generation"
        if f in {"SHA-1","SHA-256","SHA-512","SHA-224","SHA-384","MD5"}:return role=="algorithm-constructor"
    return False
def observed_unit(file,row):
    f=row["rule"];c=row.get("callee") or "";role=row.get("operation")
    if f.startswith("RSA"):f="RSA"
    provider="hashlib" if c.startswith("hashlib.") else "hmac" if c.startswith("hmac.") else "cryptography" if c.startswith("cryptography.") else "node:crypto" if c.startswith(("node:crypto.","crypto.")) else "unknown"
    if c.startswith("hashlib."):role="hash"
    elif c.startswith("cryptography.hazmat.primitives.hashes."):role="algorithm-constructor"
    elif role=="aead-configuration":role="constructor"
    elif role=="symmetric-key-generation":role="key-generation"
    elif role=="encryption":role="encrypt-into" if c.endswith(".encrypt_into") else "encrypt"
    elif role=="decryption":role="decrypt-into" if c.endswith(".decrypt_into") else "decrypt"
    if not role:role="unknown"
    return {"id":file["id"]+":"+str(row["ordinal"]),"sha256":file["sha256"],"line":row["line"],"column":row["column"],"family":f,"provider":provider,"role":role,"evidence":"call" if row["evidence"]=="bound" else "text","context":"unknown"}
def deduplicate_labels(labels,index=None):
    # No corpus-specific ID special case. Same content may appear in more than
    # one entry. Require the positive occurrence set to agree before pooling.
    grouped=collections.defaultdict(lambda:collections.defaultdict(list))
    for v in labels:
        if v["eligiblePositive"]:grouped[v["sha256"]][v["entryId"]].append(v)
    order={r["id"]:i for i,r in enumerate(index["rows"])} if index else {}
    canonical=[];disputes=[]
    def signature(rows):
        return collections.Counter((v["line"],v["column"],v["family"],v["provider"],v["role"],v["evidence"]) for v in rows)
    for digest,entries in sorted(grouped.items()):
        ids=sorted(entries,key=lambda k:(order.get(k,10**9),k));first=entries[ids[0]]
        if any(signature(entries[k])!=signature(first) for k in ids[1:]):
            disputes.append({"sha256":digest,"entries":len(ids),"reason":"duplicate-source-label-conflict"});continue
        canonical.extend(label_unit(v) for v in first)
    return canonical,disputes
def scored_file(f):
    # The registered operation endpoint has Python targets only. Do not use
    # the observed family to filter predictions: wrong Python predictions count.
    return f["status"]=="parsed" and f["language"]=="python"

def measure(labels,receipt,index=None):
    canonical,disputes=deduplicate_labels(labels,index)
    file_by_sha={v["sha256"]:v for v in receipt["files"]}
    need(len(file_by_sha)==len(receipt["files"]))
    eligible=[v for v in canonical if v["sha256"] in file_by_sha and scored_file(file_by_sha[v["sha256"]]) and supported(v)]
    positives=[observed_unit(f,r) for f in receipt["files"] if scored_file(f) for r in f["rows"] if r["evidence"]=="bound"]
    excluded={f["id"]:sum(r["evidence"]=="bound" for r in f["rows"]) for f in receipt["files"]
              if f["status"]=="parsed" and not scored_file(f)}
    broad_available=[v for v in canonical if v["sha256"] in file_by_sha and file_by_sha[v["sha256"]]["status"]=="parsed"]
    unresolved=[v for v in canonical if v["sha256"] not in file_by_sha or file_by_sha[v["sha256"]]["status"]!="parsed"]
    # Exact core omits purpose context only because scanner does not emit source
    # role context such as test/library. Full strict endpoint must expose this.
    ecore=[{**v,"context":"source-invocation"} for v in eligible]
    pcore=[{**v,"context":"source-invocation"} for v in positives]
    core=match_sites(ecore,pcore);relaxed=match_sites(ecore,pcore,True)
    full=match_sites(eligible,positives)
    anchored=[]
    for f in receipt["files"]:
        if not scored_file(f):continue
        for row in f["rows"]:
            if row["evidence"]!="bound" or not row.get("sourceAnchor"):continue
            a=row["sourceAnchor"];need(type(a["line"]) is int and type(a["column"]) is int and a["line"]>0 and a["column"]>0)
            anchored.append({**observed_unit(f,row),"context":"source-invocation","line":a["line"],"column":a["column"]})
    anchor_result=match_sites(ecore,anchored) if len(anchored)==len(positives) and anchored else None
    line_expected=[{**v,"family":"line","role":"line"} for v in eligible]
    line_pred=[{**v,"family":"line","role":"line"} for v in positives]
    line_only=match_sites(line_expected,line_pred,True)
    slices={}
    for f in receipt["files"]:
        es=[v for v in ecore if v["sha256"]==f["sha256"]]
        ps=[v for v in pcore if v["sha256"]==f["sha256"]]
        rr=match_sites(es,ps,True)
        slices[f["id"]]={"language":f["language"],"status":f["status"],"broadPositives":sum(v["sha256"]==f["sha256"] for v in canonical),
                         "scored":scored_file(f),"unscoredBoundRows":excluded.get(f["id"],0),"eligibleSupported":len(es),"boundRows":len(ps),"relaxed":{k:rr[k] for k in ("tp","fp","fn","precision","recall","f1")}}
    # Slice the same matched population, rather than re-running the scanner or
    # crediting a detection multiple times. Context precision remains undefined.
    by_sha={v["sha256"]:v for v in (index or {}).get("rows",[])}
    matched_e={m["expectedId"] for m in relaxed["matches"]}
    matched_p={m["predictionId"] for m in relaxed["matches"]}
    lang_by_sha={v["sha256"]:v["language"] for v in receipt["files"]}
    def group(v,dimension):
        if dimension=="repository":return by_sha.get(v["sha256"],{}).get("repo","unknown")
        if dimension=="language":return lang_by_sha.get(v["sha256"],"unavailable")
        return v.get(dimension,"unknown")
    per_slice={}
    for dimension in ("family","provider","repository","language"):
        keys={group(v,dimension) for v in ecore+pcore}
        table={}
        for k in sorted(keys):
            le=[v for v in ecore if group(v,dimension)==k];lp=[v for v in pcore if group(v,dimension)==k]
            tp=sum(v["id"] in matched_e for v in le);fp=sum(v["id"] not in matched_p for v in lp);fn=len(le)-tp
            table[k]={**metrics(tp,fp,fn),"expected":len(le),"observed":len(lp)}
        per_slice[dimension]=table
    per_slice["source-reviewed-context"]={}
    for k in sorted({v["context"] for v in eligible}):
        le=[v for v in eligible if v["context"]==k];tp=sum(v["id"] in matched_e for v in le)
        per_slice["source-reviewed-context"][k]={"expected":len(le),"relaxedMatched":tp,"missing":len(le)-tp,"precision":None,"reason":"scanner does not establish reviewed purpose context"}
    # Full strict metrics are not meaningful while context is unreported.
    full.update(precision=None,recall=None,f1=None,unmeasuredContext=len(positives),reason="scanner output does not establish reviewed purpose context; zero strict matches is not a measured full-context accuracy rate")
    return {"version":1,"sourceOccurrenceScope":"selected supported invocation sites, not full repository or all ancillary API recall","broadUniquePositives":len(canonical),"duplicateLabelDisputes":disputes,
        "broadWithParsedLanguage":len(broad_available),"broadUnavailable":len(unresolved),"outsideSupportedOperationScope":len(broad_available)-len(eligible),
        "scoredLanguages":["python"],"unscoredBoundRows":excluded,"eligibleSupported":len(eligible),"boundRows":len(positives),"exactCoreWithoutPurposeContext":core,"relaxedFamilyRoleLine":relaxed,"relaxedLineOnly":line_only,"strictFullContext":full,"analyzerAnchorCore":anchor_result,"anchorCoverage":{"anchored":len(anchored),"bound":len(positives),"note":"Same-pass analyzer coordinates; prior baseline scanner has no separate anchor receipt. Report-coordinate endpoint stays unchanged."},"perEntry":slices,"perSlice":per_slice,"siteWeightedScope":"relaxed supported parsed-source endpoint only; unmatched rows are not automatically incorrect definite findings"}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--data-root",required=True,type=Path);p.add_argument("--index",required=True,type=Path);p.add_argument("--labels",required=True,type=Path);p.add_argument("--output-dir",required=True,type=Path);p.add_argument("--only",help="exact development entry ID, labels remain partial")
    a=p.parse_args();root=a.data_root.absolute();out=a.output_dir.absolute()
    need(not out.exists() and out.parent.resolve()==out.parent and not out.is_relative_to(root) and not out.is_relative_to(ROOT))
    idx_bytes=read_path(a.index);label_bytes=read_path(a.labels)
    need(sha(idx_bytes)==INDEX_SHA and sha(label_bytes)==LABELS_SHA)
    index=read_json(idx_bytes);labels=read_json(label_bytes)["labels"];rows,cache=_validate_index(root,index)
    if a.only:need(any(v["id"]==a.only for v in rows));rows=[v for v in rows if v["id"]==a.only]
    inputs=[];seen=set()
    for v in rows:
        if v["sha256"] in seen:continue
        seen.add(v["sha256"]);inputs.append({"id":v["id"],"sha256":v["sha256"],"language":"python" if v["path"].endswith(".py") else "javascript-typescript","source":cache[v["path"]].decode("utf8")})
    node=shutil.which("node");need(node is not None)
    env={**os.environ,"PYTHONPATH":"","PYTHONHOME":""}
    cmd=[node,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(ROOT/"scripts/pq-test-register.mjs").as_uri(),str(ROOT/"scripts/field-source-scan.mjs"),str(ROOT),sys.executable]
    r=subprocess.run(cmd,cwd=out.parent,input=json.dumps(inputs,ensure_ascii=False).encode(),capture_output=True,timeout=180,env=env)
    need(r.returncode==0 and 0<len(r.stdout)<16*1024*1024)
    receipt=read_json(r.stdout);need(len(receipt.get("files",[]))==len(inputs) and {v["id"] for v in receipt["files"]}=={v["id"] for v in inputs})
    expected={v["id"]:(v["sha256"],v["language"]) for v in inputs}
    for f in receipt["files"]:need((f["sha256"],f["language"])==expected[f["id"]])
    measured=measure(labels,receipt,index);partial=bool(a.only) or any(v["status"]!="parsed" or v["omittedLines"] or v["findingLimitReached"] for v in receipt["files"])
    summary={"version":1,"mode":"partial" if partial else "bounded","sourceIndexSha256":INDEX_SHA,"labelSha256":LABELS_SHA,"files":len(inputs),"nativeParsed":sum(v["status"]=="parsed" for v in receipt["files"]),"parserUnavailable":sum(v["status"]=="parser-unavailable" for v in receipt["files"]),"eligibleSupported":measured["eligibleSupported"],"boundRows":measured["boundRows"],"unscoredBoundRows":sum(measured["unscoredBoundRows"].values()),"humanReview":"pending","runtimeEvidence":"not-collected","scoreCredit":0,"exit":2 if partial else 0}
    out.mkdir(mode=0o700);(out/"native.json").write_text(json.dumps(receipt,sort_keys=True,ensure_ascii=False)+"\n");(out/"metrics.json").write_text(json.dumps(measured,sort_keys=True,ensure_ascii=False)+"\n");(out/"summary.json").write_text(json.dumps(summary,sort_keys=True)+"\n")
    print(json.dumps(summary,separators=(",",":")));return summary["exit"]
if __name__=="__main__":
    try:sys.exit(main())
    except (ValueError,TypeError,KeyError,AttributeError,OSError,subprocess.SubprocessError):
        print('{"status":"invalid-or-unusable","exit":1}');sys.exit(1)

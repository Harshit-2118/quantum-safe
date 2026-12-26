"""Independent offline V2 scorer. Imports no scanner or project code.
Historic normalization is deliberately retained separately from full display keys.
"""
import argparse, collections, hashlib, json, pathlib, re, sys
P=pathlib.Path
REFERENCES={"source-index.json":"143a612a77bafe3a8ce593bb6390947e8dfbb22baedbdf93dd1c6d4233216a4a",
 "labels.json":"e4dbec5924254a1b85c1cbe023cb2cca7f85a3fb0a3e79f8cf5ee5bf6ea94424",
 "rubric.json":"030cc32f0b52c43be29c11259b1e3684e3f38d6570e419e8721f94bb686c8dc6",
 "final-metrics.json":"44f44444fac6d70bf74c1e8082e8baef0599d7f552c2e312f9dfcf253761be05"}
LANGS={"py":"python","js":"javascript","ts":"typescript"}
KEYRAW=("sha256","line","column","family","provider","role","evidence","context")
KEYNORM=("sha256","line","family","role")
ROLE_ALIAS={"generate":"key-generation","derive":"key-derivation","initialize":"digest","one-shot":"digest","sign":"signing","verify":"verification",
 "initialize-sign":"signature-configuration","initialize-verify":"verification-configuration","initialize-encrypt":"aead-configuration","initialize-decrypt":"aead-configuration"}
def need(ok,reason):
    if not ok: raise ValueError(reason)
def sha(b):return hashlib.sha256(b).hexdigest()
def dump(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"))
def ident(prefix,v):return prefix+"-"+sha(dump(v).encode("utf8"))
def strict(s):
    def obj(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate JSON key")
            out[k]=v
        return out
    return json.loads(s,object_pairs_hook=obj,parse_constant=lambda _:need(False,"nonfinite"))
def read(path):
    need(path.is_file() and not path.is_symlink() and path.stat().st_size<=16*1024*1024,"invalid input file")
    return path.read_bytes()
def load_json(path):return strict(read(path))
def load_rows(path):return [strict(x) for x in read(path).splitlines()]
def jsonl(path,rows):path.write_text("".join(dump(x)+"\n" for x in rows),encoding="utf8",newline="\n")
def uniq(values,key):
    out={v[key]:v for v in values};need(len(out)==len(values),"duplicate identity")
    return out
def references(ref,root):
    allrefs={}
    for name,digest in REFERENCES.items():
        b=read(ref/name);need(sha(b)==digest,"immutable reference changed")
        allrefs[name]=strict(b)
    idx=allrefs["source-index.json"]; cache={}
    # Only the pinned explicit paths are read. Never enumerate adjacent data.
    for name,digest in idx["files"].items():
        parts=P(name).parts;need(parts[:2] in (("tests","real-sources"),("tests","api-sources")) and ".." not in parts and not P(name).is_absolute(),"out of scope path")
        p=root
        for part in parts:
            p=p/part;need(not p.is_symlink(),"symlink")
        b=read(p);need(sha(b)==digest,"source identity changed")
        cache[name]=b
    canonical={}
    for f in idx["rows"]:
        need(f["sha256"]==idx["files"][f["path"]],"index mismatch")
        need(len(cache[f["path"]].decode("utf8").splitlines())==f["lines"],"line coverage changed")
        canonical.setdefault(f["sha256"],f)
    need(len(idx["rows"])==13 and len(canonical)==12 and len({f["repo"] for f in canonical.values()})==11,"scope changed")
    return allrefs,canonical,cache
def pyfamily(v):
    family=v["family"]
    if family=="AES":
        mode=v["purpose"].split()[0]
        if mode in ("GCM","CCM","GCM-SIV","OCB3","SIV"):family="AES-"+mode
    return family
def pysupported(v):
    f,p,role=pyfamily(v),v["provider"],v["role"]
    if p=="hashlib":return f in {"MD5","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512"} and role=="hash"
    if p!="cryptography":return False
    if f in {"AES-GCM","ChaCha20-Poly1305"}:return role in {"constructor","key-generation","encrypt","decrypt","encrypt-into","decrypt-into"}
    if f in {"RSA","X448"}:return role=="key-generation"
    return f in {"MD5","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512"} and role=="algorithm-constructor"
def expected(ref,canonical,cache):
    order={v["id"]:i for i,v in enumerate(ref["source-index.json"]["rows"])}
    result=[]
    groups=collections.defaultdict(lambda:collections.defaultdict(list))
    for v in ref["labels.json"]["labels"]:
        if v["eligiblePositive"]:groups[v["sha256"]][v["entryId"]].append(v)
    def pkey(v):return tuple(v[k] for k in ("line","column","family","provider","role","evidence"))
    for digest,byentry in sorted(groups.items()):
        ids=sorted(byentry,key=lambda k:order[k]);first=byentry[ids[0]]
        need(all(collections.Counter(map(pkey,byentry[k]))==collections.Counter(map(pkey,first)) for k in ids),"alias label conflict")
        for v in first:
            if pysupported(v):result.append({**{k:v[k] for k in ("sha256","line","column","provider","role")},"family":pyfamily(v),"referenceId":v["id"]})
    rub=ref["rubric.json"]; byid=uniq(rub["labels"],"id");ids=rub["eligibleLabelIds"]
    need(len(ids)==len(set(ids)),"duplicate rubric target")
    groups=collections.defaultdict(lambda:collections.defaultdict(list))
    for i in ids:
        v=byid[i];need(v["disposition"]=="eligible-anchor","not an anchor")
        f=canonical[v["sha256"]];source=cache[f["path"]].decode("utf8").replace("\r\n","\n").split("\n")
        s=source[v["line"]-1];offset=v["column"]-1;need(0<=offset<=len(s),"bad reference position")
        groups[v["sha256"]][v["entryId"]].append({"referenceId":v["id"],"sha256":v["sha256"],"line":v["line"],"column":len(s[:offset].encode("utf-16-le"))//2+1,"family":v["expectedFamily"],"provider":v["expectedProvider"],"role":v["expectedRole"]})
    order={v["id"]:i for i,v in enumerate(rub["entries"])}
    for digest,byentry in sorted(groups.items()):
        ids=sorted(byentry,key=lambda k:order[k]);first=byentry[ids[0]]
        sig=lambda rows:collections.Counter(tuple(v[k] for k in ("line","column","family","provider","role")) for v in rows)
        need(all(sig(byentry[k])==sig(first) for k in ids),"rubric alias label conflict")
        result.extend(first)
    for v in result:
        f=canonical[v["sha256"]];v.update(id=ident("L",v["referenceId"]),sourceId=f["id"],repository=f["repo"],language=LANGS[f["path"].rsplit(".",1)[1]],evidence="call",context="source-invocation")
    need(len(uniq(result,"id"))==173,"V2 scope changed")
    return sorted(result,key=lambda v:v["referenceId"])
def compat(v,p,row):
    vp=v.get("expectedProvider") or v.get("canonicalProvider") or v.get("provider")
    vr=v.get("expectedRole") or v.get("canonicalRole") or v.get("role")
    vr=ROLE_ALIAS.get(vr,vr)
    if v["disposition"]=="outside-exact-family" and row.get("algorithmStatus")!="unresolved-key-type" and not (row.get("conditional") is True and row.get("callerSites")):return False
    return vp==p["provider"] and vr==p["role"]
def predicted(files,ref,canonical,labels):
    need(len(uniq(files,"sourceId"))==12 and {f["sha256"] for f in files}==set(canonical),"missing or duplicate coverage")
    target={(v["sha256"],v["line"]) for v in labels}
    rubric=ref["rubric.json"]; bysite=collections.defaultdict(list)
    for v in rubric["labels"]:
        if v["disposition"]!="duplicate":bysite[v["sha256"],v["line"]].append(v)
    rows=[]
    for f in files:
        source=canonical[f["sha256"]]; need(f["sourceId"]==source["id"],"alias substitution")
        need(f["language"]==LANGS[source["path"].rsplit(".",1)[1]],"language mismatch")
        need(f["status"] in ("parsed","parse-error","parser-unavailable","unsupported"),"invalid parse state")
        raw=sorted(f["rows"],key=lambda x:x["ordinal"])
        need([x["ordinal"] for x in raw]==list(range(1,len(raw)+1)),"missing/repeated ordinal")
        need(f["rowCount"]==len(raw),"row count mismatch")
        for row in raw:
            need(row["evidence"] in ("bound","text"),"unsupported evidence")
            need(type(row["line"]) is int and 1<=row["line"]<=source["lines"] and type(row["column"]) is int and row["column"]>=1,"invalid display position")
            if row.get("sourceAnchor"):
                a=row["sourceAnchor"];need(set(a)=={"line","column"} and type(a["line"]) is int and 1<=a["line"]<=source["lines"] and type(a["column"]) is int and a["column"]>=1,"invalid anchor")
            c=row.get("callee") or "";family=row["rule"];role=row.get("operation")
            if family.startswith("RSA"):family="RSA"
            if f["language"]=="python":
                provider="hashlib" if c.startswith("hashlib.") else "hmac" if c.startswith("hmac.") else "cryptography" if c.startswith("cryptography.") else "node:crypto" if c.startswith(("node:crypto.","crypto.")) else "unknown"
                if provider=="hashlib":role="hash"
                elif c.startswith("cryptography.hazmat.primitives.hashes."):role="algorithm-constructor"
                elif role=="aead-configuration":role="constructor"
                elif role=="symmetric-key-generation":role="key-generation"
                elif role=="encryption":role="encrypt-into" if c.endswith(".encrypt_into") else "encrypt"
                elif role=="decryption":role="decrypt-into" if c.endswith(".decrypt_into") else "decrypt"
            else:
                if family=="EC key generation":family="EC"
                if not role:
                    role="digest" if c.endswith((".createHash",".hash")) else "mac" if c.endswith(".createHmac") else "unknown"
                provider="node:crypto" if c.startswith(("node:crypto.","crypto.")) else "WebCrypto" if c.startswith("webcrypto.") else "unknown"
            p={"referenceId":f["sourceId"]+":"+str(row["ordinal"]),"sourceId":f["sourceId"],"sha256":f["sha256"],"language":f["language"],"repository":source["repo"],"line":row["line"],"column":row["column"],"family":family,"provider":provider,"role":role or "unknown","context":"source-invocation","evidence":"call" if row["evidence"]=="bound" else "text"}
            p["id"]=ident("P",[p["referenceId"],p["sha256"],p["line"],p["column"],p["family"],p["provider"],p["role"],p["evidence"]])
            reason="scored"
            if row["evidence"]!="bound":reason="not-bound"
            elif f["status"]!="parsed":reason="parser-unavailable"
            elif f["language"]!="python":
                a=row.get("sourceAnchor") or row;site=(p["sha256"],a["line"])
                if site not in target and any(v["disposition"] in ("unsupported","lifecycle-not-anchor","outside-exact-family") and v.get("evidence") in ("call","unknown") and compat(v,p,row) for v in bysite[site]):reason="reviewed-compatible-outside-anchor-scope"
            rows.append({**p,"scope":reason,"anchor":row.get("sourceAnchor"),"sourceEvidence":row["evidence"],"algorithmStatus":row.get("algorithmStatus"),"conditional":row.get("conditional",False),"callerSites":row.get("callerSites",[]),"callee":row.get("callee"),"assessment":row.get("assessment")})
    uniq(rows,"id")
    return rows
def join(labels,preds,phase,mode):
    keys=KEYRAW if mode=="raw" else KEYNORM
    def key(x):
        vals=tuple(x[k] for k in keys)
        return vals if all(v is not None and not(isinstance(v,str) and v.casefold() in {"unknown","unavailable","uncertain",""}) for v in vals) else None
    preds=[p for p in preds if p["scope"]=="scored"]
    by=collections.defaultdict(collections.deque)
    for p in sorted(preds,key=lambda v:v["referenceId"]):
        if key(p) is not None:by[key(p)].append(p)
    rows=[];used=set()
    def row(l,p):
        v=l or p
        return {"phase":phase,"mode":mode,"label":l["id"] if l else None,"prediction":p["id"] if p else None,"language":v["language"]}
    for l in sorted(labels,key=lambda v:v["referenceId"]):
        k=key(l);p=by[k].popleft() if k is not None and by[k] else None
        if p:used.add(p["id"])
        rows.append(row(l,p))
    rows.extend(row(None,p) for p in sorted(preds,key=lambda v:v["referenceId"]) if p["id"] not in used)
    return rows
def counts(rows):
    c=collections.Counter("tp" if x["label"] and x["prediction"] else "fp" if x["prediction"] else "fn" for x in rows)
    tp,fp,fn=(c[k] for k in ("tp","fp","fn"));pr=tp/(tp+fp) if tp+fp else None;rc=tp/(tp+fn) if tp+fn else None
    return {"tp":tp,"fp":fp,"fn":fn,"eligible":tp+fn,"precision":pr,"recall":rc,"f1":(2*pr*rc/(pr+rc) if pr+rc else 0.) if pr is not None and rc is not None else None}
def verify_detail(labels,pred,detail):
    want=[]
    for phase in ("base","final"):
        for mode in ("raw","normalized"):want+=join(labels,pred[phase],phase,mode)
    need(len(detail)==len(want),"missing endpoint rows")
    # Ignore order only, never multiplicity or altered endpoint pairing.
    need(collections.Counter(map(dump,detail))==collections.Counter(map(dump,want)),"arithmetic or pairing changed")
    return [{"phase":phase,"mode":mode,**counts([r for r in want if r["phase"]==phase and r["mode"]==mode])} for phase in ("base","final") for mode in ("raw","normalized")]
def verify_export(evidence,reference,source):
    ref,canonical,cache=references(reference,source);labels=expected(ref,canonical,cache)
    files=load_rows(evidence/"detail-v2-raw-predictions.jsonl"); phases={}
    for phase in ("base","final"):
        group=[{k:v for k,v in f.items() if k!="phase"} for f in files if f["phase"]==phase]
        phases[phase]=predicted(group,ref,canonical,labels)
    need(len(files)==24,"wrong phase coverage")
    need(load_rows(evidence/"detail-v2-labels.jsonl")==labels,"changed label endpoints")
    exported=load_rows(evidence/"detail-v2-prediction-units.jsonl")
    need(exported==[{**p,"phase":phase} for phase in ("base","final") for p in phases[phase]],"prediction canonicalization changed")
    detail=load_rows(evidence/"detail-v2.jsonl")
    return verify_detail(labels,phases,detail)
def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument("--reference",type=P,required=True);ap.add_argument("--source",type=P,required=True);ap.add_argument("--evidence",type=P,required=True);args=ap.parse_args()
    try:print(dump({"status":"verified","totals":verify_export(args.evidence,args.reference,args.source)}));return 0
    except (ValueError,KeyError,TypeError,OSError,UnicodeError,IndexError):print('{"status":"rejected"}');return 1
if __name__=="__main__":sys.exit(main())

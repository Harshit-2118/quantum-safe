"""Validate a scoped development scenario registry and revision-bound case results."""
import argparse
import csv
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
import re

HEX=re.compile(r"[0-9a-f]{64}\Z")
ID=re.compile(r"[A-Z][A-Z0-9:-]{1,79}\Z")
LANG={"python","node","mixed","neutral"}
CORE={"id","language","provider","operation","scope","sourceProperty","callerPolicy","expected",
      "capability","fixture","harness","testCase","review"}
SEM=("language","provider","operation","scope","sourceProperty","callerPolicy")
STATUS={"pass","fail","skipped","unusable"}

def reject(message):
    raise ValueError(message)

def read(path):
    def pairs(entries):
        out={}
        for key,value in entries:
            if key in out:reject("duplicate JSON key")
            out[key]=value
        return out
    return json.loads(path.read_text(encoding="utf-8"),object_pairs_hook=pairs,
                      parse_constant=lambda v:reject("non-JSON constant"))

def fields(obj,required,optional=()):
    if type(obj) is not dict or not required<=obj.keys() or obj.keys()-required-set(optional):
        reject("invalid object fields")

def line(value):
    return (type(value) is str and value==value.strip() and 0<len(value)<=500 and
            not any(ord(c)<32 or 127<=ord(c)<160 for c in value))

def sha(value):
    return type(value) is str and HEX.fullmatch(value)

def ident(value):
    return type(value) is str and ID.fullmatch(value)

def truth(value,top=True):
    if value is None:return not top
    if type(value) is str:return bool(line(value))
    if type(value) in (bool,int):return True
    if type(value) is list:return (not top or bool(value)) and all(truth(item,False) for item in value)
    if type(value) is dict:return (not top or bool(value)) and all(line(key) and truth(item,False) for key,item in value.items())
    return False

def verify_file(root, item):
    fields(item,{"path","sha256"})
    s=item["path"]
    if not line(s) or any(x in s for x in ("\\",":")) or any(p in ("",".","..") for p in s.split("/")) or not s.startswith("scripts/"):
        reject("invalid scoped file identity")
    if any(token in s.casefold() for token in ("holdout", "reserved", "frozen-evaluation", "private-project", "reviewer-draft")):
        reject("not an eligible development artifact")
    if not sha(item["sha256"]):reject("invalid file digest")
    p=root
    for part in PurePosixPath(s).parts:
        p=p/part
        if p.is_symlink():reject("symlink in fixture or harness identity")
    if not p.is_file() or hashlib.sha256(p.read_bytes()).hexdigest()!=item["sha256"]:
        reject("fixture or harness missing or changed")

def validate(parts, root):
    rows,seen_files,fixture_members={},set(),{}
    for registry in parts:
        fields(registry,{"version","scenarios"})
        if type(registry["version"]) is not int or registry["version"]!=1 or type(registry["scenarios"]) is not list or not registry["scenarios"]:
            reject("invalid registry version or empty scenarios")
        for r in registry["scenarios"]:
            fields(r,CORE,{"duplicateOf","reason"})
            key=r["id"]
            if not ident(key) or key in rows:reject("invalid or duplicate scenario ID")
            if (type(r["language"]) is not str or r["language"] not in LANG
                or type(r["review"]) is not str or r["review"] not in ("pending","challenged","disputed")
                or not all(line(r[k]) for k in (*SEM,"capability","testCase")) or not truth(r["expected"])):
                reject("invalid semantics or missing expectation")
            if ("duplicateOf" in r or r["review"]=="disputed") and not line(r.get("reason")):
                reject("duplicate or disputed behavior needs a reason")
            if "reason" in r and not line(r["reason"]):reject("invalid reason")
            if "duplicateOf" in r and not ident(r["duplicateOf"]):reject("invalid duplicate reference")
            for name in ("fixture","harness"):
                fields(r[name],{"path","sha256"})
                if not line(r[name]["path"]) or not sha(r[name]["sha256"]):reject("malformed file identity")
                file=(r[name]["path"],r[name]["sha256"])
                if file not in seen_files:
                    verify_file(root,r[name]);seen_files.add(file)
            f=r["fixture"]["path"]
            if f.endswith(".json"):
                if f not in fixture_members:
                    obj=read(root/f)
                    entries=(obj.get("cases",obj.get("scenarios")) if isinstance(obj,dict) else obj)
                    if not isinstance(entries,list) or any(not isinstance(e,dict) or not ident(e.get("id")) for e in entries):
                        reject("JSON fixture has no exact stable members")
                    members={e["id"] for e in entries}
                    if len(members)!=len(entries):reject("duplicate JSON fixture members")
                    fixture_members[f]=members
                if r["testCase"] not in fixture_members[f]:reject("testCase absent from JSON fixture")
            rows[key]=r
    if not rows:reject("empty registry")
    def base(r):
        return tuple(" ".join(r[k].casefold().split()) for k in SEM)
    def expected(r):
        return json.dumps(r["expected"],sort_keys=True,separators=(",",":"),ensure_ascii=False)
    roots,keys,binding={},{},{}
    for key,r in rows.items():
        if "duplicateOf" in r:
            target=rows.get(r["duplicateOf"])
            # Direct-to-representative only; rejects chains/cycles including self.
            if target is None or "duplicateOf" in target:reject("dangling, chained or cyclic duplicate")
            if base(r)!=base(target) or expected(r)!=expected(target):
                reject("duplicate has differing semantics or conflicting truth")
            if target["review"]=="disputed" and r["review"]!="disputed":
                reject("a duplicate may not rehabilitate a disputed representative")
            roots[key]=target["id"]
        else:
            semantic=base(r)
            if semantic in keys:reject("unacknowledged duplicate or conflicting semantic truth")
            keys[semantic]=key;roots[key]=key
        exe=(r["fixture"]["path"],r["harness"]["path"],r["testCase"],r["language"])
        if exe in binding and binding[exe]!=roots[key]:reject("executable case belongs to competing scenarios")
        binding[exe]=roots[key]
    return rows,roots

def ingest(envelopes, rows, roots, revision):
    if not sha(revision):reject("invalid evaluated revision")
    state=defaultdict(list)
    seen=set()
    for blob in envelopes:
        fields(blob,{"version","revision","runtime","lane","results"})
        if type(blob["version"]) is not int or blob["version"]!=1 or blob["revision"]!=revision:
            reject("foreign or stale result envelope")
        lane=blob["lane"]
        if lane not in ("native","adapter","historical"):reject("invalid evidence lane")
        runtime=blob["runtime"]
        fields(runtime,{"engine","version","platform"})
        if not all(line(s) for s in runtime.values()):reject("invalid runtime identity")
        if type(blob["results"]) is not list or not blob["results"]:reject("missing per-case results")
        records=set()
        for e in blob["results"]:
            fields(e,{"id","status","fixtureSha256","harnessSha256","missed","unexpectedDefinite"},{"reason"})
            key=e["id"]
            if not ident(key) or key not in rows or key in records:reject("unknown or repeated case result")
            records.add(key)
            r=rows[key]
            if e["fixtureSha256"]!=r["fixture"]["sha256"] or e["harnessSha256"]!=r["harness"]["sha256"]:reject("stale case hashes")
            runkey=(roots[key],lane,*(" ".join(runtime[x].casefold().split()) for x in ("engine","version","platform")))
            if runkey in seen:reject("repeated runtime evidence for one representative")
            seen.add(runkey)
            status=e["status"]
            if type(status) is not str or status not in STATUS:reject("invalid case status")
            counts=(e["missed"],e["unexpectedDefinite"])
            if status in {"skipped","unusable"}:
                if counts!=(None,None) or not line(e.get("reason")):reject("non-executed scope cannot have measurement counts")
            elif any(type(c) is not int or c<0 or c>1000000 for c in counts) or status=="pass" and counts!=(0,0):
                reject("invalid or contradictory measurement counts")
            if "reason" in e and not line(e["reason"]):reject("invalid measurement note")
            if status in ("fail","unusable","skipped") and not line(e.get("reason")):reject("non-pass requires reason")
            state[roots[key]].append(dict(e,lane=lane,runtime=runtime))
    return state

def report(rows,roots,state,revision):
    overview=defaultdict(Counter)
    cases=[]
    for key,r in sorted(rows.items()):
        group=(r["language"],r["capability"])
        count=overview[group]
        count["authored"]+=1
        if key!=roots[key]:
            count["duplicates"]+=1
            cases.append(dict(id=key,representative=roots[key],language=r["language"],capability=r["capability"],
                              status="duplicate",reason=r["reason"],runs=[]))
            continue
        count["deduplicated"]+=1
        count["runnable"]+=1 # exact scoped fixture and harness files verified
        runs=sorted(state[key],key=lambda x: (x["lane"],*(x["runtime"][k] for k in ("engine","version","platform"))))
        native=[x for x in runs if x["lane"]=="native"]
        measured=[x for x in native if x["status"] in ("pass","fail")]
        count["nativeExecuted"]+=bool(measured)
        count["historicalEvidence"]+=any(x["lane"]=="historical" for x in runs)
        count["adapterEvidence"]+=any(x["lane"]=="adapter" for x in runs)
        if r["review"]=="challenged":count["internallyChallenged"]+=1
        s={x["status"] for x in native}
        if r["review"]=="disputed" or {"pass","fail"}<=s:status="disputed"
        else:status=next((x for x in ("fail","pass","unusable","skipped") if x in s),"not-measured")
        count[{"pass":"passed","fail":"failed","not-measured":"notMeasured"}.get(status,status)]+=1
        count["missed"]+=max((x["missed"] for x in measured),default=0)
        count["unexpectedDefinite"]+=max((x["unexpectedDefinite"] for x in measured),default=0)
        cases.append(dict(id=key,representative=key,language=r["language"],capability=r["capability"],
                          status=status,runs=runs,**({"reason":r["reason"]} if "reason" in r else {})))
    cols=("authored","duplicates","deduplicated","runnable","nativeExecuted","passed","failed","skipped",
          "unusable","disputed","notMeasured","internallyChallenged","independentlyReviewed",
          "historicalEvidence","adapterEvidence","missed","unexpectedDefinite")
    cells=[{"language":l,"capability":c,**{k:count[k] for k in cols}}
           for (l,c),count in sorted(overview.items())]
    totals={k:sum(r[k] for r in cells) for k in cols}
    return dict(version=1,revision=revision,verifiedDistinctNativeLowerBound=totals["passed"],
                scope="development only; not population accuracy",totals=totals,byLanguageCapability=cells,cases=cases)

def outcome_type(row):
    e=row["expected"]
    if isinstance(e,dict):
        if e.get("coverage") in {"partial","rejected"} or (row["id"]=="EMX06" and e.get("requiresWholeMixedPath")):
            return "incomplete"
        if e.get("count")==0 or e.get("labeled")==0 or row["id"] in {"EMX04","EMX07"}:
            return "explicit-negative"
        if e.get("absent") or any(v is None or v=="unknown" for v in e.get("fields",{}).values()):
            return "expected-unknown-or-omission"
    if isinstance(e,str) and ("unknown" in e.casefold() or "unresolved" in e.casefold()):
        return "expected-unknown-or-omission"
    return "positive-or-multifield"

def write_report(result, rows, output, csv_output):
    output.write_text(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    if csv_output:
        with csv_output.open("w",encoding="utf-8",newline="") as f:
            columns=("id","representative","language","capability","status","reason",
                     "provider","operation","scope","sourceProperty","callerPolicy","expected",
                     "fixture","harness","testCase","review","outcomeClass")
            w=csv.DictWriter(f,columns,extrasaction="ignore",lineterminator="\n");w.writeheader()
            for c in result["cases"]:
                r=rows[c["id"]]
                record={**r,**c,"outcomeClass":outcome_type(r),"fixture":r["fixture"]["path"],"harness":r["harness"]["path"],
                        "expected":json.dumps(r["expected"],sort_keys=True,ensure_ascii=False)}
                w.writerow(record)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path(__file__).resolve().parents[1])
    p.add_argument("--registry",action="append",type=Path,required=True)
    p.add_argument("--evidence",action="append",type=Path,default=[])
    p.add_argument("--revision",required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--csv",type=Path)
    a=p.parse_args()
    root=a.root.resolve()
    if any(x and x.resolve().is_relative_to(root) for x in (a.output,a.csv)):
        p.error("outputs must be outside candidate/scanner input")
    if a.csv and a.csv.resolve()==a.output.resolve():p.error("CSV and JSON outputs must be distinct")
    try:
        rows,reps=validate([read(x) for x in a.registry],root)
        state=ingest([read(x) for x in a.evidence],rows,reps,a.revision)
    except (AttributeError,KeyError,ValueError,TypeError,OSError,RecursionError):
        p.error("invalid registry, scoped identities or result evidence")
    result=report(rows,reps,state,a.revision)
    write_report(result,rows,a.output,a.csv)
    print("Language   Capability                 Authored Unique Native Pass Fail Skip Unusable Disputed")
    for r in result["byLanguageCapability"]:
        print(f'{r["language"]:10} {r["capability"][:26]:26} '+" ".join(str(r[k]) for k in (
            "authored","deduplicated","nativeExecuted","passed","failed","skipped","unusable","disputed")))
    print("Verified distinct native development lower bound:",result["verifiedDistinctNativeLowerBound"])
    return bool(result["totals"]["failed"] or result["totals"]["unusable"] or result["totals"]["disputed"])

if __name__=="__main__":raise SystemExit(main())

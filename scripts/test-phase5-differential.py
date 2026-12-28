#!/usr/bin/env python3
"""Pre-change independent comparator self-checks and rehashed mutations.

Actual worker and public-CLI baseline runs use separate scanner roots, private
inert fixtures and bounded child processes. The fixture is never executed.
"""
from __future__ import annotations
import argparse, base64, copy, csv, hashlib, json, os, platform, runpy, shutil, signal
import stat, subprocess, sys, tempfile, threading, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
C=runpy.run_path(str(ROOT/"scripts/phase5-differential.py"))
sha=C["digest"]; canonical=C["canonical"]; decode=C["strict_json"]
Invalid=C["Invalid"]; Unavailable=C["Unavailable"]
capture=C["capture"]; compare=C["compare_receipts"]
SCHEMA=ROOT/"schemas"
BASE_TREE="c638ddce5253a98a2594b2ff5ab67aa3faee4b01d1071543f62cfca355b58ef1"
FIXTURE={
    "a.py": "import hashlib\nimport hmac\nvalue=hashlib.sha256(b'fixture')\na=hashlib.md5(b'sample')\nb=hashlib.pbkdf2_hmac('sha256',b'fake',b'salt',1024)\nc=hmac.new(b'fake',b'data','sha256')\n",
    "b.py": "from hashlib import sha512 as digest\ndigest(b'fixture')\n",
}
FIXTURE_SHA=sha(canonical({k:sha(v.encode()) for k,v in FIXTURE.items()}))
WORKER_CODE = """import ast,json,sys
from pathlib import Path
p=Path(sys.argv[1])
scope={}
exec(compile(p.read_bytes(),str(p),'exec'),scope)
r=json.load(sys.stdin)
if sys.argv[2]=='worker-flow':
 s=r['a.py'];result=scope['analyze_flow'](ast.parse(s),s,'a.py')
elif sys.argv[2]=='worker-project':
 result=scope['ProjectFlow'](r).analyze()
else:
 raise ValueError('lane')
print(json.dumps(result))
"""
ENV_SPEC={"timezone":"UTC","locale":"C.UTF-8","python":"-I -B -S","home":"private-per-child",
          "cwd":"isolated-fixture-for-worker/explicit-scanner-for-cli",
          "env":"allowlisted-no-tokens-no-pythonpath-no-node-options"}
RUNTIME_SPEC={"python":platform.python_version(),"platform":platform.system(),
              "machine":platform.machine()}
NODE=shutil.which("node")
if NODE:
    RUNTIME_SPEC["node"]=subprocess.check_output([NODE,"--version"],text=True,timeout=5).strip()
else:
    RUNTIME_SPEC["node"]="unavailable"

def env_for(root, tmp):
    runtime={**{k:os.environ[k] for k in ("SYSTEMROOT","WINDIR","COMSPEC") if k in os.environ},
       "PATH":os.pathsep.join(dict.fromkeys([str(Path(sys.executable).parent),
          str(Path(NODE).parent) if NODE else os.defpath,os.defpath])),
       "LANG":"C.UTF-8","LC_ALL":"C.UTF-8","TZ":"UTC","HOME":str(tmp),
       "USERPROFILE":str(tmp),"TEMP":str(tmp),"TMP":str(tmp),"TMPDIR":str(tmp),
       "PYTHONDONTWRITEBYTECODE":"1","PYTHONNOUSERSITE":"1","NO_COLOR":"1",
       "QS_PHASE1_RUNTIME":str(root),"QS_PHASE1_SOURCE_ROOT":str(root),
       "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":os.devnull,
       "GIT_TERMINAL_PROMPT":"0"}
    return runtime

def bounded(argv, cwd, env, request=b"", timeout=120):
    """Hard stream limits, portable group timeout; bounded fixture stdin."""
    start=time.monotonic()
    try:
        child=subprocess.Popen(argv,cwd=cwd,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,start_new_session=os.name=="posix",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name=="nt" else 0)
    except OSError:
        return b"",b"",None,"spawn-failed",0
    over=threading.Event()
    outputs=[bytearray(),bytearray()]
    def reader(i,pipe,limit):
        try:
            while chunk:=pipe.read(65536):
                remaining=limit-len(outputs[i]);outputs[i].extend(chunk[:max(remaining,0)])
                if len(chunk)>remaining:over.set(); break
        finally:pipe.close()
    def write():
        try:child.stdin.write(request);child.stdin.flush()
        except (OSError,ValueError):pass
        finally:child.stdin.close()
    th=[threading.Thread(target=reader,args=(0,child.stdout,C["MAX_BYTES"]),daemon=True),
        threading.Thread(target=reader,args=(1,child.stderr,C["MAX_STDERR"]),daemon=True),
        threading.Thread(target=write,daemon=True)]
    for t in th:t.start()
    state="completed"
    while child.poll() is None or any(t.is_alive() for t in th):
        if over.is_set() or time.monotonic()-start>timeout:
            state="overflow" if over.is_set() else "timeout"
            try:
                if os.name=="posix":os.killpg(child.pid,signal.SIGKILL)
                else:child.kill()
            except ProcessLookupError:pass
            break
        time.sleep(.02)
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill();child.wait()
    for t in th:t.join(timeout=2)
    if over.is_set():state="overflow"
    return bytes(outputs[0]),bytes(outputs[1]),child.returncode,state,round(1000*(time.monotonic()-start))

def fixture(target):
    target.mkdir()
    for name,src in FIXTURE.items(): (target/name).write_bytes(src.encode())
    # Same bytes and relative names; no interpreter imports or executes these.
    assert sha(canonical({k:sha((target/k).read_bytes()) for k in FIXTURE}))==FIXTURE_SHA

def invoke(root, tree, lane, tmp, target):
    worker=root/"src/lib/python-flow.py"
    source_sha=sha(worker.read_bytes())
    request=b""
    if lane.startswith("worker-"):
        argv=[sys.executable,"-I","-B","-S","-c",WORKER_CODE,str(worker),lane]
        semantic_command=["python","-I","-B","-S","-c",sha(WORKER_CODE.encode()),"worker-source",lane]
        cwd=tmp;request=canonical(FIXTURE)
    elif lane=="source-inventory":
        if not NODE:raise Unavailable("node-missing")
        argv=[NODE,"scripts/recovery-inventory.mjs","--root",str(target),
              "--file","a.py","--file","b.py","--python",sys.executable,"--mode","project"]
        semantic_command=["node","scripts/recovery-inventory.mjs","--root","fixture-root",
              "--file","a.py","--file","b.py","--python","pinned-python","--mode","project"]
        cwd=root
    elif lane in ("inventory","scale-summary"):
        if not NODE:raise Unavailable("node-missing")
        args=["--format","json","--python-syntax",sys.executable]
        if lane=="scale-summary":args+=["--scale-project","--scale-summary"]
        adapter=["--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]
        if os.name=="nt":
            adapter=["--import","./node_modules/tsx/dist/loader.mjs"]
        argv=[NODE,*adapter,"scripts/cli.ts",str(target),*args]
        semantic_command=["node",*adapter,"scripts/cli.ts","fixture-root","--format","json",
                          "--python-syntax","pinned-python",*args[4:]]
        cwd=root
    else:raise ValueError("lane")
    identity={"lane":lane,"fixtureSha256":FIXTURE_SHA,
              "runtimeSha256":sha(canonical(RUNTIME_SPEC)),
              "commandSha256":sha(canonical(semantic_command)),
              "environmentSha256":sha(canonical(ENV_SPEC)),
              "treeSha256":tree,"workerSha256":source_sha,
              "schemaSha256":C["schema_identity"](lane,SCHEMA)}
    stdout,stderr,exit_code,state,elapsed=bounded(argv,cwd,env_for(root,tmp),request)
    assert sha(worker.read_bytes())==source_sha,"worker changed during invocation"
    result=capture(identity,stdout,stderr,exit_code,state=state,schema_root=SCHEMA)
    return result,{"lane":lane,"exit":exit_code,"state":state,"elapsedMs":elapsed,
                   "workerSha256":source_sha,"stdoutSha256":sha(stdout),
                   "stderrSha256":sha(stderr),"stdoutBytes":len(stdout),
                   "semanticSha256":result["semanticSha256"],
                   "volatileSha256":result["volatileSha256"]}

def payload(receipt):
    import base64
    return decode(base64.b64decode(receipt["stdoutBase64"]))

def rehash(receipt,doc,exit_code=None):
    code=receipt["outcome"]["exit"] if exit_code is None else exit_code
    return capture(receipt["identity"],canonical(doc),base64.b64decode(receipt["stderrBase64"]),code,schema_root=SCHEMA)

def compare_pair(a,b):
    return compare(a,b,a["identity"],b["identity"],SCHEMA)

def mutate(r, fn):
    doc=payload(r);fn(doc);return rehash(r,doc)

def must_delta(x,y):
    result=compare_pair(x,y)
    assert result["state"]=="delta" and result["exit"]==1
    return result

def invalid(fn):
    try:fn()
    except Invalid:return True
    raise AssertionError("did not reject invalid evidence")

def unavailable(fn):
    try:fn()
    except Unavailable:return True
    raise AssertionError("did not distinguish unavailable evidence")

def location(x):
    return x["inventory"][0]["locations"][0]

def kdf(x):
    return next(l["dataFlow"]["kdf"] for g in x["inventory"] for l in g["locations"]
                if "kdf" in l.get("dataFlow",{}))

def cli_compare(exe,a,b,anchors,tmp):
    paths=[]
    for name,obj in (("a",a),("b",b),("anchors",anchors)):
        p=tmp/(name+".json")
        p.write_bytes(canonical(obj))
        paths.append(p)
    out,err,code,state,_=bounded([sys.executable,"-I","-B",str(exe),"--baseline",str(paths[0]),
      "--candidate",str(paths[1]),"--anchors",str(paths[2]),"--schema-root",str(SCHEMA)],
      tmp,env_for(ROOT,tmp),timeout=30)
    assert state=="completed" and not err
    return code,decode(out)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--baseline",required=True,type=Path)
    p.add_argument("--other",required=True,type=Path)
    p.add_argument("--baseline-tree",default=BASE_TREE)
    p.add_argument("--other-tree",default=BASE_TREE)
    p.add_argument("--output",required=True,type=Path)
    p.add_argument("--case",action="append")
    args=p.parse_args()
    base=args.baseline.resolve();other=args.other.resolve()
    assert base!=other and (base/"src/lib/python-flow.py").resolve()!=(other/"src/lib/python-flow.py").resolve()
    rows=[]
    receipt_sets={}
    with tempfile.TemporaryDirectory(prefix="p5-cmp-") as tx:
      temp=Path(tx); target=temp/"fixture";fixture(target)
      for lane in ("worker-flow","worker-project","inventory","source-inventory","scale-summary"):
        copies=[]
        for index,(root,tree) in enumerate(((base,args.baseline_tree),(other,args.other_tree))):
            tmp=temp/(lane+str(index));tmp.mkdir()
            r,d=invoke(root,tree,lane,tmp,target)
            copies.append(r);rows.append({"id":"receipt-"+lane+"-"+str(index),**d})
        result=compare_pair(*copies)
        rows.append({"id":"baseline-self-"+lane,**result})
        receipt_sets[lane]=copies
      r=receipt_sets["worker-flow"][0]
      inv=receipt_sets["inventory"][0]
      src=receipt_sets["source-inventory"][0]
      scale=receipt_sets["scale-summary"][0]
      assert len(payload(r)["calls"])>=3
      tests={}
      def add(id,expect,fn):
        if args.case and id not in args.case:return
        try:
          observed=fn()
          tests[id]=True
          rows.append({"id":id,"state":"pass","expected":expect,"observed":observed})
        except (Invalid,Unavailable,AssertionError,KeyError,ValueError,StopIteration) as exc:
          tests[id]=False
          rows.append({"id":id,"state":"fail","expected":expect,
                       "observed":type(exc).__name__+":"+str(exc)[:100]})
      def delta(receipt,fn):return must_delta(receipt,mutate(receipt,fn))
      add("03-01","Rehashed valid worker row removal is detected",lambda:delta(r,lambda x:x["calls"].pop()))
      add("03-02","Rehashed valid duplicate row is detected",lambda:delta(r,lambda x:x["calls"].append(copy.deepcopy(x["calls"][0]))))
      def order():
        o=delta(r,lambda x:x["calls"].reverse())
        assert any(d["kind"]=="order-only" for d in o["differences"]);return o
      add("03-03","Order-only difference distinct from multiset change",order)
      add("03-04","End column movement",lambda:delta(r,lambda x:x["calls"][0]["end"].__setitem__("column",x["calls"][0]["end"]["column"]+1)))
      def provider(doc):doc["files"][0]["facts"][0]["provider"]="different-provider"
      add("03-05","Native source-only provider substitution",lambda:delta(src,provider))
      def purpose(doc):
        q=kdf(doc);q["purpose"]="key-expansion" if q["purpose"]!="key-expansion" else "password-based-derivation"
      add("03-06","KDF purpose changes even if coordinates unchanged",lambda:delta(inv,purpose))
      add("03-07","Confidence escalation in native report",lambda:delta(inv,lambda x:x["inventory"][0].__setitem__("confidence","synthetic-confidence-escalation")))
      add("03-08","Rule name exported as native algorithm group ID substitution",lambda:delta(inv,lambda x:x["inventory"][0].__setitem__("algorithm","synthetic-rule")))
      add("03-09","Finding stable ID drift",lambda:delta(inv,lambda x:location(x).__setitem__("id","qs1-"+("b"*64))))
      add("03-10","Review status change",lambda:delta(inv,lambda x:location(x)["review"].__setitem__("status","stale")))
      add("03-11","Recommendation text changed",lambda:delta(inv,lambda x:x["inventory"][0].__setitem__("recommendedChange","synthetic altered recommendation")))
      def sites(doc):
        doc["calls"][0]["start"]["line"]+=1
        doc["calls"][0]["end"]["line"]+=1
      add("03-12","Count-preserving site displacement (forged recomputed raw and semantic hashes)",lambda:delta(r,sites))
      add("04-01","Unsupported native schema version is invalid",lambda:invalid(lambda:mutate(inv,lambda x:x.__setitem__("schemaVersion","0.0"))))
      add("04-02","Duplicate object key rejected at nested path",lambda:invalid(lambda:decode(b'{"a":{"x":1,"x":1}}')))
      add("04-03","Required null is not identical to missing",lambda:invalid(lambda:mutate(inv,lambda x:location(x)["review"].pop("record"))))
      add("04-04","Worker boolean replaced by equal Python integer is invalid",lambda:invalid(lambda:mutate(r,lambda x:x.__setitem__("limitReached",int(x["limitReached"])))))
      def budget(doc):
        doc["resources"]["workBytes"]-=1
      add("04-05","Bounded work budget counter changed, still schema valid",lambda:delta(scale,budget))
      def withheld():
        doc=payload(scale)
        doc["privacyWithheld"]=True
        for row in (*doc["languages"].values(),doc["totals"]):row["withheld"]=row["read"]
        old=rehash(scale,doc)
        if payload(scale)["privacyWithheld"]:
            doc["privacyWithheld"]=False
            for row in (*doc["languages"].values(),doc["totals"]):row["withheld"]=0
            return must_delta(old,rehash(scale,doc))
        return must_delta(old,scale)
      add("04-06","Withheld-to-attributed transition distinct at equal read count",withheld)
      def stale(key):
        altered=copy.deepcopy(r);altered["identity"][key]="f"*64
        return invalid(lambda:compare(r,altered,r["identity"],r["identity"],SCHEMA))
      add("04-07","Stale fixture anchor rejected despite otherwise valid receipt",lambda:stale("fixtureSha256"))
      add("04-08","Mismatched runtime anchor rejected",lambda:stale("runtimeSha256"))
      def crash():
        gone=payload(r);gone["calls"]=[]
        empty=rehash(r,gone)
        fail=capture(r["identity"],b"",b"",1,state="crash",schema_root=SCHEMA)
        return unavailable(lambda:compare_pair(empty,fail)) and unavailable(lambda:compare_pair(fail,fail))
      add("04-09","Crash is unavailable versus zero findings or another crash",crash)
      add("04-10","Partial exit-2 distinct even with identical structured report",lambda:must_delta(inv,rehash(inv,payload(inv),2 if inv["outcome"]["exit"]==0 else 0)))
      add("04-11","Truncated transport is invalid",lambda:invalid(lambda:capture(r["identity"],canonical(payload(r))[:-1],b"",0,schema_root=SCHEMA)))
      def graph(doc):
        for row in (doc["languages"]["python"],doc["totals"]):
          assert row["graphAnalyzed"]>0;row["graphAnalyzed"]-=1;row["graphPartial"]+=1
        doc["incomplete"]=True
      add("04-12","Graph-complete-to-partial while maintaining equal terminal totals",lambda:delta(scale,graph))
      def rehash_receipt_only():
        forged=copy.deepcopy(r); forged["semanticSha256"]="f"*64
        return invalid(lambda:compare_pair(r,forged))
      add("CMP-E01","Invalid normalized receipt digest despite valid raw report",rehash_receipt_only)
      def raw_forgery():
        altered=copy.deepcopy(r);altered["outcome"]["stdoutSha256"]="f"*64
        return invalid(lambda:compare_pair(r,altered))
      add("CMP-E02","Invalid raw receipt digest",raw_forgery)
      def unknown_field():
        doc=payload(inv);doc["unexpected"]=False
        return invalid(lambda:rehash(inv,doc))
      add("CMP-E03","Unknown top-level native report field is rejected",unknown_field)
      def badtime():
        doc=payload(inv);doc["generatedAt"]="not wall clock"
        return invalid(lambda:rehash(inv,doc))
      add("CMP-E04","Malformed volatile field isn't masked",badtime)
      def exit_code_sequence():
        exe=ROOT/"scripts/phase5-differential.py";tmp=temp/"cli-comparator";tmp.mkdir()
        anchor={"baseline":r["identity"],"candidate":r["identity"]}
        x=mutate(r,sites);bad=copy.deepcopy(r);bad["semanticSha256"]="f"*64
        crash=capture(r["identity"],b"",b"",1,state="crash",schema_root=SCHEMA)
        observed=[cli_compare(exe,r,y,anchor,tmp)[0] for y in (r,x,bad,crash)]
        assert observed==[0,1,2,3];return observed
      add("CMP-E05","Actual CLI exit distinctions equal/delta/invalid/unavailable",exit_code_sequence)
      def changed_omission():
        x=payload(inv)
        # Deliberately add a valid omission row? schema may require exact details;
        # mutate actual incomplete flag instead, and leave native counters intact.
        x["summary"]["incomplete"]=not x["summary"]["incomplete"]
        return must_delta(inv,rehash(inv,x))
      add("CMP-E06","Incomplete coverage flag not masked",changed_omission)
      def two_forged():
        a=copy.deepcopy(r);b=copy.deepcopy(r)
        for x in (a,b):x["identity"]["fixtureSha256"]="e"*64
        return invalid(lambda:compare(a,b,r["identity"],r["identity"],SCHEMA))
      add("CMP-E07","Two consistently forged fixture receipts still fail independent anchor",two_forged)
      def timestamp_only():
        x=payload(inv);x["generatedAt"]="2020-01-01T00:00:00.000Z"
        y=rehash(inv,x)
        result=compare_pair(inv,y);assert result["exit"]==0 and result["baselineVolatileSha256"]!=result["candidateVolatileSha256"];return result
      add("CMP-E08","Only exact generatedAt allowed; raw and volatile hashes remain distinct",timestamp_only)
      def blocked_cannot_hide_invalid():
        crash=capture(r["identity"],b"",b"",1,state="crash",schema_root=SCHEMA)
        forged=copy.deepcopy(r);forged["semanticSha256"]="d"*64
        return invalid(lambda:compare_pair(crash,forged))
      add("CMP-E09","Unavailable left receipt cannot hide invalid right evidence",blocked_cannot_hide_invalid)
      def cache_control():
        cache=temp/"private-baseline-cache";cache.mkdir(mode=0o700)
        key=C["cache_key"](r["identity"])
        path=C["store_cached_receipt"](cache,r,r["identity"],SCHEMA)
        assert path.name==key+".json"
        restored=C["load_cached_receipt"](cache,r["identity"],SCHEMA)
        assert compare_pair(r,restored)["state"]=="equal"
        stale=copy.deepcopy(r["identity"]);stale["fixtureSha256"]="c"*64
        assert C["cache_key"](stale)!=key
        unavailable(lambda:C["load_cached_receipt"](cache,stale,SCHEMA))
        invalid(lambda:C["store_cached_receipt"](cache,r,r["identity"],SCHEMA))
        # Same path, changed raw bytes: even a cache hit must verify identities.
        corrupted=copy.deepcopy(r);corrupted["semanticSha256"]="f"*64
        path.write_bytes(canonical(corrupted))
        invalid(lambda:C["load_cached_receipt"](cache,r["identity"],SCHEMA))
        return {"contentKey":key,"fixtureMiss":True,"overwriteRefused":True,"staleDigestRefused":True}
      add("CMP-E10","Private content-addressed cache must revalidate actual receipt and reject stale keys",cache_control)
      def structure_budget():
        old=C["_tree_guard"].__globals__["MAX_NODES"]
        C["_tree_guard"].__globals__["MAX_NODES"]=10
        try:return invalid(lambda:decode(b"[0,1,2,3,4,5,6,7,8,9]"))
        finally:C["_tree_guard"].__globals__["MAX_NODES"]=old
      add("CMP-E11","Bounded JSON structure rejects wide lists before staging nodes",structure_budget)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open("w",encoding="utf-8") as file:
        for row in rows:file.write(json.dumps(row,ensure_ascii=True,separators=(",",":"))+"\n")
    self_pass=sum(row.get("state")=="equal" for row in rows if row["id"].startswith("baseline-self"))
    print(json.dumps({"fixtureSha256":FIXTURE_SHA,"selfEqual":self_pass,"cases":len(tests),
        "passed":sum(tests.values()),"failingIds":[id for id,ok in tests.items() if not ok]}))
    return 0 if all(tests.values()) and self_pass==5 else 1
if __name__=="__main__":
    raise SystemExit(main())

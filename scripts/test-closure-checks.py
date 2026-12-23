"""68 frozen Closure controls; unavailable installed lanes remain explicit."""
import argparse,collections,hashlib,json,os,runpy,shutil,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
P=R/"scripts/closure-check-plan.json";plan=json.loads(P.read_bytes())
M=runpy.run_path(str(R/"scripts/closure-evaluation.py"));L=M["LOC"];C=M["CTX"];V=runpy.run_path(str(R/"scripts/closure-receipts.py"))
NODE=shutil.which("node")
PREFIX=[NODE,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import",(R/"scripts/pq-test-register.mjs").as_uri()] if NODE else None
def need(x):assert x
def reject(fn):
    try:fn()
    except (ValueError,KeyError,TypeError,AssertionError):return True
    return False
def process(args,**kw):return subprocess.run(args,capture_output=True,text=True,encoding="utf-8",timeout=120,**kw)
def classify(s,token):
    line=s[:s.index(token)].count("\n")+1;last=s.rfind("\n",0,s.index(token))
    col=len(s[last+1:s.index(token)].encode("utf-16-le"))//2+1
    return C["classify_source"](s,line,col)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--alternate-loader",type=Path);ap.add_argument("--cli-only",action="store_true");a=ap.parse_args()
    out={};cases={v["key"]:v for v in plan["decision_units"]}
    def check(k,fn,fid="native-python"):
        try:
            v=fn();state="pass" if v is not False else "fail";actual=v if isinstance(v,dict) else {"invariant":bool(v is not False)}
        except Exception as e:state="fail";actual={"reason":type(e).__name__}
        out[k]={"id":cases[k]["id"],"state":state,"fidelity":fid,"actual":actual}
    def skip(k,reason,fid="unavailable"):out[k]={"id":cases[k]["id"],"state":"skip","fidelity":fid,"reason":reason}
    def pos(s,line,col,enc):return L["normalize_position"](s,line,col,enc)["column"]
    if not a.cli_only:
        for k,fn in {
            "ascii":lambda:pos("abc",1,3,"codepoint")==3,
            "utf8-multibyte":lambda:pos("éx",1,3,"utf8-byte")==2,
            "utf8-astral":lambda:pos("😀x",1,5,"utf8-byte")==3,
            "codepoint-astral":lambda:pos("😀x",1,2,"codepoint")==3,
            "utf16-surrogate":lambda:reject(lambda:pos("😀x",1,2,"utf16")),
            "utf8-midchar":lambda:reject(lambda:pos("éx",1,2,"utf8-byte")),
            "crlf":lambda:pos("a\r\néx",2,3,"utf8-byte")==2,
            "out-of-range":lambda:reject(lambda:pos("a",2,1,"utf16")) and reject(lambda:pos("a",1,3,"utf16")),
        }.items():check(k,fn)
        srcs={
            "python-plain":"import hashlib\nx = hashlib.sha1(data)\n",
            "python-crlf":"import hashlib\r\nx = hashlib.sha1(data)\r\n",
            "python-bmp":"import hashlib\nx = 'é'; y = hashlib.sha1(data)\n",
            "python-astral":"import hashlib\nx = '😀'; y = hashlib.sha1(data)\n",
            "python-repeated":"import hashlib\nx = hashlib.sha1(a); y = hashlib.sha1(b)\n",
            "python-nested":"import hashlib\nx = hashlib.sha1(hashlib.md5(data).digest())\n"}
        if NODE:
            payload=[{"id":k,"sha256":hashlib.sha256(s.encode()).hexdigest(),"language":"python","source":s} for k,s in srcs.items()]
            q=process(PREFIX+[str(R/"scripts/field-source-scan.mjs"),str(R),sys.executable],input=json.dumps(payload,ensure_ascii=False))
            result=json.loads(q.stdout) if q.returncode==0 else {"files":[]};by={f["id"]:f for f in result["files"]}
            for k,s in srcs.items():
                def loccheck(k=k,s=s):
                    f=by[k];need(f["status"]=="parsed")
                    actual=sorted((z["sourceAnchor"]["line"],z["sourceAnchor"]["column"]) for z in f["rows"] if z["evidence"]=="bound")
                    import re
                    expected=[]
                    for i,l in enumerate(s.replace("\r\n","\n").split("\n"),1):
                        for m in re.finditer(r"hashlib\.(?:sha1|md5)\(",l):expected.append((i,len(l[:m.start()].encode("utf-16-le"))//2+1))
                    need(actual==sorted(expected));return {"anchors":len(actual),"exact":True}
                check(k,loccheck,"native-python-scanner")
        else:
            for k in srcs:skip(k,"Node loader unavailable")
        check("display-id",lambda:L["location_pair"]("abcdef",{"line":1,"column":4},{"line":1,"column":2})=={"version":"closure-location-1","display":{"line":1,"column":4},"anchor":{"line":1,"column":2},"same":False,"identityPolicy":"preserve-legacy-display"})
        check("anchor-unavailable",lambda:L["location_pair"]("a",{"line":1,"column":1})["anchor"] is None)
        h="a"*64;g="b"*64
        label={"id":"L","entryId":"e","sha256":h,"line":2,"column":1,"expectedFamily":"SHA-256","expectedProvider":"node:crypto","expectedRole":"digest","family":"hash","provider":"node:crypto","role":"digest","evidence":"call","disposition":"eligible-anchor"}
        rubric={"eligibleLabelIds":["L"],"labels":[label],"entries":[{"id":"e","sha256":h}]}
        pred={"ordinal":1,"line":2,"column":1,"rule":"SHA-256","callee":"node:crypto.createHash","operation":None,"evidence":"bound","sourceAnchor":{"line":2,"column":1}}
        def f(rows,**kw):return {"id":"e","sha256":h,"language":"javascript-typescript","status":"parsed","rows":rows,**kw}
        def m(rows,ru=rubric,**kw):return M["js_measure"](ru,{"files":[f(rows,**kw)]})
        def met(rows,ru=rubric,**kw):return m(rows,ru,**kw)["displayExactCore"]
        no={"eligibleLabelIds":[],"labels":[],"entries":[{"id":"e","sha256":h}]}
        outside={**label,"id":"O","disposition":"unsupported","role":"digest","canonicalRole":"digest"}
        cases_eval={
          "unlabeled-source":lambda:m([pred],{"eligibleLabelIds":[],"labels":[],"entries":[{"id":"different","sha256":g}]})["scoredPredictions"]==0,
          "known-negative":lambda:met([pred],no)["fp"]==1,
          "wrong-family":lambda:met([{**pred,"rule":"MD5"}])["fp"]==1 and met([{**pred,"rule":"MD5"}])["fn"]==1,
          "wrong-role":lambda:met([{**pred,"operation":"signing"}])["fp"]==1,
          "wrong-provider":lambda:met([{**pred,"callee":"local.createHash"}])["fp"]==1,
          "duplicate-prediction":lambda:met([pred,{**pred,"ordinal":2}])["fp"]==1,
          "duplicate-expected-id":lambda:reject(lambda:m([pred],{**rubric,"eligibleLabelIds":["L","L"]})),
          "duplicate-prediction-id":lambda:reject(lambda:m([pred,pred])),
          "overlap-identical-digest":lambda:m([pred],{"eligibleLabelIds":["L","L2"],"labels":[label,{**label,"id":"L2","entryId":"e2"}],"entries":[{"id":"e","sha256":h},{"id":"e2","sha256":h}]})["expectedAnchors"]==1,
          "overlap-conflicting-labels":lambda:reject(lambda:m([pred],{"eligibleLabelIds":["L","L2"],"labels":[label,{**label,"id":"L2","entryId":"e2","expectedFamily":"SHA-1"}],"entries":[{"id":"e","sha256":h},{"id":"e2","sha256":h}]})),
          "parser-unavailable":lambda:m([],status="parser-unavailable")["displayExactCore"]["recall"] is None,
          "unsupported-role":lambda:m([pred],{"eligibleLabelIds":[],"labels":[outside],"entries":rubric["entries"]})["unscoredBoundRows"][0]["reason"]=="reviewed-compatible-outside-anchor-scope",
          "wrong-family-out-of-rules":lambda:met([{**pred,"rule":"Other API"}])["fp"]==1 and met([pred],{"eligibleLabelIds":[],"labels":[{**outside,"disposition":"outside-exact-family"}],"entries":rubric["entries"]})["fp"]==1,
          "scope-other-file":lambda:M["js_measure"](rubric,{"files":[f([pred],sha256=g)]})["scoredPredictions"]==0,
          "unknown-family-generic":lambda:met([{**pred,"rule":"RSA","operation":"signing"}],{**rubric,"labels":[{**label,"expectedFamily":"Signature API","expectedRole":"signing"}]})["tp"]==0,
          "anchor-legacy":lambda:m([{**pred,"column":4}])["analyzerAnchorCore"]["tp"]==1 and met([{**pred,"column":4}])["tp"]==0,
          "relaxed-line":lambda:m([{**pred,"column":4}])["relaxedFamilyRoleLine"]["tp"]==1,
          "multiset-nested":lambda:met([pred,{**pred,"ordinal":2,"operation":"signing","rule":"Signature API"}],{"eligibleLabelIds":["L","L2"],"entries":rubric["entries"],"labels":[label,{**label,"id":"L2","expectedFamily":"Signature API","expectedRole":"signing"}]})["tp"]==2,
          "unknown-context":lambda:m([pred])["fullPurposeContext"]["precision"] is None,
          "empty-scope":lambda:met([],no)["recall"] is None}
        for k,fn in cases_eval.items():check(k,fn)
        source="def test_case():\n assert call()\n"
        for k,fn in {
          "path-test-no-proof":lambda:classify_source("def f():\n call()\n","call()")["context"]=="unknown",
          "path-prod-no-proof":lambda:classify_source(source,"call()")["context"]=="test-body",
          "test-assertion":lambda:classify_source(source,"call()")["context"]=="test-body",
          "expected-exception":lambda:classify_source("import pytest\ndef test_x():\n with pytest.raises(ValueError):\n  call()\n","call()")["context"]=="expected-error-test",
          "ordinary-digest":lambda:classify_source("import hashlib\nx=hashlib.md5(data)\n","hashlib.md5")["context"]=="unknown",
          "cache-name-not-proof":lambda:classify_source("cache_key=hashlib.md5(data)\n","hashlib.md5")["context"]=="unknown",
        }.items():check(k,fn)
        policykeys=[v["key"] for v in plan["decision_units"] if v["partition"]=="CTX"][6:]
        if NODE:
            q=process(PREFIX+[str(R/"scripts/test-closure-policy.mjs")],cwd=R)
            z=json.loads(q.stdout) if q.returncode==0 else {"results":[]}
            for row in z["results"]:out[row["key"]]={"id":cases[row["key"]]["id"],"state":row["state"],"fidelity":row["fidelity"],"reason":row.get("reason"),"actual":{"state":row["state"]}}
            for k in policykeys:
                if k not in out:out[k]={"id":cases[k]["id"],"state":"fail","fidelity":"native-type-strip-policy","reason":"missing-child-policy-receipt"}
        else:
            for k in policykeys:skip(k,"Node loader unavailable")
        # Self-contained receipt membership adversarial controls, using the
        # same actual validator. No fabricated detection records credited.
        expected=[v["id"] for v in plan["decision_units"]]
        valid=[{"id":i,"state":"pass","fidelity":"installed-cli" if "-CLI-" in i else "native-python"} for i in expected]
        def rv(rows,exit=0,sha=hashlib.sha256(P.read_bytes()).hexdigest()):
            return V["validate"]("lead",json.dumps({"results":rows,"counts":dict(collections.Counter(r["state"] for r in rows)),"planSha256":sha}),exit)
        for k,fn in {
            "exact-ids":lambda:rv(valid)[1]==0,"missing-id":lambda:reject(lambda:rv(valid[:-1])),
            "duplicate-id":lambda:reject(lambda:rv(valid[:-1]+valid[:1])),
            "swapped-lane":lambda:reject(lambda:rv([{**valid[0],"fidelity":"unavailable"}]+valid[1:])),
            "partial-zero":lambda:reject(lambda:rv([{**valid[0],"state":"skip"}]+valid[1:])),
            "partial-nonzero":lambda:rv([{**valid[0],"state":"skip"}]+valid[1:],2)[1]==2,
            "changed-plan":lambda:reject(lambda:rv(valid,0,"0"*64)),
            "mini-missing":lambda:reject(lambda:V["membership"]([{"id":"one","state":"pass"}],["one","two"])),
        }.items():check(k,fn)
    # CLI controls use actual approved entry point. An alternate trusted
    # local loader is explicitly optional and never installed credit.
    cli_keys=[v["key"] for v in plan["decision_units"] if v["partition"]=="CLI"]
    native=NODE and all((R/"node_modules"/n/"package.json").is_file() for n in ("tsx","typescript","ajv"))
    if not native and not a.alternate_loader:
        for k in cli_keys:skip(k,"installed CLI stack unavailable","installed-cli")
    else:
        if a.alternate_loader:
            need(a.alternate_loader.is_absolute() and a.alternate_loader.is_file());cmd=[NODE,"--disable-warning=MODULE_TYPELESS_PACKAGE_JSON",str(a.alternate_loader),"py-cli-draft7",str(R/"scripts/cli.ts")];fid="alternate-cli"
        else:cmd=[NODE,str(R/"node_modules/tsx/dist/cli.mjs"),str(R/"scripts/cli.ts")];fid="installed-cli"
        py="import hashlib as h\nh.sha256(payload)\n"
        def scan(files,restricted=False,exclude=False,missing=False,text=False):
            with tempfile.TemporaryDirectory(prefix="qs-closure-cli-") as tmp:
                base=Path(tmp)/"approved data Ω";base.mkdir()
                for name,s in files.items():p=base/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s,encoding="utf8")
                argv=cmd+[str(base),"--format","text" if text else "json","--python-syntax",sys.executable+(".missing" if missing else "")]
                if restricted:argv+=["--redact"]
                if exclude:argv+=["--exclude","ignored"]
                q=process(argv,cwd=R)
                x=json.loads(q.stdout) if not text and q.stdout.strip() else None
                return q.returncode,x,q.stdout
        def summary(files,restricted=False,exclude=False,missing=False):
            ec,x,_=scan(files,restricted,exclude,missing);s=x["summary"];names={i["algorithm"] for i in x["inventory"]}
            return ec,s,names,x
        exclusion={"src/main.py":py,"ignored/sample.py":"import hashlib\nhashlib.md5(data)\n"};mixed={"src/main.py":py,"other/tool.rb":"# SHA-256\n"}
        def exclude_test(restricted):
            ec,s,n,_=summary(exclusion,restricted,True);return ec==0 and not s["incomplete"] and "MD5" not in n and "SHA-256" in n
        def ruby_test(restricted):
            ec,s,n,x=summary(mixed,restricted);bound=0
            if not restricted:
                bound=sum(bool(q.get("dataFlow")) for z in x["inventory"] for q in z["locations"])
            return ec==2 and s["incomplete"] and "SHA-256" in n and (restricted or bound==1)
        def pair_test():
            l=summary(mixed);r=summary(mixed,True);return l[0]==r[0]==2 and all(l[1][k]==r[1][k] for k in ("incomplete","totalFilesScanned","totalFindings"))
        for k,fn in {
            "exclude-local":lambda:exclude_test(False),"exclude-restricted":lambda:exclude_test(True),
            "ruby-local":lambda:ruby_test(False),"ruby-restricted":lambda:ruby_test(True),
            "unavailable-python":lambda:summary({"a.py":py},False,False,True)[0]==2,
            "unsupported-only":lambda:summary({"tool.rb":"# SHA-256\n"})[0]==2,
            "ordinary-text":lambda:summary({"src/a.py":py,"config.json":"{}"})[0]==0,
            "local-restricted-counts":pair_test}.items():check(k,fn,fid)
    rows=[out[v["key"]] for v in plan["decision_units"] if v["key"] in out];counts=dict(collections.Counter(v["state"] for v in rows))
    print(json.dumps({"planSha256":hashlib.sha256(P.read_bytes()).hexdigest(),"results":rows,"counts":counts,"mode":"alternate-cli-only" if a.cli_only else "all"},sort_keys=True))
    return V["disposition"](counts)
def classify_source(s,t):return classify(s,t)
if __name__=="__main__":sys.exit(main())

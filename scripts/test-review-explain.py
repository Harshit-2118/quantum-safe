"""Original offline reviewer controls; small synthetic data only."""
import io,json,os,pathlib,runpy,shutil,tempfile,zipfile
from contextlib import suppress,redirect_stdout
import copy
P=pathlib.Path
m=runpy.run_path(str(P(__file__).with_name("review-explain.py")))
count=0
def good(fn):
    global count
    fn();count+=1
def bad(fn):
    global count
    try:fn()
    except (m["ReviewError"],ValueError,KeyError,TypeError):count+=1
    else:raise AssertionError("malformed fixture accepted")
def patch(path="docs/a.md",old="old",new="new"):
    return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-{old}\n+{new}\n".encode()
def receipt(state="pass",exit=0,id="gate"):
    return {"results":[{"id":id,"state":state,"exit":exit}]}
good(lambda: m["decode"](b'{"a":1}'))
bad(lambda: m["decode"](b'{"a":1,"a":2}'))
bad(lambda: m["decode"](b'{"a":NaN}'))
bad(lambda: m["decode"](b'{"a":1e999}'))
bad(lambda: m["decode"](b'\xff'))
good(lambda: m["patch_paths"](patch()))
for n in ["../bad","/abs","holdout/data","evaluation/frozen","foo/.git/secret","a//b"]:
    bad(lambda n=n:m["patch_paths"](patch(n)))
bad(lambda:m["patch_paths"](patch()+patch()))
bad(lambda:m["patch_paths"](patch().replace(b"+++ b/docs/a.md",b"+++ b/docs/foreign.md")))
bad(lambda:m["patch_paths"](patch().replace(b"@@ -1 +1 @@",b"@@ -9,2 +1 @@")))
bad(lambda:m["patch_paths"](patch().replace(b"--- a",b"new file mode 120000\n--- a")))
good(lambda:m["rows_from"](receipt()))
bad(lambda:m["rows_from"](receipt("pass",2)))
bad(lambda:m["rows_from"](receipt("fail",0)))
bad(lambda:m["rows_from"]({"results":[]}))
bad(lambda:m["rows_from"]({"results":receipt()["results"]*2}))
bad(lambda:m["rows_from"]({"results":[{**receipt()["results"][0],"browserCases":[{"id":"x","status":"skip"}]}]}))
good(lambda:m["differential"](receipt(),receipt("fail",1)))
good(lambda:m["differential"](receipt(),receipt(id="gone")))
good(lambda:m["summary"]("focused","1"*64,m["differential"](receipt()),diagnostics=["failure"]*1000))
good(lambda:m["plan"](["docs/a.md"]))
good(lambda:m["plan"](["src/lib/unknown.ts"]))
good(lambda:m["plan"](["docs/a.md","scripts/review-explain.py"]))
bad(lambda:m["plan"](["holdout/private"]))
key=m["reuse_key"]({"files":{"a":"1"}},"s",["x"],{},{"p":"1"})
assert key!=m["reuse_key"]({"files":{"b":"1"}},"s",["x"],{},{"p":"1"});count+=1
for argv,env,tools in ((["y"],{},{"p":"1"}),(["x"],{"flag":"1"},{"p":"1"}),(["x"],{},{"p":"2"})):
    assert key!=m["reuse_key"]({"files":{"a":"1"}},"s",argv,env,tools);count+=1
good(lambda: m["valid_cache"]({"version":m["VERSION"],"key":key,"state":"pass","exit":0,"assertions":24},key))
assert not m["valid_cache"]({"version":m["VERSION"],"key":key,"state":"skip","exit":2,"assertions":24},key);count+=1
with tempfile.TemporaryDirectory() as t:
    p=P(t);z=p/"archive.zip"
    with zipfile.ZipFile(z,"w") as a:a.writestr("a.json","{}")
    good(lambda:m["readzip"](z,{"a.json"}))
    bad(lambda:m["readzip"](z,{"wrong.json"}))
    for names in (["a.json","A.JSON"],["../unsafe"],["a/b"]):
        q=p/"corrupt.zip"
        with zipfile.ZipFile(q,"w") as a:
            for n in names:a.writestr(n,"{}")
        bad(lambda:m["readzip"](q,set(names)))
    root=p/"tree";root.mkdir();(root/"a").write_text("x")
    before=m["fingerprint"](root,["a"]);(root/"a").write_text("y")
    assert before!=m["fingerprint"](root,["a"]);count+=1
    good(lambda:m["fingerprint"](root,["a"]))
    bad(lambda:m["fingerprint"](root,["missing"]))
    try:(root/"alias").symlink_to(root/"a")
    except OSError:pass
    else:bad(lambda:m["fingerprint"](root,["alias"]))
    original=p/"original";original.mkdir();(original/"docs").mkdir();(original/"docs/a.md").write_bytes(b"old\n")
    base=patch(old="old",new="mid");delta=patch(old="mid",new="new")
    bm={"files":{"docs/a.md":m["sha"](b"mid\n")}};mf={"files":[{"path":"docs/a.md","beforeSha256":m["sha"](b"mid\n"),"afterSha256":m["sha"](b"new\n")}]}
    pkg={"basePatch":base,"patch":delta,"baseline":bm,"manifest":mf}
    hashes={"docs/a.md":m["sha"](b"old\n")}
    good(lambda:m["reconstruct"](pkg,original,hashes,p/"stage"))
    assert (p/"stage/docs/a.md").read_bytes()==b"new\n";count+=1
    bad(lambda:m["reconstruct"](pkg,original,hashes,p/"stage"))
    bad(lambda:m["reconstruct"](pkg,original,{"docs/a.md":"0"*64},p/"other"))
# Explicit test-only dependency plan and shared ledger checks.
assert m["plan"](["scripts/test-explanation-core.ts"])["suites"]==["explanation-core"];count+=1
assert m["plan"](["src/review-desk/style.css"])["suites"]==["viewer-build","viewer-adapter","viewer-browser"];count+=1
assert m["plan"](["scripts/test-explanation-core.ts","src/lib/explanation.ts"])["suites"]==["strict-gates"];count+=1
candidate="a"*64
shared={"results":[{"id":"explain-ledger","state":"skipped","exit":2,"candidate":candidate,"challengeCases":[{"id":"x","status":"skip"}]},{"id":"child","state":"skipped","exit":0,"candidate":candidate,"sharedExecution":"explain-ledger","challengeCases":[{"id":"x","status":"skip"}]}]}
assert m["rows_from"](shared)[1]==1;count+=1
bad(lambda:m["rows_from"]({"results":[shared["results"][1]]}))
bad(lambda:m["rows_from"]({"results":[shared["results"][0],{**shared["results"][1],"candidate":"b"*64}]}))
bad(lambda:m["validate_workflow_ledger"]({"records":[]},{"execution":{"contentSha256":candidate}}))
bad(lambda:m["validate_workflow_ledger"]({"records":[{"id":"same","status":"pass","fidelity":"native"}]*101},{"execution":{"contentSha256":candidate}}))
bad(lambda:m["validate_challenge"]({"deltaSha256":"wrong"},{},{"deltaSha256":"right"}))
bad(lambda:m["validate_challenge"]({"firstRun":{"results":[{"id":"same","status":"pass"}]*2,"counts":{"pass":2}}},{},{}))
bad(lambda:m["validate_challenge"]({"firstRun":{"results":[{"id":"one","status":"pass"}],"counts":{"pass":2}}},{},{}))
bad(lambda:m["summary"]("focused","secret/path"))
bad(lambda:m["summary"]("focused",candidate,fresh="secret/path"))
# New gate IDs preserve actual state; historical/disputed never earn new execution.
states=[("pass",0,"newlyExecuted"),("fail",1,"newlyFailing"),("skipped",None,"newlySkipped"),("historical-disagreement",1,"newlyHistorical"),("disputed",2,"newlyDisputed")]
for state,exitcode,label in states:
    report=m["differential"](receipt(state,exitcode,id="new"),receipt(id="old"))
    assert report["changes"]=={label:1} and report["missing"]==1;count+=1
plan={"version":1,"cases":[{"id":"X-"+str(i)} for i in range(61)]}
plan_bytes=m["canonical"](plan);hashplan=m["sha"](plan_bytes)
r={"planSha256":hashplan,"results":[{"id":x["id"],"status":"pass"} for x in plan["cases"]],"counts":{"pass":61}}
chall={"deltaSha256":"delta","planSha256":hashplan,"preregisteredPlan":plan,"firstRun":r,"finalRun":r}
good(lambda:m["validate_challenge"](chall,{},{"deltaSha256":"delta"},plan_bytes))
bad(lambda:m["validate_challenge"]({**chall,"planSha256":"bad"},{},{"deltaSha256":"delta"},plan_bytes))
bad(lambda:m["validate_challenge"]({**chall,"finalRun":{**r,"planSha256":"bad"}},{},{"deltaSha256":"delta"},plan_bytes))
bad(lambda:m["validate_challenge"]({**chall,"finalRun":{**r,"results":r["results"][:-1]}},{},{"deltaSha256":"delta"},plan_bytes))

# PQ intake is explicitly selected and checks real archive bytes plus the
# trusted workflow consumer. The synthetic workflow is never execution credit.
with redirect_stdout(io.StringIO()):
    controls=runpy.run_path(str(P(__file__).with_name("test-explain-ledger.py")))
wf=controls["check"](controls["valid"]())
content=wf["candidate"]
plan={"decision_units":[{"id":f"PY-{i}","partition":"PY"} for i in range(96)]}
plan_bytes=m["canonical"](plan);plan_sha=m["sha"](plan_bytes)
rows=[{"id":x["id"],"state":"pass","fidelity":"native-python"} for x in plan["decision_units"]]
run={"planSha256":plan_sha,"results":rows,"counts":{"pass":96}}
baseline=patch(old="old",new="mid");delta=patch(old="mid",new="new")
sha=m["sha"];canonical=m["canonical"];delta_sha=sha(delta);base_sha=sha(baseline)
reg={"revision":delta_sha,"execution":{"contentSha256":content,"artifacts":{"deltaSha256":delta_sha,"baselinePatchSha256":base_sha}},"cases":[{"id":"a","status":"pass"}],"totals":{"passed":1,"failed":0,"skipped":0,"disputed":0,"duplicates":0,"unusable":0}}
bm={"baseSha":m["BASE"],"patchSha256":base_sha,"files":{"docs/a.md":sha(b"mid\n")}}
challenge={"deltaSha256":delta_sha,"preregisteredPlan":plan,"planSha256":plan_sha,"firstRun":run,"finalRun":copy.deepcopy(run)}
gates={i:{"id":i,"state":"pass","exit":0} for i in m["PQ_MANDATORY_GATES"]}
for i,total in {"pq-node-parser":32,"pq-independent-worker":64,"pq-independent-report":26,"pq-independent-cli":12,"pq-installed-schema":9}.items():
    gates[i]["pqCounts"]={"pass":total}
gates["pq-independent-worker"]["miniCounts"]={"pass":12}
gates["explain-ledger"].update(candidate=content,nestedCounts=wf["counts"],challengeCases=[{k:x[k] for k in ("id","status","fidelity")} for x in wf["records"]])
for i,lane in (("pair-native-test-review-pair-challenge.ts","original"),("pair-installed-mini-apps","installed"),("pair-generated-browser","browser"),("explain-supplement","supplement")):
    rr=wf["receipts"][lane]["receipt"]
    row={"id":i,"state":"pass","exit":0,"candidate":content,"sharedExecution":"explain-ledger"}
    if lane=="original":row.update(state="skipped",challengeCases=rr["results"],counts=rr["counts"])
    elif lane=="supplement":row["challengeCases"]=rr["results"]
    elif lane=="browser":row["browserCases"]=rr["results"]
    else:row.update(projectCounts=rr["projectCounts"],reports=rr["reports"])
    gates[i]=row
ledger={"deltaSha256":delta_sha,"workflowLedger":wf,"strictReceipt":{"results":list(gates.values()),"workflowLedger":wf},"acceptance":[{"stage":i,"status":"verified"} for i in range(1,43)]}
manifest={"baseSha":m["BASE"],"baselinePatchSha256":base_sha,"deltaSha256":delta_sha,"files":[{"path":"docs/a.md","beforeSha256":sha(b"mid\n"),"afterSha256":sha(b"new\n")}]}
with tempfile.TemporaryDirectory() as t:
    td=P(t);bz=td/"base.zip";z=td/"pq.zip"
    def archive(path,files):
        with zipfile.ZipFile(path,"w") as q:
            for n,b in files.items():q.writestr(n,b)
    baseline_files={n:b"{}" for n in m["PQ_BASE_MEMBERS"]}
    baseline_files.update({"explain-base.patch":baseline,"explain-base.json":canonical(bm)})
    archive(bz,baseline_files)
    files={"pq.delta.patch":delta,"inventory.json":b"{}","results.json":canonical(reg),"scenarios.csv":b"id,status\na,pass\n","ledger.json":canonical(ledger),"challenge.json":canonical(challenge),"review.md":b"synthetic controls"}
    def pack(changed=None,manifest_edit=None,refresh=True):
        f=dict(files)
        if changed:f.update(changed)
        mf=copy.deepcopy(manifest)
        for n,k in m["PQ_MEMBERS"].items():mf[k+"Sha256"]=sha(f[n] if refresh else files[n])
        if manifest_edit:manifest_edit(mf)
        f["manifest.json"]=canonical(mf);archive(z,f)
    def inspect():return m["inspect_package"](z,bz,base_sha,"pq",plan_bytes)
    pack();good(inspect)
    pack({"inventory.json":b'{"tamper":true}'},refresh=False);bad(inspect)
    pack(manifest_edit=lambda x:x.update(baselinePatchSha256="0"*64));bad(inspect)
    pack(manifest_edit=lambda x:x.update(unexpected=True));bad(inspect)
    pack(manifest_edit=lambda x:x["files"].clear());bad(inspect)
    pack(manifest_edit=lambda x:x["files"].append(x["files"][0]));bad(inspect)
    pack(manifest_edit=lambda x:x["files"][0].update(path="../escape"));bad(inspect)
    pack({"pq.delta.patch":delta+patch(path="docs/b.md")});bad(inspect)
    pack();bad(lambda:m["inspect_package"](z,bz,"0"*64,"pq",plan_bytes))
    pack();bad(lambda:m["inspect_package"](z,bz,base_sha,"explain",plan_bytes))
    for edit in (lambda l:l["strictReceipt"]["results"].pop(),lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="explain-ledger").update(candidate="f"*64),lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="explain-ledger")["challengeCases"][0].update(status="skip"),lambda l:l["acceptance"].pop(),lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="pair-generated-browser").update(browserCases=next(x for x in l["strictReceipt"]["results"] if x["id"]=="explain-supplement")["challengeCases"])):
        ll=copy.deepcopy(ledger);edit(ll);pack({"ledger.json":canonical(ll)});bad(inspect)
    ll=copy.deepcopy(ledger);next(x for x in ll["strictReceipt"]["results"] if x["id"]=="pq-node-parser").update(pqCounts={"pass":31,"skip":1});pack({"ledger.json":canonical(ll)});bad(inspect)
    ll=copy.deepcopy(ledger);next(x for x in ll["strictReceipt"]["results"] if x["id"]=="pq-independent-cli").update(state="skipped",exit=0,pqCounts={"pass":11,"skip":1});pack({"ledger.json":canonical(ll)});good(inspect)
    cc=copy.deepcopy(challenge);cc["finalRun"]["results"][0]["fidelity"]="native-node-parser";pack({"challenge.json":canonical(cc)});bad(inspect)
    cc=copy.deepcopy(challenge);cc["finalRun"]["counts"]={"pass":95,"skip":1};pack({"challenge.json":canonical(cc)});bad(inspect)
    cc=copy.deepcopy(challenge);cc["finalRun"]["results"].pop();pack({"challenge.json":canonical(cc)});bad(inspect)
    pack();good(inspect)
    future={"results":[{"id":"future-gate-v9","state":"skipped","exit":None}]}
    assert m["differential"](receipt(),future)["missing"]==1;count+=1

# ProjectRoots intake independently binds the new profile, plan partitions,
# mandatory gate membership and stage dispositions. Synthetic only.
roots_partitions={"PY":30,"JS":30,"X":20,"B":12,"G":12,"C":8,"W":8}
roots_fidelity={"PY":"native-python","JS":"native-node-parser","X":"native-python","B":"native-cli","G":"native-cli","C":"native-type-strip","W":"native-cli"}
roots_plan={"decision_units":[{"id":f"{part}-{i}","partition":part,"expectedFacts":[],"expectedCoverage":"semantic"} for part,num in roots_partitions.items() for i in range(num)],"mini_projects":[{"id":f"M-{i}","sourceCase":"PY-0","expectedFacts":[],"expectedCoverage":"semantic"} for i in range(18)]}
roots_plan_bytes=canonical(roots_plan);roots_plan_sha=sha(roots_plan_bytes)
roots_rows=[{"id":x["id"],"state":"pass","fidelity":roots_fidelity[x["partition"]],"expected":{"facts":[],"coverage":"semantic"}} for x in roots_plan["decision_units"]]
roots_run={"planSha256":roots_plan_sha,"results":roots_rows,"counts":{"pass":120},"miniProjects":[{"id":x["id"],"state":"pass","fidelity":"native-python","expected":{"facts":[],"coverage":"semantic"}} for x in roots_plan["mini_projects"]],"miniCounts":{"pass":18}}
roots_challenge={"deltaSha256":delta_sha,"preregisteredPlan":roots_plan,"planSha256":roots_plan_sha,"firstRun":roots_run,"finalRun":copy.deepcopy(roots_run)}
roots_ledger=copy.deepcopy(ledger)
roots_ledger["acceptance"]=[{"stage":i,"status":"implemented/verified","evidence":"synthetic"} for i in range(1,43)]
roots_ledger["strictReceipt"]["results"].extend({"id":i,"state":"pass","exit":0} for i in sorted(m["ROOTS_REQUIRED_GATES"]))
for row in roots_ledger["strictReceipt"]["results"]:
    if row["id"].removeprefix("roots-") in m["ROOTS_GATE_TOTALS"]:
        row["rootsCounts"]={"pass":m["ROOTS_GATE_TOTALS"][row["id"].removeprefix("roots-")]}
    if row["id"]=="roots-independent":row["rootsMiniCounts"]={"pass":18}
    if row["id"]=="roots-reviewer":row["sharedExecution"]="pq-reviewer-controls"
    if row["id"]=="roots-browser":row["browserCases"]=[{"id":i,"status":"pass"} for i in sorted(m["ROOTS_BROWSER_IDS"])]
    if row["id"]=="pq-node-parser":row["extensionCounts"]={"pass":6}
with tempfile.TemporaryDirectory() as t:
    td=P(t);bz=td/"base.zip";z=td/"roots.zip"
    baseline_files={n:b"{}" for n in m["ROOTS_BASE_MEMBERS"]}
    baseline_files.update({"pq-base.patch":baseline,"pq-base.json":canonical(bm)})
    archive(bz,baseline_files)
    files={"roots.delta.patch":delta,"resolution.json":canonical({"version":1,"deltaSha256":delta_sha}),"results.json":canonical(reg),"scenarios.csv":b"id,status\na,pass\n","ledger.json":canonical(roots_ledger),"challenge.json":canonical(roots_challenge),"review.md":b"synthetic controls"}
    def roots_pack(changed=None,manifest_edit=None,refresh=True):
        f=dict(files)
        if changed:f.update(changed)
        mf=copy.deepcopy(manifest)
        for n,k in m["ROOTS_MEMBERS"].items():mf[k+"Sha256"]=sha(f[n] if refresh else files[n])
        if manifest_edit:manifest_edit(mf)
        f["manifest.json"]=canonical(mf);archive(z,f)
    def roots_inspect():return m["inspect_package"](z,bz,base_sha,"roots",roots_plan_bytes)
    roots_pack();good(roots_inspect)
    assert len(baseline_files)==19 and len(m["ROOTS_MEMBERS"])==7;count+=1
    roots_pack({"resolution.json":canonical({"version":1,"deltaSha256":"x"})});bad(roots_inspect)
    roots_pack({"resolution.json":canonical({"version":2,"deltaSha256":delta_sha})});bad(roots_inspect)
    roots_pack({"resolution.json":b"{}"},refresh=False);bad(roots_inspect)
    roots_pack(manifest_edit=lambda x:x.update(extra=True));bad(roots_inspect)
    roots_pack(manifest_edit=lambda x:x["files"].pop());bad(roots_inspect)
    roots_pack({"roots.delta.patch":delta+patch("docs/extra.md")});bad(roots_inspect)
    roots_pack();bad(lambda:m["inspect_package"](z,bz,"f"*64,"roots",roots_plan_bytes))
    roots_pack();bad(lambda:m["inspect_package"](z,bz,base_sha,"pq",roots_plan_bytes))
    for change in (lambda l:l["strictReceipt"]["results"].pop(),lambda l:l["acceptance"].pop(),lambda l:l["acceptance"][0].update(status="automatically-approved"),lambda l:l["acceptance"][0].pop("evidence"),lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="explain-ledger").update(candidate="f"*64)):
        ll=copy.deepcopy(roots_ledger);change(ll);roots_pack({"ledger.json":canonical(ll)});bad(roots_inspect)
    for change in (lambda c:c["firstRun"]["results"].pop(),lambda c:c["finalRun"]["results"][0].update(fidelity="native-node-parser"),lambda c:c["finalRun"]["counts"].update(pass_=0),lambda c:c["finalRun"]["results"].__setitem__(0,c["finalRun"]["results"][1]),lambda c:c.update(planSha256="bad"),lambda c:c["finalRun"]["miniProjects"].pop(),lambda c:c["finalRun"]["miniCounts"].update(pass_=0),lambda c:c["finalRun"]["results"][0]["expected"].update(facts=["altered"])):
        cc=copy.deepcopy(roots_challenge);change(cc);roots_pack({"challenge.json":canonical(cc)});bad(roots_inspect)
    # Actual approved member-set policy rejects a harmless-looking extra in either archive.
    roots_pack();archive(bz,{**baseline_files,"extra-unapproved.json":b"{}"});bad(roots_inspect)
    archive(bz,baseline_files)
    roots_pack();good(roots_inspect)
    for change in (
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="roots-reviewer").update(state="skipped",exit=0),
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="roots-reviewer").update(sharedExecution="explain-ledger"),
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="roots-config").update(rootsCounts={"pass":40,"skip":1}),
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="roots-independent").update(rootsMiniCounts={"pass":17}),
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="pq-node-parser").update(extensionCounts={"pass":5}),
        lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="roots-browser")["browserCases"].pop(),
    ):
        ll=copy.deepcopy(roots_ledger);change(ll);roots_pack({"ledger.json":canonical(ll)});bad(roots_inspect)

# Field queue structure and source identity consumers; no detector or corpus
# execution and no reliance on the supplied archive's executable tools.
field_queue=[{"candidateId":f"C-{i}","lines":4} for i in range(217)]
field_rows=[{"candidateId":r["candidateId"],"label":"correct","recommendation":"none","evidenceLine":1,"reason":"binding","after":"retained"} for r in field_queue]
field_digest=sha(canonical(field_queue))
def field_check(q=field_queue,rows=field_rows):
    return m["validate_field_queue"](q,rows,field_digest)
good(field_check)
for mutate in (
    lambda rows:rows.pop(),
    lambda rows:rows.__setitem__(0,rows[1]),
    lambda rows:rows[0].update(candidateId="UNDECLARED"),
    lambda rows:rows[0].update(evidenceLine=5),
    lambda rows:rows[0].update(evidenceLine=True),
    lambda rows:rows[0].update(label="uncertain",after="retained"),
    lambda rows:rows[0].update(label="approved"),
    lambda rows:rows[0].update(extra="raw source omitted"),
):
    data=copy.deepcopy(field_rows);mutate(data);bad(lambda:m["validate_field_queue"](field_queue,data,field_digest))
changed=copy.deepcopy(field_queue);changed[0]["lines"]=5
bad(lambda:field_check(changed))
source=b"inert synthetic\n"
import hashlib
blob=hashlib.sha1(b"blob "+str(len(source)).encode()+b"\0"+source).hexdigest()
def field_nested(data=None,duplicate=False):
    entries={"tests/real-sources/example.py":source,"tests/api-sources/example.py":source}
    for kind in ("real-sources","api-sources"):
        entries[f"tests/{kind}/manifest.json"]=canonical({"cases":[{"id":kind,"file":"example.py","commit":"a"*40,"gitBlobSha":blob,"license":"synthetic-test"}]})
    if data:entries.update(data)
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,"w") as z:
        for n,b in entries.items():z.writestr(n,b)
        if duplicate:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore",UserWarning)
                z.writestr("tests/api-sources/example.py",source)
    return canonical({"files":{n:sha(b) for n,b in entries.items()}}),buf.getvalue()
index_bytes,nested=field_nested()
good(lambda:m["field_source_identities"](index_bytes,nested,2,4,1))
bad(lambda:m["field_source_identities"](index_bytes,nested,2,4,2))
index_bytes,nested=field_nested({"tests/api-sources/example.py":b"other\n"})
bad(lambda:m["field_source_identities"](index_bytes,nested,2,4,1))
index_bytes,nested=field_nested(duplicate=True)
bad(lambda:m["field_source_identities"](index_bytes,nested,2,4,1))
index_bytes,nested=field_nested({"../escape":b"unsafe"})
bad(lambda:m["field_source_identities"](index_bytes,nested,2,5,1))

# Frozen-label validation independent of queue membership; synthetic pin
# overrides are test-only parameters, not exposed by the intake CLI.
source_identities={"S":{"sha256":"a"*64,"lines":4,"file":"tests/real-sources/example.py"}}
label={"certainty":"definite","column":1,"context":"unknown","eligiblePositive":True,"entryId":"S","evidence":"invocation","family":"unknown","id":"L1","line":1,"provider":"unknown","purpose":"unknown","reason":"binding","role":"unknown","sha256":"a"*64}
source_plan={"version":1};plan_hash="1"*64
sealed={"plan":source_plan,"planSha256":plan_hash,"labelsSha256":"2"*64,"frozenLabels":{"planSha256":plan_hash,"humanReview":"pending","independentInternal":True,"labels":[label],"regions":[{"entryId":"S","sha256":"a"*64,"startLine":1,"endLine":4}],"duplicateMapping":[]}}
def seal_pins(value):
    return (value["planSha256"],sha(canonical(value["plan"])),value["labelsSha256"],sha(canonical(value["frozenLabels"])))
pins=seal_pins(sealed)
good(lambda:m["validate_field_source_first"](sealed,source_identities,pins))
for edit in (
    lambda q:q["frozenLabels"]["labels"].append(q["frozenLabels"]["labels"][0]),
    lambda q:q["frozenLabels"]["labels"][0].update(sha256="b"*64),
    lambda q:q["frozenLabels"]["labels"][0].update(entryId="SWAPPED"),
    lambda q:q["frozenLabels"]["labels"][0].update(line=5),
    lambda q:q["frozenLabels"]["regions"].clear(),
):
    q=copy.deepcopy(sealed);edit(q)
    # Even a syntactically resealed malformed object must fail source joins.
    bad(lambda:m["validate_field_source_first"](q,source_identities,seal_pins(q)))
q=copy.deepcopy(sealed);q["frozenLabels"]["labels"][0].update(role="changed")
bad(lambda:m["validate_field_source_first"](q,source_identities,pins))
# A syntactically successful process with partial evidence is not a pass.
field_partial={"results":[{"id":"field-evaluator","state":"pass","exit":0,"fieldCounts":{"pass":1,"skip":1}}]}
bad(lambda:m["rows_from"](field_partial))
field_partial["results"][0]["state"]="skipped"
good(lambda:m["rows_from"](field_partial))
old_ref={"reference.json":b"historical bytes"};ref_pins={"reference.json":sha(old_ref["reference.json"])}
good(lambda:m["validate_field_baseline_members"](old_ref,ref_pins))
bad(lambda:m["validate_field_baseline_members"]({"reference.json":b"changed historical bytes"},ref_pins))

# Actual post-review semantic join must cover every original candidate.
note_queue=[{**r,"caseId":"S"} for r in field_queue]
note_rows={r["candidateId"]:{"entryId":"S","after":"retained","sourceLabelIds":["L1"],"originalRationale":"synthetic","postReview":"synthetic"} for r in note_queue}
label_map={"L1":label}
def note_check(notes=note_rows,added=[]):return m["validate_field_review_notes"](note_queue,field_rows,notes,added,source_identities,label_map)
good(note_check)
for mutate in (
    lambda n:n.pop("C-0"),
    lambda n:n["C-0"].pop("after"),
    lambda n:n["C-0"].update(after="corrected"),
    lambda n:n["C-0"].update(entryId="OTHER"),
    lambda n:n["C-0"].update(sourceLabelIds=["missing"]),
    lambda n:n["C-0"].update(sourceLabelIds=["L1","L1"]),
):
    n=copy.deepcopy(note_rows);mutate(n);bad(lambda:note_check(n))
bad(lambda:note_check(added=[{"id":"C-0"}]))
bad(lambda:note_check(added=[{"id":"new-site"},{"id":"new-site"}]))

# Independent metric arithmetic: one positive, one matched prediction. The
# full-context endpoint remains unmeasured despite a relaxed match.
matched={"tp":1,"fp":0,"fn":0,"precision":1.0,"recall":1.0,"f1":1.0,"matches":[{"expectedId":"L1","predictionId":"P1"}],"missed":[],"extra":[]}
strict_metric={"tp":0,"fp":1,"fn":1,"precision":None,"recall":None,"f1":None,"unmeasuredContext":1,"matches":[],"missed":["L1"],"extra":["P1"]}
measurement={"version":1,"broadUniquePositives":1,"broadWithParsedLanguage":1,"broadUnavailable":0,"outsideSupportedOperationScope":0,"eligibleSupported":1,"boundRows":1,"exactCoreWithoutPurposeContext":copy.deepcopy(matched),"relaxedFamilyRoleLine":copy.deepcopy(matched),"relaxedLineOnly":copy.deepcopy(matched),"strictFullContext":strict_metric,"perEntry":{"S":{"status":"parsed","broadPositives":1,"eligibleSupported":1,"boundRows":1,"relaxed":{k:matched[k] for k in ("tp","fp","fn","precision","recall","f1")}}}}
good(lambda:m["validate_field_measurement"](measurement,source_identities))
for edit in (
    lambda q:q.update(eligibleSupported=2),
    lambda q:q["relaxedFamilyRoleLine"].update(tp=0,fp=1,fn=1,precision=0.,recall=0.,f1=0.,matches=[],missed=["L1"],extra=["P1"]),
    lambda q:q["strictFullContext"].update(precision=1.0),
    lambda q:q["exactCoreWithoutPurposeContext"]["matches"][0].update(predictionId="DIFFERENT"),
    lambda q:q["perEntry"]["S"].update(status="parser-unavailable"),
    lambda q:q["relaxedLineOnly"].update(precision=.5),
):
    q=copy.deepcopy(measurement);edit(q);bad(lambda:m["validate_field_measurement"](q,source_identities))

# Field gate receipt membership/cardinality and shared reviewer alias; use
# the synthetic prior workflow envelope above and an explicit synthetic queue pin.
field_ledger=copy.deepcopy(roots_ledger)
field_ledger["acceptance"]=[{"stage":i,"status":"implemented/verified","evidence":"synthetic"} for i in range(1,61)]
field_ledger["candidateReviews"]=field_rows
field_ledger["reviewNotes"]=note_rows
field_ledger["addedRecords"]=[]
for gid in sorted(m["FIELD_REQUIRED_GATES"]):
    row={"id":gid,"state":"pass","exit":0}
    if gid=="field-reviewer":row["sharedExecution"]="pq-reviewer-controls"
    else:row["fieldCounts"]={"pass":m["FIELD_GATE_TOTALS"][gid]}
    if gid=="field-challenge":row.update(fieldMiniCounts={"pass":18},fieldVariantCounts={"pass":9})
    field_ledger["strictReceipt"]["results"].append(row)
def full_field(l=field_ledger):return m["validate_field_ledger"](l,reg,{"deltaSha256":delta_sha},note_queue,source_identities,label_map,sha(canonical(note_queue)))
good(full_field)
for edit in (
    lambda l:l["strictReceipt"]["results"].pop(),
    lambda l:l["acceptance"].pop(),
    lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="field-challenge").update(fieldVariantCounts={"pass":8}),
    lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="field-node").update(fieldCounts={"pass":23,"skip":11}),
    lambda l:next(x for x in l["strictReceipt"]["results"] if x["id"]=="field-reviewer").update(sharedExecution="roots-reviewer"),
    lambda l:l["reviewNotes"]["C-0"].pop("postReview"),
):
    q=copy.deepcopy(field_ledger);edit(q);bad(lambda:full_field(q))
q=copy.deepcopy(field_ledger);next(x for x in q["strictReceipt"]["results"] if x["id"]=="field-node").update(state="skipped",exit=0,fieldCounts={"pass":23,"skip":11})
good(lambda:full_field(q))
q=copy.deepcopy(measurement);q.update(analyzerAnchorCore=copy.deepcopy(matched),anchorCoverage={"bound":1,"anchored":1})
good(lambda:m["validate_field_measurement"](q,source_identities))
q["anchorCoverage"]["anchored"]=0
bad(lambda:m["validate_field_measurement"](q,source_identities))
q["analyzerAnchorCore"]=None
good(lambda:m["validate_field_measurement"](q,source_identities))

# Closure input membership is pinned independently of result-controlled data.
# Windows receipts are opaque bytes at this boundary, not native credit.
assert len(m["CLOSURE_BASE_MEMBERS"])==19 and len(m["CLOSURE_MEMBERS"])==7;count+=1
closure_bytes={"windows-challenge.json":b"historical", "labels.json":b"frozen"}
closure_pins={n:sha(v) for n,v in closure_bytes.items()}
good(lambda:m["validate_closure_baseline_members"](closure_bytes,closure_pins))
bad(lambda:m["validate_closure_baseline_members"]({**closure_bytes,"windows-challenge.json":b"changed"},closure_pins))
bad(lambda:m["validate_closure_baseline_members"]({**closure_bytes,"labels.json":b"changed"},closure_pins))
bad(lambda:m["validate_closure_baseline_members"]({"labels.json":b"frozen"},closure_pins))
bad(lambda:m["validate_closure_baseline_members"]({**closure_bytes,"unexpected":b"x"},closure_pins))

# Closure-specific alias, partial gate count, immutable review transitions,
# source-scope metric and context negative controls.
shared_closure={"results":[{"id":"pq-reviewer-controls","state":"pass","exit":0},{"id":"closure-reviewer","state":"pass","exit":0,"sharedExecution":"pq-reviewer-controls"}]}
good(lambda:m["rows_from"](shared_closure))
q=copy.deepcopy(shared_closure);q["results"][1]["sharedExecution"]="roots-reviewer";bad(lambda:m["rows_from"](q))
q={"results":[{"id":"closure-js","state":"pass","exit":0,"closureCounts":{"skip":28}}]};bad(lambda:m["rows_from"](q))
q["results"][0]["state"]="skipped";good(lambda:m["rows_from"](q))
old_cli="99fadc011b52f60c2897f91439e830ad35444facb6d144587ce2bcab24e51b67"
new_cli="279f52501beb463e03d50862f666537186f7d6b1e20e4532b97f6c4f5d68644b"
entry_manifest={"files":[{"path":"scripts/cli.ts","beforeSha256":old_cli,"afterSha256":new_cli}]}
entry_rows={"pq-independent-cli":{"historicalControls":[{"id":"PQC-W-01","state":"historical-disagreement","actualLegacyEntrypointSha256":new_cli,"expectedLegacyEntrypointSha256":old_cli,"originalPass":False,"replacementGate":"closure-entrypoint","oldActual":{"newHelpExit":0,"legacyEntrypointBytesEqual":False}}]},"closure-entrypoint":{"state":"pass","exit":0,"closureCounts":{"pass":1},"entrypointReceipt":{"currentSha256":new_cli,"priorSha256":old_cli,"optInHelpExit":0,"optInHelpPresent":True,"scope":"approved-byte-revision-and-opt-in-sidecar-help-only"}}}
good(lambda:m["validate_closure_entrypoint"](entry_rows,entry_manifest))
q=copy.deepcopy(entry_rows);q["pq-independent-cli"]["historicalControls"][0]["originalPass"]=True;bad(lambda:m["validate_closure_entrypoint"](q,entry_manifest))
q=copy.deepcopy(entry_rows);q["pq-independent-cli"]["historicalControls"][0]["oldActual"]["legacyEntrypointBytesEqual"]=True;bad(lambda:m["validate_closure_entrypoint"](q,entry_manifest))
q=copy.deepcopy(entry_rows);q.pop("closure-entrypoint");bad(lambda:m["validate_closure_entrypoint"](q,entry_manifest))
q=copy.deepcopy(entry_rows);q["closure-entrypoint"]["entrypointReceipt"]["scope"]="general-cli-semantic";bad(lambda:m["validate_closure_entrypoint"](q,entry_manifest))
q=copy.deepcopy(entry_manifest);q["files"][0]["afterSha256"]=old_cli;bad(lambda:m["validate_closure_entrypoint"](entry_rows,q))
# Historical transition IDs are opaque; the synthetic union deliberately
# contains 212 retained, four same-site replacements, one removed, 46 additions.
cq=[{**r,"line":1,"column":1,"rule":"synthetic"} for r in note_queue]
cp={"candidateReviews":field_rows,"reviewNotes":note_rows,"addedRecords":[{"id":f"A-{i}"} for i in range(46)]}
installed=[]
for q in cq[:212]:installed.append({"candidateId":q["candidateId"],"line":1,"column":1,"rule":"synthetic"})
for i in range(50):installed.append({"candidateId":f"N-{i}","line":1,"column":1,"rule":"synthetic"})
wa={"cases":[{"id":"S","reviewCandidates":installed}]}
original=[]
for i,q in enumerate(cq):
    old=q["candidateId"];cid=old if i<212 else f"N-{i-212}" if i<216 else None
    kind="retained-id" if i<212 else "same-coordinate-rule-replaced-id" if i<216 else "missing-without-replacement"
    original.append({"originalId":old,"candidateId":cid,"identityTransition":kind,"originalQueue":q,"priorDecision":field_rows[i],"originalEvidencePointer":"original-reviews.json/reviewNotes/"+old,"candidateEvidencePointer":"windows-api.json/cases/S/reviewCandidates/"+cid if cid else None,"disposition":"synthetic","sourceLabelIds":["L1"]})
new=[]
for i in range(50):
    cid=f"N-{i}";status="replacement-id-not-new-site" if i<4 else "added-bound-existing-source-label"
    new.append({"candidateId":cid,"originalId":f"C-{212+i}" if i<4 else None,"entryId":"S","line":1,"column":1,"rule":"synthetic","candidateEvidencePointer":"windows-api.json/cases/S/reviewCandidates/"+cid,"sourceLabelIds":["L1"],"status":status,"priorAddedReview":cp["addedRecords"][i-4] if i>=4 else None})
ct={"originalRows":original,"newRows":new,"counts":{"candidate":262,"genuineAddedBoundRows":46,"missingIds":5,"missingWithoutReplacement":1,"newIds":50,"original":217,"retainedIds":212,"sameSiteReplacedIds":4},"originalDecisionCounts":{"correct":217},"originalRecommendationCounts":{"none":217},"receiptHashes":{n:m["CLOSURE_BASE_DIGESTS"][n] for n in ("queue.json","original-reviews.json","windows-api.json","labels.json")}}
good(lambda:m["validate_closure_transitions"](ct,cq,cp,wa,source_identities,label_map))
for edit in (
    lambda x:x["originalRows"].pop(),
    lambda x:x["originalRows"][0]["priorDecision"].update(label="spurious"),
    lambda x:x["originalRows"][212].update(candidateId="N-4"),
    lambda x:x["newRows"][0].update(originalId="C-0"),
    lambda x:x["newRows"][1].update(candidateEvidencePointer="wrong-pointer"),
    lambda x:x["newRows"][4].update(priorAddedReview=x["newRows"][5]["priorAddedReview"]),
    lambda x:x["counts"].update(newIds=49),
):
    x=copy.deepcopy(ct);edit(x);bad(lambda:m["validate_closure_transitions"](x,cq,cp,wa,source_identities,label_map))
# All parser-unavailable JS sites have undefined precision/recall, never FN20.
six={f"J{i}":{"sha256":f"{i+1:064x}","lines":4,"file":f"tests/api-sources/{i}.ts"} for i in range(6)}
eligible={f"L{i}":{"sha256":six[f"J{i%6}"]["sha256"]} for i in range(20)}
zero={"tp":0,"fp":0,"fn":0,"precision":None,"recall":None,"f1":None}
zero_pairs={**zero,"matches":[],"missed":[],"extra":[]}
js_metric={"version":2,"expectedAnchors":20,"eligibleParsed":0,"unavailableAnchorIds":sorted(eligible),"scoredPredictions":0,"unscoredBoundRows":[],"displayExactCore":copy.deepcopy(zero_pairs),"relaxedFamilyRoleLine":copy.deepcopy(zero_pairs),"relaxedLineOnly":copy.deepcopy(zero_pairs),"analyzerAnchorCore":None,"anchorCoverage":{"anchored":0,"bound":0},"perEntry":{k:{"status":"parser-unavailable","knownSource":True,"expected":sum(v["sha256"]==s["sha256"] for v in eligible.values()),"eligibleParsed":0,"predictions":0,"unscored":0,"relaxed":copy.deepcopy(zero)} for k,s in six.items()},"fullPurposeContext":{"precision":None,"recall":None,"f1":None}}
entry_list=[{"id":k} for k in six]
good(lambda:m["validate_closure_js_endpoint"](js_metric,eligible,entry_list,six))
for edit in (
    lambda x:x["displayExactCore"].update(fn=20,recall=0.0),
    lambda x:x["relaxedFamilyRoleLine"].update(precision=1.0),
    lambda x:x["unavailableAnchorIds"].pop(),
    lambda x:x["perEntry"]["J0"].update(knownSource=False),
    lambda x:x["fullPurposeContext"].update(precision=0.0),
):
    x=copy.deepcopy(js_metric);edit(x);bad(lambda:m["validate_closure_js_endpoint"](x,eligible,entry_list,six))
ctxlabels={"C":{**label,"id":"C","context":"expected-error-test"}}
ctx={"version":1,"fullPurposeAccuracy":None,"eligibleSourceContextLabels":1,"counts":{"unknown":1},"rows":[{"sourceLabelId":"C","expected":"expected-error-test","actual":"unknown","state":"unknown"}]}
good(lambda:m["validate_closure_context"](ctx,ctxlabels))
x=copy.deepcopy(ctx);x["rows"][0]["state"]="match";bad(lambda:m["validate_closure_context"](x,ctxlabels))
x=copy.deepcopy(ctx);x["fullPurposeAccuracy"]=1;bad(lambda:m["validate_closure_context"](x,ctxlabels))

# Versioned report-display / analyzer-anchor distinction: exact anchors do
# not rewrite the legacy display location or review identity.
loclabels={f"LOC-{i}":{**label,"id":f"LOC-{i}","line":1,"column":i+1} for i in range(9)}
location={"version":"closure-location-1","allAnchorMatched":True,"displayDiscrepancies":9,"exactReportMatches":144,"exactAnchorMatches":153,"rows":[{"sourceLabelId":k,"entryId":"S","sha256":"a"*64,"display":{"line":1,"column":v["column"]+7},"anchor":{"line":1,"column":v["column"]},"sourceLabel":{"line":1,"column":v["column"]},"displayKind":"callee-member-token","anchorKind":"AST-call-start","identityPolicy":"old display and IDs preserved"} for k,v in loclabels.items()]}
good(lambda:m["validate_closure_location_policy"](location,source_identities,loclabels))
q=copy.deepcopy(location);q["rows"][0]["display"]=q["rows"][0]["anchor"];bad(lambda:m["validate_closure_location_policy"](q,source_identities,loclabels))
q=copy.deepcopy(location);q["rows"][0]["anchor"]["column"]+=1;bad(lambda:m["validate_closure_location_policy"](q,source_identities,loclabels))
q=copy.deepcopy(location);q["exactReportMatches"]=153;bad(lambda:m["validate_closure_location_policy"](q,source_identities,loclabels))
print(json.dumps({"passed":count,"failed":0,"lane":"stdlib synthetic reviewer controls"}))

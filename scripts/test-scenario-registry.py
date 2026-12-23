"""Offline adversarial tests for evidence completeness, identity and status accounting."""
import copy
import hashlib
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory

api=runpy.run_path(str(Path(__file__).with_name("scenario-registry.py")))
validate,ingest,report,read=[api[k] for k in ("validate","ingest","report","read")]
rev="a"*64

def fails(test):
    try:test()
    except ValueError:return
    raise AssertionError("invalid record accepted")

def main():
    with TemporaryDirectory(prefix="evidence-registry-") as temp:
        root=Path(temp)
        (root/"scripts").mkdir()
        fixture=root/"scripts/fixture.json";fixture.write_text('[{"id":"EVI01"},{"id":"EVI02"},{"id":"EVI03"}]',encoding="utf-8")
        harness=root/"scripts/harness.txt";harness.write_text("inert scanner test identity",encoding="utf-8")
        def id(p):return dict(path=p.relative_to(root).as_posix(),sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        a=dict(id="EVI01",language="python",provider="TLS",operation="observe",scope="project",sourceProperty="conditional binding",
               callerPolicy="exact caller",expected={"policy":"unknown","details":[],"value":None},capability="authority",
               fixture=id(fixture),harness=id(harness),testCase="EVI01",review="challenged")
        b=dict(a,id="EVI02",testCase="EVI02",duplicateOf="EVI01",reason="same behavior, alternate transport")
        c=dict(a,id="EVI03",testCase="EVI03",sourceProperty="missing dependency")
        checked=lambda *xs:validate([dict(version=1,scenarios=list(xs))],root)
        rows,reps=checked(a,b,c)
        t=dict(id="EVI01",status="pass",fixtureSha256=a["fixture"]["sha256"],
               harnessSha256=a["harness"]["sha256"],missed=0,unexpectedDefinite=0)
        v=dict(version=1,revision=rev,runtime=dict(engine="CPython",version="3.12.16",platform="Linux"),lane="native",results=[t])
        imported=lambda *xs:ingest(list(xs),rows,reps,rev)
        positive=report(rows,reps,imported(v),rev)["totals"]
        assert positive["authored"]==3 and positive["deduplicated"]==2 and positive["passed"]==1
        assert positive["nativeExecuted"]==1 and positive["independentlyReviewed"]==0 and positive["notMeasured"]==1
        assert report(rows,reps,imported(dict(v,lane="historical")),rev)["verifiedDistinctNativeLowerBound"]==0
        assert report(rows,reps,imported(dict(v,lane="adapter")),rev)["verifiedDistinctNativeLowerBound"]==0
        skip=dict(t,status="skipped",reason="runtime unavailable",missed=None,unexpectedDefinite=None)
        assert report(rows,reps,imported(dict(v,results=[skip])),rev)["totals"]["skipped"]==1
        bad=dict(t,status="fail",reason="unexpected site",unexpectedDefinite=1)
        win=dict(v,runtime=dict(v["runtime"],platform="Windows"),results=[bad])
        disagreement=report(rows,reps,imported(v,win),rev)["totals"]
        assert disagreement["disputed"]==1 and disagreement["passed"]==0 and disagreement["unexpectedDefinite"]==1
        rejected=[
         lambda: checked(a,a),
         lambda: checked(a,dict(b,duplicateOf="LOST")),
         lambda: checked(dict(a,duplicateOf="EVI02",reason="cycle"),b),
         lambda: checked(a,dict(b,expected="enabled")),
         lambda: checked(a,dict(b,sourceProperty="different")),
         lambda: checked(a,dict(c,sourceProperty=a["sourceProperty"],expected="enabled")),
         lambda: checked(a,dict(c,testCase=a["testCase"])),
         lambda: checked(dict(a,expected=None)),
         lambda: checked(dict(a,testCase="UNDECLARED")),
         lambda: checked(dict(a,review="human-approved")),
         lambda: checked(dict(a,fixture=dict(a["fixture"],path="scripts/../scripts/fixture.json"))),
         lambda: checked(dict(a,fixture=dict(a["fixture"],sha256="0"*64))),
         lambda: imported(dict(v,revision="0"*64)),
         lambda: imported(dict(v,version=True)),
         lambda: imported(dict(v,results=[])),
         lambda: imported(dict(v,results=[dict(t,id="NOT-REGISTERED")])),
         lambda: imported(dict(v,results=[dict(t,harnessSha256="0"*64)])),
         lambda: imported(dict(v,results=[dict(t,fixtureSha256="0"*64)])),
         lambda: imported(dict(v,results=[dict(t,status="success")])),
         lambda: imported(dict(v,results=[dict(t,unexpectedDefinite=1)])),
         lambda: imported(dict(v,results=[dict(t,missed=True)])),
         lambda: imported(dict(v,results=[dict(skip,unexpectedDefinite=0)])),
         lambda: imported(dict(v,results=[dict(skip,reason="")])),
         lambda: imported(dict(v,results=[t,t])),
         lambda: imported(v,v),
         lambda: imported(v,dict(v,results=[dict(t,id="EVI02")])),
        ]
        for i,test in enumerate(rejected,1):
            try:fails(test)
            except AssertionError as e:raise AssertionError(f"adversarial control {i}") from e
        fixture.write_text('{"same": 1, "same": 2}',encoding="utf-8")
        fails(lambda: read(fixture))
        fails(lambda: checked(a))
        print(f"{len(rejected)+2} corrupt-evidence controls rejected, native vs historical/adapter/skip accounting checked")

if __name__=="__main__":main()

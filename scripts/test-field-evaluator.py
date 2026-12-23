"""Fast structural and metric controls; separate from the independent 120-case plan."""
import hashlib,json,runpy,tempfile
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name("field-evaluation.py")))
h=hashlib.sha256(b"pass\n").hexdigest()
def site(i,**kw):
    return {"id":i,"sha256":h,"line":1,"column":1,"family":"MD5","provider":"hashlib","role":"hash","evidence":"call","context":"library",**kw}
def expect_fail(fn):
    try:fn()
    except (ValueError,KeyError,TypeError):return
    raise AssertionError()
rows=[]
def check(i,fn):
    try:fn();rows.append({"id":i,"status":"pass"})
    except Exception:rows.append({"id":i,"status":"fail"})
def req(v):assert v
check("empty-metric-undefined",lambda:req(m["match_sites"]([],[])["precision"] is None and m["match_sites"]([],[])["recall"] is None))
check("zero-precision-recall-f1",lambda:req(m["match_sites"]([site("a")],[site("b",line=2)])["f1"]==0))
check("same-row-two-roles",lambda:req(m["match_sites"]([site("a"),site("b",role="digest-output")],[site("p")])["fn"]==1))
check("unknown-context-not-exact",lambda:req(m["match_sites"]([site("a")],[site("p",context="unknown")])["tp"]==0))
check("wrong-provider-relaxed-only",lambda:req(m["match_sites"]([site("a")],[site("p",provider="other")])["tp"]==0 and m["match_sites"]([site("a")],[site("p",provider="other")],True)["tp"]==1))
check("duplicate-id-rejected",lambda:expect_fail(lambda:m["match_sites"]([site("a"),site("a")],[site("p")])))
check("no-duplicate-label-conflict-credit",lambda:req(m["deduplicate_labels"]([{**site("a"),"entryId":"A","eligiblePositive":True},{**site("b",role="other"),"entryId":"B","eligiblePositive":True}])[0]==[]))
check("missing-label-review-rejected",lambda:expect_fail(lambda:m["validate_reviews"]([],[],{},{"rows":[]},[])))
def index_case(bad):
    with tempfile.TemporaryDirectory(prefix="qs-field-index-") as tmp:
        r=Path(tmp).resolve();(r/"one.py").write_bytes(b"pass\n")
        idx={"rev":m["REV"],"files":{"one.py":h},"rows":[{"id":"sample","path":"one.py","repo":"sample/source","commit":"0"*40,"sha256":h,"lines":1}]}
        if bad=="changed":(r/"one.py").write_bytes(b"other\n")
        if bad=="traversal":idx["files"]={"../one.py":h};idx["rows"][0]["path"]="../one.py"
        if bad=="wrong-lines":idx["rows"][0]["lines"]=2
        if bad=="case-alias":idx["files"]["ONE.py"]=h
        if bad:expect_fail(lambda:m["validate_index"](r,idx))
        else:req(len(m["validate_index"](r,idx))==1)
for name in ("","changed","traversal","wrong-lines","case-alias"):check("index-"+(name or "valid"),lambda name=name:index_case(name))
# Unlabeled JS cannot become an automatic FP. An extra Python call must.
def scope_check():
    def file(lang,i):
        return {"language":lang,"status":"parsed","id":lang,"sha256":str(i)*64,
                "rows":[{"evidence":"bound","rule":"SHA-256","callee":"hashlib.sha256" if i==1 else "node:crypto.createHash","line":1,"column":1,"ordinal":1}]}
    m0=m["measure"]([],{"files":[file("python",1),file("javascript-typescript",2)]})
    assert m0["unscoredBoundRows"]=={"javascript-typescript":1}
    assert m0["relaxedFamilyRoleLine"]["fp"]==1 and m0["boundRows"]==1
scope_check()
print(json.dumps({"results":rows}))
raise SystemExit(int(any(r["status"]!="pass" for r in rows)))

"""Offline developer evaluation of a scanner-owned Python worker (never executes fixtures)."""
import argparse
import json
import hashlib
import runpy
import subprocess
import sys
from pathlib import Path

FIELDS=("provider","caller","line","column","setting")
TRUST={"enabled","disabled","default","custom-ca","optional","unknown"}
COUNTERS=("confirmed","wrongCaller","incorrectValue","unexpectedDefinite","missed","unexpectedUnknown","expectedUnknown","negativeControls","conflicting")
MARKER="REL_DEV_CANARY"

def identity(item):
    point=(item["line"],item["column"])
    if any(type(v) is not int or v<1 for v in point) or not all(isinstance(item[k],str) and item[k] for k in ("provider","caller","setting")):
        raise ValueError("invalid attribution unit")
    return tuple(item[k] for k in FIELDS)

def evaluate(truth, observations, negative=False):
    """Exact identity matches first. Never double-count reports of a wrong caller."""
    expected={}
    realized={}
    totals=dict.fromkeys(COUNTERS,0)
    for row in truth:
        key=identity(row)
        if key in expected or row["value"] not in {"enabled","disabled","unknown"}:
            raise ValueError("duplicate or invalid oracle unit")
        expected[key]=row["value"]
    for row in observations:
        key=identity(row)
        if row["value"] not in TRUST:
            raise ValueError("invalid trust value")
        realized.setdefault(key,set()).add(row["value"])
    actual={}
    for key,values in sorted(realized.items()):
        if len(values)>1:
            totals["conflicting"]+=1
            actual[key]="unknown"
        else:
            actual[key]=next(iter(values))
    missing=[]
    for key,value in sorted(expected.items()):
        found=actual.pop(key,None)
        if found==value:
            totals["expectedUnknown" if value=="unknown" else "confirmed"]+=1
        elif found is None:
            missing.append((key,value))
        elif found=="unknown":
            totals["unexpectedUnknown"]+=1
        else:
            totals["incorrectValue"]+=1
    for key,value in missing:
        # Only attribute a wrong-caller defect when there is a unique remaining
        # analogous observed state. Ambiguous counterparts remain a miss+extra.
        same=[k for k,v in actual.items() if k[0]==key[0] and k[4]==key[4] and value==v and value!="unknown"]
        reverse=[truth for truth in missing if truth[0][0]==key[0] and truth[0][4]==key[4] and truth[1]==value]
        if len(same)==1 and len(reverse)==1:
            actual.pop(same[0]); totals["wrongCaller"]+=1
        else:
            totals["missed"]+=1
    totals["unexpectedDefinite"] = sum(v in {"enabled","disabled"} and (not negative or v=="disabled") for v in actual.values())
    if negative and not totals["unexpectedDefinite"]:
        totals["negativeControls"]=1
        totals["expectedUnknown"]+=int(any(v=="unknown" for v in actual.values()))
    return totals

def self_test():
    a=dict(provider="p.py",caller="a.py",line=2,column=1,setting="trust-chain",value="disabled")
    cases=[
      ("exact duplicate observed", [a],[a,a],{"confirmed":1}),
      ("wrong caller at identical coordinate",[a],[{**a,"caller":"b.py"}],{"wrongCaller":1}),
      ("wrong point at correct caller",[a],[{**a,"column":2}],{"wrongCaller":1}),
      ("opposite policy",[a],[{**a,"value":"enabled"}],{"incorrectValue":1}),
      ("observation with no truth",[],[a],{"unexpectedDefinite":1}),
      ("missing report row",[a],[],{"missed":1}),
      ("unknown expected",[dict(a,value="unknown")],[dict(a,value="unknown")],{"expectedUnknown":1}),
      ("known unexpectedly unknown",[a],[dict(a,value="unknown")],{"unexpectedUnknown":1}),
      ("conflicting rows cannot confirm",[a],[a,dict(a,value="enabled")],{"conflicting":1,"unexpectedUnknown":1}),
      ("ambiguous wrong caller candidates",[a],[dict(a,caller="b.py"),dict(a,caller="c.py")],{"missed":1,"unexpectedDefinite":2}),
      ("one ambiguous result for multiple missing truths",[a,dict(a,caller="b.py")],[dict(a,caller="c.py")],{"missed":2,"unexpectedDefinite":1}),
      ("exact wins over extra",[a],[a,dict(a,caller="b.py")],{"confirmed":1,"unexpectedDefinite":1}),
      ("no truth no observations",[],[],{}),
    ]
    for name,truth,obs,expect in cases:
        assert evaluate(truth,obs)==dict.fromkeys(COUNTERS,0)|expect, name
    for truth,obs in [([a,a],[]),([dict(a,column=True)],[]),([],[dict(a,value="raw")])]:
        try:evaluate(truth,obs)
        except ValueError:pass
        else:raise AssertionError("malformed evaluator input accepted")
    print("16 evaluator controls passed")

def worker_call(worker,protocol,raw):
    mode="--batch-v1" if protocol=="v1" else "--batch"
    try:
        p=subprocess.run([sys.executable,"-I","-S","-B",str(worker),mode],input=raw,capture_output=True,timeout=15)
        if p.returncode or MARKER.encode() in p.stdout or MARKER.encode() in p.stderr:
            return None,"exit-or-disclosure"
        obj=json.loads(p.stdout.decode("utf-8","strict"))
        if protocol=="legacy":
            return obj,"array" if isinstance(obj,list) else "invalid-response"
        if not isinstance(obj,dict) or obj.get("version")!=1 or obj.get("status") not in ("ok","partial","rejected"):
            return None,"legacy-or-invalid"
        if not isinstance(obj.get("results"),list) or not all(isinstance(r,dict) for r in obj["results"]) or not isinstance(obj.get("reasons"),list):
            return None,"invalid-response"
        counts=obj.get("counts")
        if not isinstance(counts,dict) or counts.get("returned")!=len(obj["results"]) or counts.get("limited")!=sum(f.get("limited") is True for f in obj["results"]):
            return None,"invalid-counts"
        return obj,obj["status"]
    except (UnicodeError,ValueError,subprocess.TimeoutExpired):
        return None,"no-valid-report"

def run(worker,protocol,case):
    inputs=[dict(path=p,source=s) for p,s in case["files"].items()]
    def scan(inputs):
        req=dict(version=1,project=True,inputs=inputs,localModules=[],skippedPaths=case.get("skipped",[]))
        raw,mode=worker_call(worker,protocol,json.dumps(req,ensure_ascii=False).encode("utf-8"))
        return (raw.get("results") if isinstance(raw,dict) else raw),mode
    data,mode=scan(inputs)
    facts=[]
    if data is None or not isinstance(data,list):
        return "unusable",mode,dict.fromkeys(COUNTERS,0)
    if len(data)!=len(inputs) or any(not isinstance(f,dict) or not isinstance(f.get("file"),str) or not isinstance(f.get("result"),dict) or not isinstance(f["result"].get("observations"),list) for f in data):
        return "unusable","inconsistent result count",dict.fromkeys(COUNTERS,0)
    direct=set()
    for f in data:
        for row in f["result"].get("observations",[]):
            if not isinstance(row,dict) or not isinstance(row.get("settings"),list) or not all(isinstance(k,dict) and "name" in k and "value" in k for k in row["settings"]):
                return "unusable","malformed row",dict.fromkeys(COUNTERS,0)
            if row.get("role")!="client":continue
            point=row.get("invocation")
            trust=next((s["value"] for s in row["settings"] if s["name"]=="trust-chain"),None)
            if trust is None:continue
            if point is not None:
                if not isinstance(point,dict) or not all(type(point.get(field)) is int and point[field]>=1 for field in ("line","column")):
                    return "unusable","malformed caller point",dict.fromkeys(COUNTERS,0)
                facts.append(dict(provider=f["file"],caller=row.get("callerFile",f["file"]),
                    line=point["line"],column=point["column"],setting="trust-chain",value=trust))
            elif trust=="enabled":direct.add(f["file"])
            elif case.get("forbidDisabled") and trust=="disabled" and row.get("confidence")=="high":
                facts.append(dict(provider=f["file"],caller=f["file"],line=row["line"],column=row["column"],setting="trust-chain",value=trust))
    if case.get("namespacePolicy"):
        if protocol=="legacy":return "deferred","historical namespace policy",dict.fromkeys(COUNTERS,0)
        case={**case,"forbidDisabled":True,"partial":True}
    try:scores=evaluate(case["truth"],facts,negative=bool(case.get("forbidDisabled")))
    except (ValueError,KeyError,TypeError):return "unusable","malformed policy unit",dict.fromkeys(COUNTERS,0)
    bad=any(scores[k] for k in ("wrongCaller","incorrectValue","unexpectedDefinite","missed","unexpectedUnknown","conflicting"))
    if case["partial"] and not (mode=="partial" or any(f.get("limited") for f in data)):bad=True
    if case.get("retainDirect") and case["retainDirect"] not in direct:bad=True
    if case.get("reverse"):
        x,xmode=scan(inputs[::-1])
        if xmode!=mode or not isinstance(x,list) or sorted(x,key=lambda f:f["file"])!=sorted(data,key=lambda f:f["file"]):bad=True
    return ("fail" if bad else "pass"),mode,scores

def transport_cases():
    def req(**kw): return dict(version=1,project=True,inputs=[],localModules=[],skippedPaths=[])|kw
    def items(n):return [{"path":f"f{i}.py","source":"x=0\n"} for i in range(n)]
    enc=lambda value:json.dumps(value,ensure_ascii=False).encode("utf-8")
    return [
      ("RWT01",enc(req()),"ok"),
      ("RWT02",enc(req(inputs=items(1))),"ok"),
      ("RWT03",enc(req(inputs=items(127))),"partial"),
      ("RWT04",enc(req(inputs=items(128))),"partial"),
      ("RWT05",enc(req(inputs=items(129))),"rejected"),
      ("RWT06",enc(req(inputs=items(2048))),"rejected"),
      ("RWT07",b"{broken REL_DEV_CANARY","rejected"),
      ("RWT08",b"\xff\x80","rejected"),
      ("RWT09",enc(req(version=2)),"rejected"),
      ("RWT10",enc(req(inputs={})), "rejected"),
      ("RWT11",enc(req(inputs=[{"path":"a.py","source":0},*items(1)])),"partial"),
      ("RWT12",enc(req(inputs=[{"path":"a.py","source":"x=1"},{"path":"./a.py","source":"x=2"}])),"partial"),
      ("RWT13",enc(req(inputs=[{"path":"a.py","source":"#"+"x"*(512*1024-2)}])),"ok"),
      ("RWT14",enc(req(inputs=[{"path":"a.py","source":"#"+"x"*(512*1024-1)}])),"ok"),
      ("RWT15",enc(req(inputs=[{"path":"a.py","source":"#"+"x"*(512*1024)}])),"partial"),
      ("RWT16",enc(req(inputs=[{"path":"a.py","source":"#"+"é"*(512*1024//2)}])),"partial"),
      ("RWT17",enc(req(inputs=[{"path":f"f{i}.py","source":"#"+"x"*(512*1024-1)} for i in range(9)])),"partial"),
    ]

def main():
    p=argparse.ArgumentParser()
    p.add_argument("worker",type=Path,nargs="?")
    p.add_argument("--protocol",choices=("legacy","v1"),default="v1")
    p.add_argument("--oracle",type=Path)
    p.add_argument("--no-transport",action="store_true")
    p.add_argument("--output",type=Path)
    p.add_argument("--self-test",action="store_true")
    args=p.parse_args()
    if args.self_test:self_test()
    if not args.worker:return
    if args.oracle:
        cases=json.loads(args.oracle.read_text(encoding="utf-8"))
    else:
        cases=runpy.run_path(str(Path(__file__).with_name("reliability-oracle.py")))["cases"]
    oracle_sha=hashlib.sha256((json.dumps(cases,ensure_ascii=False,indent=2)+"\n").encode()).hexdigest()
    if len({c["id"] for c in cases})!=len(cases):raise ValueError("duplicate oracle case ID")
    results=[]
    for c in cases:
        status,coverage,scores=run(args.worker.resolve(),args.protocol,c)
        results.append(dict(id=c["id"],language=c["language"],category=c["category"],expected=c["description"],coverage=coverage,status=status,tally=scores))
    for id,raw,want in (() if args.no_transport else transport_cases()):
        _,actual=worker_call(args.worker.resolve(),args.protocol,raw)
        results.append(dict(id=id,language="python",category="worker-transport",expected=want,coverage=actual,
            status="pass" if actual==want else "fail" if args.protocol=="v1" else "legacy-unsupported"))
    report={"protocol":args.protocol,"oracleSha256":oracle_sha,"cases":results,"counts":{s:sum(r["status"]==s for r in results) for s in sorted({r["status"] for r in results})},
            "attribution":{k:sum(c.get("tally",{}).get(k,0) for c in results) for k in COUNTERS}}
    if args.output:args.output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"counts":report["counts"],"attribution":report["attribution"]}))
    sys.exit(args.protocol=="v1" and any(r["status"] in ("fail","unusable") for r in results))
if __name__=="__main__":main()

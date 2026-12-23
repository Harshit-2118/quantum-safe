#!/usr/bin/env python3
"""Check the v1 protocol without rewriting the historical development oracle."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE=Path(__file__).resolve().parent
PYTHON=[sys.executable,"-I","-S","-B"]
CANARY="RELEASE_GATE_PRIVATE_CANARY"
DIRECT="import requests\nrequests.get(target,verify=True)\n"


def request(inputs=None,**overrides):
    return {"version":1,"project":True,"inputs":inputs or [],**overrides}


def file(path,source):
    return {"path":path,"source":source}


def encoded(value):
    return json.dumps(value,separators=(",",":")).encode("utf-8")


def perform(worker,payload):
    raw=payload if isinstance(payload,bytes) else encoded(payload)
    process=subprocess.run([*PYTHON,str(worker),"--batch-v1"],input=raw,capture_output=True,timeout=25)
    if process.returncode!=0 or process.stderr or CANARY.encode() in process.stdout:
        raise ValueError("child outcome or disclosure")
    result=json.loads(process.stdout.decode("utf-8","strict"))
    if type(result) is not dict or set(result)!={"version","status","reasons","counts","results"} or type(result["version"]) is not int or result["version"]!=1:
        raise ValueError("invalid envelope")
    counts=result["counts"]
    if (type(counts) is not dict or set(counts)!={"received","returned","limited"} or
            type(counts["returned"]) is not int or type(counts["limited"]) is not int or
            counts["received"] is not None and type(counts["received"]) is not int):
        raise ValueError("invalid counts")
    rows=result["results"]
    if (not isinstance(rows,list) or any(
            type(row) is not dict or set(row)-{"file","result","limited","projectReasons"} or
            type(row.get("limited")) is not bool or type(row.get("result")) is not dict or
            set(row["result"])!={"observations","limited"} or
            row["result"].get("limited") is not row["limited"] or
            not isinstance(row["result"].get("observations"),list) for row in rows) or
            counts["returned"]!=len(rows) or counts["limited"]!=sum(row["limited"] for row in rows)):
        raise ValueError("inconsistent counts/rows")
    return (result["status"],result["reasons"],counts["received"],counts["returned"],counts["limited"]),rows


def historical(worker,evaluator):
    with tempfile.TemporaryDirectory(prefix="qs-historical-transport-") as tmp:
        report=Path(tmp)/"historical.json"
        run=subprocess.run([*PYTHON,str(evaluator),str(worker),"--protocol=v1","--output",str(report)],
                           capture_output=True,timeout=120)
        if run.stderr or not report.is_file() or CANARY.encode() in run.stdout:
            raise ValueError("historical oracle produced no usable report")
        result=json.loads(report.read_text(encoding="utf-8"))
    failures=[case for case in result["cases"] if case["status"]!="pass"]
    expected={"id":"RWT11","expected":"partial","coverage":"rejected","status":"fail"}
    detail=({key:failures[0].get(key) for key in expected} if len(failures)==1 else {})
    recorded={"exit":run.returncode,"counts":result["counts"],"disagreement":detail}
    print(f"Historical evaluator: exit {run.returncode}; {result['counts']}; {json.dumps(detail,sort_keys=True)}")
    return recorded,(run.returncode==1 and result["counts"]=={"pass":48,"fail":1} and detail==expected)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker",type=Path,default=HERE.parent/"src/lib/python-tls-flow.py")
    parser.add_argument("--historical-evaluator",type=Path,default=HERE/"test-reliability-dev.py")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    worker=args.worker.resolve()
    statuses=[]
    try:
        old,known=historical(worker,args.historical_evaluator.resolve())
    except (ValueError,OSError,KeyError,subprocess.SubprocessError):
        old,known={"status":"unusable"},False
        print("Historical evaluator: unusable.")
    invalid_mixed=request([file(CANARY+".py",0),file("safe.py",DIRECT)])
    malformed_source=request([file("bad.py","broken("),file("safe.py",DIRECT)])
    controls=[
      ("RVC01","empty valid batch",request(),("ok",[],0,0,0)),
      ("RVC02","v1 rejects historical RWT11 non-string beside valid source",invalid_mixed,
        ("rejected",["invalid-envelope"],2,0,0)),
      ("RVC03","malformed source string preserves unrelated direct evidence",malformed_source,("partial",[],2,2,1)),
      ("RVC04","duplicate normalized alias remains exactly scoped",request([file("x.py",DIRECT),file("./x.py",DIRECT)]),
        ("partial",[],2,2,2)),
      ("RVC05","raw count cap rejects request without rows",request([file(f"r{i}.py","pass") for i in range(129)]),
        ("rejected",["input-count"],129,0,0)),
      ("RVC06","unsupported integer version",request(version=2),("rejected",["unsupported-version"],0,0,0)),
      ("RVC07","invalid UTF-8 stdio",b'\xff\x80',("rejected",["invalid-json"],None,0,0)),
      ("RVC08","extra request fields not accepted",request(unexpected=CANARY),
        ("rejected",["invalid-envelope"],0,0,0)),
      ("RVC09","oversized individual source preserves useful admitted sibling",
        request([file("a.py","#"+"x"*(512*1024)),file("safe.py",DIRECT)]),("partial",[],2,2,1)),
      ("RVC10","hard raw byte cap has no fabricated received count",
        encoded(request())+b" "*(24*1024*1024),("rejected",["input-bytes"],None,0,0)),
      ("RVC11","duplicate JSON keys do not select a request",
        b'{"version":1,"inputs":[],"project":true,"project":false}',("rejected",["invalid-json"],None,0,0)),
    ]
    for cid,label,payload,wanted in controls:
        got=None
        try:
            got,rows=perform(worker,payload)
            good=got==wanted
            if cid in {"RVC03","RVC09"}:
                good=(good and rows[0]["projectReasons"]==(["parse-failure"] if cid=="RVC03" else ["graph-budget"]) and
                      not rows[0]["result"]["observations"] and rows[1]["file"]=="safe.py" and
                      any(x["consumer"]=="python.requests.request" and {"name":"trust-chain","value":"enabled"} in x["settings"]
                          for x in rows[1]["result"]["observations"]))
            elif cid=="RVC04":
                good=good and all(not x["result"]["observations"] and x["projectReasons"]==["local-ambiguous"] for x in rows)
        except (ValueError,OSError,KeyError,subprocess.SubprocessError):
            good=False
        statuses.append({"id":cid,"expected":label,"status":"pass" if good else "fail"})
        print(f"{cid} {'pass' if good else 'fail'}")
    if args.output:
        args.output.write_text(json.dumps({"historical":old,"knownHistoricalDisagreement":known,
                                          "conformance":statuses},indent=2)+"\n",encoding="utf-8")
    count=sum(x["status"]=="pass" for x in statuses)
    print(f"v1 conformance: {count}/{len(statuses)}; historical RWT11 disagreement {'retained' if known else 'unexpected outcome'}.")
    return 0 if known and count==len(statuses) else 1


if __name__=="__main__":
    raise SystemExit(main())

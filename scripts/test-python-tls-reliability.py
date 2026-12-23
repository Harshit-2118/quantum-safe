#!/usr/bin/env python3
"""Exercise actual versioned CPython TLS IPC with inert virtual paths only."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
DIRECT="import requests\nrequests.get(endpoint,verify=True)\n"
HELP="import requests\ndef send(flag):\n    requests.get(endpoint,verify=flag)\n"
CASES=[]

def req(files=None,**kw):
    return {"version":1,"project":True,
            "inputs":[{"path":p,"source":s} for p,s in (files or {}).items()],**kw}

def run(worker,data,flag="--batch-v1"):
    value=data if isinstance(data,bytes) else json.dumps(data).encode()
    p=subprocess.run([sys.executable,"-I","-S","-B",str(worker),flag],input=value,capture_output=True,timeout=25)
    assert p.returncode==0 and not p.stderr,"unexpected worker failure"
    return json.loads(p.stdout)

def add(cid,data,status,reason=None,check=None):
    CASES.append((cid,data,status,reason,check))

def index(r):
    return {x["file"]:x for x in r["results"]}

def rows(r,p):
    return index(r)[p]["result"]["observations"]

def cross(r):
    return [(f["file"],x["callerFile"]) for f in r["results"] for x in f["result"]["observations"] if "callerFile" in x]

def reason(r,p,code):
    return code in index(r)[p].get("projectReasons",[])

def filled(source,size):
    return source+"#"+("x"*(size-len(source)-1))

def bulk(n):
    return {f"file_{i:03}.py":"pass" for i in range(n)}

def invalid(change):
    return {**req(),**change}

add("PWR01",req(),"ok",check=lambda r:r["counts"]["received"]==0)
add("PWR02",req({"app.py":DIRECT}),"ok",check=lambda r:len(rows(r,"app.py"))==1)
add("PWR03",req(bulk(127)),"partial",check=lambda r:r["counts"]["limited"]==63)
add("PWR04",req(bulk(128)),"partial",check=lambda r:r["counts"]["limited"]==64)
add("PWR05",req(bulk(129)),"rejected","input-count")
add("PWR06",req(bulk(4096)),"rejected","input-count")
add("PWR07",b"\xff","rejected","invalid-json")
add("PWR08",b'{"version":1,"project":true,"inputs":[],"inputs":[]}',"rejected","invalid-json")
add("PWR09",b'{"version":1,"project":true,"inputs":[],"x":NaN}',"rejected","invalid-json")
add("PWR10",b"{","rejected","invalid-json")
add("PWR11",[],"rejected","invalid-envelope")
add("PWR12",invalid({"version":True}),"rejected","unsupported-version")
add("PWR13",invalid({"version":2}),"rejected","unsupported-version")
add("PWR14",invalid({"project":"true"}),"rejected","invalid-envelope")
add("PWR15",invalid({"future":True}),"rejected","invalid-envelope")
add("PWR16",invalid({"inputs":[{"path":"a.py","source":4}]}),"rejected","invalid-envelope")
add("PWR17",invalid({"inputs":[{"path":"a.py","source":"","role":"client"}]}),"rejected","invalid-envelope")
add("PWR18",invalid({"inputs":[{"path":"a\n.py","source":""}]}),"rejected","invalid-envelope")
add("PWR19",invalid({"localModules":["opaque"]*2049}),"rejected","invalid-envelope")
add("PWR20",invalid({"skippedPaths":["skip.py"]*257}),"rejected","invalid-envelope")
add("PWR21",invalid({"project":False,"skippedPaths":["skip.py"]}),"rejected","invalid-envelope")
add("PWR22",req({"a.py":filled(DIRECT,512*1024-1)}),"ok",check=lambda r:len(rows(r,"a.py"))==1)
add("PWR23",req({"a.py":filled(DIRECT,512*1024)}),"ok",check=lambda r:len(rows(r,"a.py"))==1)
add("PWR24",req({"a.py":filled(DIRECT,512*1024+1),"b.py":DIRECT}),"partial",
    check=lambda r:reason(r,"a.py","graph-budget") and len(rows(r,"b.py"))==1)
add("PWR25",req({**{f"a{i}.py":filled(DIRECT,512*1024) for i in range(8)},"x.py":DIRECT}),"partial",
    check=lambda r:reason(r,"x.py","graph-budget") and sum(len(rows(r,f"a{i}.py")) for i in range(8))==8)
add("PWR26",req({"bad.py":"def malformed(","good.py":DIRECT}),"partial",
    check=lambda r:reason(r,"bad.py","parse-failure") and len(rows(r,"good.py"))==1)
add("PWR27",req({"bad.py":"\ud800","good.py":DIRECT}),"partial",
    check=lambda r:reason(r,"bad.py","parse-failure") and len(rows(r,"good.py"))==1)
add("PWR28",req({"x.py":"pass","./x.py":"pass"}),"partial",
    check=lambda r:all(reason(r,p,"local-ambiguous") for p in ("x.py","./x.py")))
add("PWR29",req({"a.py":DIRECT,"../../bad.py":DIRECT}),"partial",
    check=lambda r:len(rows(r,"a.py"))==1 and not rows(r,"../../bad.py"))
add("PWR30",req({"a.py":DIRECT,"C:/x.py":DIRECT}),"partial",
    check=lambda r:not rows(r,"C:/x.py"))
add("PWR31",req({"a.py":DIRECT,"//host/x.py":DIRECT}),"partial",
    check=lambda r:not rows(r,"//host/x.py"))
add("PWR32",req({"a.py":"import requests\n"+"requests.get(endpoint,verify=True)\n"*550}),"partial",
    check=lambda r:len(rows(r,"a.py"))==512 and reason(r,"a.py","graph-budget"))
add("PWR33",req({f"a{i}.py":"import requests\n"+"requests.get(endpoint,verify=True)\n"*480 for i in range(10)}),"partial",
    check=lambda r:sum(len(x["result"]["observations"]) for x in r["results"])==4096)
add("PWR34",req({"a.py":"import requests\n"+"x=0;"*15000}),"partial",
    check=lambda r:reason(r,"a.py","graph-budget"))
raw_empty=json.dumps(req()).encode()
add("PWR35",raw_empty+b" "*(24*1024*1024-len(raw_empty)),"ok")
add("PWR36",raw_empty+b" "*(24*1024*1024-len(raw_empty)+1),"rejected","input-bytes")

base={"pkg/app.py":"from .helper import send\nsend(False)","pkg/helper.py":HELP}
add("PYN01",req({**base,"pkg/__init__.py":""}),"ok",
    check=lambda r:cross(r)==[("pkg/helper.py","pkg/app.py")])
add("PYN02",req(base),"partial",check=lambda r:not cross(r) and reason(r,"pkg/app.py","local-unsupported"))
add("PYN03",req({"app.py":"import pkg.helper\npkg.helper.send(False)","pkg/helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-unsupported"))
add("PYN04",req({"app.py":"import pkg.sub.helper\npkg.sub.helper.send(False)","pkg/__init__.py":"","pkg/sub/helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-unsupported"))
add("PYN05",req({"app.py":"from pkg import send\nsend(False)","pkg/__init__.py":"from .helper import send","pkg/helper.py":HELP}),"ok",
    check=lambda r:cross(r)==[("pkg/helper.py","app.py")])
add("PYN06",req({"app.py":"from pkg import send\nsend(False)","pkg.py":HELP,"pkg/__init__.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-ambiguous"))
add("PYN07",req({"app.py":"from pkg.helper import send\nsend(False)","pkg.py":"","pkg/helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-ambiguous"))
add("PYN08",req({"pkg/app.py":"from ...helper import send\nsend(False)","pkg/__init__.py":"","helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"pkg/app.py","local-unsupported"))
add("PYN09",req({"app.py":DIRECT,"requests/stub.py":"pass"}),"partial",check=lambda r:not rows(r,"app.py"))
add("PYN10",req({"app.py":"import ssl\nssl.create_default_context()","ssl.py":"pass"}),"partial",
    check=lambda r:not rows(r,"app.py"))
add("PYN11",req({"app.py":DIRECT,"Requests.py":"pass"}),"ok",check=lambda r:bool(rows(r,"app.py")))
add("PYN12",req({"app.py":DIRECT},skippedPaths=["requests.py"]),"partial",
    check=lambda r:not rows(r,"app.py") and reason(r,"app.py","local-missing"))
add("PYN13",req({**base},skippedPaths=["pkg/__init__.py"]),"partial",
    check=lambda r:not cross(r) and reason(r,"pkg/app.py","local-missing"))
add("PYN14",req({"app.py":"from helper import send\nsend(False)","src/pkg/helper.py":HELP,"src/pkg/__init__.py":""}),"ok",
    check=lambda r:not cross(r))
add("PYN15",req({"app.py":"from helper import send\nsend(False)","helper.py":HELP+"unknown(requests)"}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-unsupported"))
add("PYN16",req({"app.py":"from pkg import send\nsend(False)","pkg/__init__.py":"if condition:\n    from .helper import send","pkg/helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-unsupported"))
add("PYN17",req({"app.py":"from a import send\nsend(False)","a.py":"from b import send","b.py":"from a import send"}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","cycle"))

add("PWR37",req({"app.py":DIRECT},skippedPaths=["../requests.py"]),"rejected","invalid-envelope")
add("PWR38",req({"main.py":DIRECT+"from a00 import send\nsend(False)",
                     **{f"a{i:02}.py":f"from a{i+1:02} import send" for i in range(10)},"a10.py":HELP}),
    "partial",check=lambda r:not cross(r) and reason(r,"main.py","graph-budget") and bool(rows(r,"main.py")))
add("PWR39",req({**{f"leaf_{i:02}.py":"pass" for i in range(16)},
    **{f"root_{i:02}.py":"".join(f"import leaf_{j:02}\n" for j in range(16))+DIRECT for i in range(25)}}),
    "partial",check=lambda r:reason(r,"root_24.py","graph-budget") and
      all(bool(rows(r,f"root_{i:02}.py")) for i in range(25)))
add("PWR40",req({"app.py":"from helper import send\n"+"send(False)\n"*25,"helper.py":HELP}),
    "partial",check=lambda r:len(cross(r))==24 and reason(r,"app.py","graph-budget"))
add("PYN18",req({"app.py":"from pkg.sub.helper import send\nsend(False)",
    "pkg/sub/__init__.py":"","pkg/sub/helper.py":HELP}),"partial",
    check=lambda r:not cross(r) and reason(r,"app.py","local-unsupported"))
add("PYN19",req({"app.txt":DIRECT}),"partial",check=lambda r:not rows(r,"app.txt"))
add("PYN20",req({"é.py":"from helper import send\nsend(False)","helper.py":HELP}),"ok",
    check=lambda r:cross(r)==[("helper.py","é.py")])

add("PWR41",req({"a.py":filled(DIRECT,512*1024+1),"z.py":DIRECT},project=False),"partial",
    check=lambda r:not rows(r,"a.py") and len(rows(r,"z.py"))==1)
add("PWR42",req({"x.py":DIRECT,"./x.py":DIRECT,"z.py":DIRECT},project=False),"partial",
    check=lambda r:not rows(r,"x.py") and not rows(r,"./x.py") and len(rows(r,"z.py"))==1)
add("PYN21",req({"app.py":DIRECT,"requests.py":"pass"},project=False),"ok",
    check=lambda r:not rows(r,"app.py"))
pair={**{f"cap{i}.py":filled(DIRECT,512*1024) for i in range(8)},"last.py":DIRECT}
add("PWR43",req(dict(reversed(list(pair.items()))),project=False),"partial",
    check=lambda r:not rows(r,"last.py") and all(rows(r,f"cap{i}.py") for i in range(8)))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker",type=Path,default=ROOT/"src/lib/python-tls-flow.py")
    args=parser.parse_args()
    fails=0
    for cid,data,status,expected_reason,check in CASES:
        r=run(args.worker,data)
        valid=(set(r)=={"version","status","reasons","counts","results"} and r["version"]==1 and
               r["status"]==status and r["reasons"]==([expected_reason] if expected_reason else []) and
               r["counts"]["returned"]==len(r["results"]) and
               r["counts"]["limited"]==sum(x["limited"] for x in r["results"]) and
               all(x["limited"]==x["result"]["limited"] for x in r["results"]))
        if not (valid and (check is None or check(r))):
            fails+=1
            print(cid,"unmet",r["status"],r["reasons"],r["counts"])
    over=run(args.worker,req(bulk(129)),"--batch")
    old=run(args.worker,req(base),"--batch")
    assert over==[] and len(old)==2 and any(x.get("callerFile") for f in old for x in f["result"]["observations"])
    print(f"Python TLS reliability: {len(CASES)} cases, {fails} unmet; legacy raw/namespace controls preserved.")
    return bool(fails)

if __name__=="__main__":
    raise SystemExit(main())

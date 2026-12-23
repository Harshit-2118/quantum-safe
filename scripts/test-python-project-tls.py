#!/usr/bin/env python3
"""Measure the actual CPython TLS worker on original, never executed virtual sources."""
import argparse
import csv
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
REQ="python.requests.request"
WRAP="python.ssl.wrap-socket"
CTX="python.ssl.context"
SEND="import requests\ndef send(flag):\n    return requests.get(endpoint,verify=flag)\n"
OPTIONS="def options(flag):\n    return {'verify':flag}\n"
CASES=[]


def want(file,trust,caller=None,invocation=None,consumer=REQ,hostname=None):
    return (file,consumer,trust,caller,invocation,hostname)


def add(cid,description,files,positive=(),limited=(),forbidden=(),*,skipped=(),modules=(),absence=()):
    CASES.append(dict(id=cid,description=description,files=files,positive=positive,limited=limited,
                      forbidden=forbidden,skipped=skipped,modules=modules,absence=absence))


add("PJT01","imported named wrapper reaches genuine cross-file Requests consumer",
    {"app.py":"from helper import send\nsend(False)","helper.py":SEND},
    [want("helper.py","disabled","app.py",(2,1))])
add("PJT02","opposite callers retain distinct provider-side policies",
    {"app.py":"from helper import send\nsend(False)\nsend(True)","helper.py":SEND},
    [want("helper.py","disabled","app.py",(2,1)),want("helper.py","enabled","app.py",(3,1))])
add("PJT03","imported fresh options refine direct provider site without fake invocation",
    {"app.py":"import requests\nfrom helper import options\nrequests.get(endpoint,**options(False))","helper.py":OPTIONS},
    [want("app.py","disabled")])
add("PJT04","qualified module alias resolves only its explicit virtual module",
    {"app.py":"import helper as local\nlocal.send(True)","helper.py":SEND},
    [want("helper.py","enabled","app.py",(2,1))])
add("PJT05","unnamed dotted import binds package root and explicitly imported child",
    {"app.py":"import package.transport\npackage.transport.send(False)","package/transport.py":SEND},
    [want("package/transport.py","disabled","app.py",(2,1))])
add("PJT06","absolute package named alias reaches the implementation",
    {"app.py":"from package.transport import send as fetch\nfetch(False)","package/__init__.py":"","package/transport.py":SEND},
    [want("package/transport.py","disabled","app.py",(2,1))])
add("PJT07","relative sibling imports use the owning package, not basename guesses",
    {"package/__init__.py":"","package/app.py":"from .helper import send\nsend(False)","package/helper.py":SEND,
     "helper.py":"def send(flag): pass"},
    [want("package/helper.py","disabled","package/app.py",(2,1))])
add("PJT08","parent-relative import resolves a bounded package ancestor",
    {"package/__init__.py":"","package/sub/__init__.py":"","package/sub/app.py":"from ..helper import send\nsend(True)",
     "package/helper.py":SEND},
    [want("package/helper.py","enabled","package/sub/app.py",(2,1))])
add("PJT09","relative from-package submodule binding supplies a qualified consumer",
    {"package/__init__.py":"","package/app.py":"from . import helper\nhelper.send(False)","package/helper.py":SEND},
    [want("package/helper.py","disabled","package/app.py",(2,1))])
add("PJT10","explicit package initializer re-export has three distinct virtual identities",
    {"app.py":"from package import public\npublic(False)","package/__init__.py":"from .transport import send as public",
     "package/transport.py":SEND},
    [want("package/transport.py","disabled","app.py",(2,1))])
add("PJT11","explicit re-export followed by immutable alias resolves one original declaration",
    {"app.py":"from exports import renamed\nrenamed(True)","exports.py":"from helper import send as exported\nrenamed=exported",
     "helper.py":SEND},
    [want("helper.py","enabled","app.py",(2,1))])
add("PJT12","qualifier is constrained to the imported namespace child",
    {"app.py":"import package.allowed\npackage.hidden.send(False)","package/allowed.py":"",
     "package/hidden.py":SEND},
    forbidden=[("package/hidden.py","app.py","disabled")])
add("PJT13","multi-hop wrapper retains outermost application coordinate",
    {"app.py":"from bridge import connect\nconnect(False)","bridge.py":"from helper import send\ndef connect(v):\n    return send(v)",
     "helper.py":SEND},
    [want("helper.py","disabled","app.py",(2,1))])
add("PJT14","safe immutable options exported across a local module",
    {"app.py":"import requests\nfrom policy import VERIFY\nrequests.get(endpoint,verify=VERIFY)","policy.py":"VERIFY=False"},
    [want("app.py","disabled")])
add("PJT15","known keyword-only invocation and immutable default preserve separate use",
    {"app.py":"from helper import send\nsend()\nsend(flag=True)",
     "helper.py":"import requests\nDEFAULT=False\ndef send(*,flag=DEFAULT):\n    return requests.get(endpoint,verify=flag)"},
    [want("helper.py","disabled","app.py",(2,1)),want("helper.py","enabled","app.py",(3,1))])
add("PJT16","fresh exported dictionaries remain independent across invocations",
    {"app.py":"import requests\nfrom helper import options\na=options(False)\nb=options(True)\nrequests.get(endpoint,**a)\nrequests.get(endpoint,**b)",
     "helper.py":OPTIONS},
    [want("app.py","disabled"),want("app.py","enabled")])
add("PJT17","named override after imported factory is applied in real dictionary order",
    {"app.py":"import requests\nfrom helper import options\nraw=options(False)\nrequests.get(endpoint,**{**raw,'verify':True})",
     "helper.py":OPTIONS},
    [want("app.py","enabled")],forbidden=[("app.py",None,"disabled")])
add("PJT18","kwargs expansion from caller binds a keyword-only imported helper",
    {"app.py":"from helper import send\nsend(**{'flag':False})",
     "helper.py":"import requests\ndef send(*,flag):\n    return requests.get(endpoint,verify=flag)"},
    [want("helper.py","disabled","app.py",(2,1))])
add("PJT19","uniquely bound SSL context crosses module with distinct trust and names",
    {"app.py":"import ssl\nfrom helper import connect\nc=ssl.create_default_context()\nc.check_hostname=False\nconnect(c)",
     "helper.py":"def connect(c):\n    return c.wrap_socket(sock,server_hostname='QS_PROJECT_SECRET')"},
    [want("helper.py","enabled","app.py",(5,1),WRAP,"disabled")])
add("PJT20","SSL factory construction belongs to its provider module and direct wrapping to caller",
    {"app.py":"from helper import make\nc=make()\nc.wrap_socket(sock,server_hostname=host)",
     "helper.py":"import ssl\ndef make():\n    c=ssl.create_default_context()\n    c.check_hostname=False\n    c.verify_mode=ssl.CERT_NONE\n    return c"},
    [want("helper.py","enabled","app.py",(2,3),CTX),want("app.py","disabled",consumer=WRAP,hostname="disabled")])
add("PJT21","passed context mutation does not lose alias identity on continuation",
    {"app.py":"import ssl\nfrom helper import configure\nc=ssl.create_default_context()\nconfigure(c)\nc.wrap_socket(sock,server_hostname=host)",
     "helper.py":"import ssl\ndef configure(c):\n    c.check_hostname=False"},
    [want("app.py","enabled",consumer=WRAP,hostname="disabled")])
add("PJT22","local requests lookalike cannot receive third-party identity",
    {"app.py":"from requests import get\nget(endpoint,verify=False)","requests.py":"def get(*args,**kwargs): pass"},
    absence=["app.py"])
add("PJT23","local SSL lookalike cannot receive stdlib context identity",
    {"app.py":"import ssl\nssl.create_default_context()","ssl.py":"def create_default_context(): return None"},
    absence=["app.py"])
add("PJT24","missing relative dependency does not erase unrelated direct evidence",
    {"package/app.py":"import requests\nfrom .missing import send\nsend(False)\nrequests.get(endpoint,verify=True)"},
    [want("package/app.py","enabled")],limited=[("package/app.py","local-missing")])
add("PJT25","externally unresolved non-provider is opaque, never a local network scan",
    {"app.py":"import unrecognized_library\nunrecognized_library.send(endpoint,verify=False)"},
    absence=["app.py"])
add("PJT26","absent explicit export is limited instead of guessing the nearby definition",
    {"app.py":"from helper import missing\nmissing(False)","helper.py":SEND},
    limited=[("app.py","local-missing")],forbidden=[("helper.py","app.py","disabled")])
add("PJT27","module-versus-package extension competition rejects either binding",
    {"app.py":"from helper import send\nsend(False)","helper.py":SEND,"helper/__init__.py":SEND},
    limited=[("app.py","local-ambiguous")],forbidden=[("helper.py","app.py","disabled"),("helper/__init__.py","app.py","disabled")])
add("PJT28","normalized path aliases do not supply a guessed wrapper",
    {"app.py":"from helper import send\nsend(False)","helper.py":SEND,"a/../helper.py":SEND},
    limited=[("app.py","local-ambiguous")],forbidden=[("helper.py","app.py","disabled")])
add("PJT29","escaping virtual path admitted as metadata never becomes module input",
    {"app.py":"import helper\nhelper.send(False)","../../helper.py":SEND},
    limited=[("../../helper.py","local-unsupported")],absence=["../../helper.py"])
add("PJT30","parse-failed dependency produces partial caller and preserves a valid file",
    {"app.py":"import requests\nfrom helper import send\nsend(False)\nrequests.get(endpoint,verify=True)","helper.py":"def send("},
    [want("app.py","enabled")],limited=[("helper.py","parse-failure"),("app.py","parse-failure")])
add("PJT31","wildcard import does not infer a local export",
    {"app.py":"from helper import *\nsend(False)","helper.py":SEND},
    limited=[("app.py","local-unsupported")],forbidden=[("helper.py","app.py","disabled")])
add("PJT32","conditionally imported helper is not definite after unknown branch",
    {"app.py":"if runtime:\n    from helper import send\nsend(False)","helper.py":SEND},
    forbidden=[("helper.py","app.py","disabled")])
add("PJT33","monkey-patched module function cannot retain original implementation",
    {"app.py":"import helper\nhelper.send=replacement\nhelper.send(False)","helper.py":SEND},
    forbidden=[("helper.py","app.py","disabled")])
add("PJT34","cyclic named re-exports terminate as explicit limited coverage",
    {"app.py":"from a import send\nsend(False)","a.py":"from b import send","b.py":"from a import send"},
    limited=[("app.py","cycle")])
add("PJT35","decorated exported helper is not an executed plain wrapper",
    {"app.py":"from helper import send\nsend(False)","helper.py":"import requests\n@decorator\ndef send(flag):\n    return requests.get(endpoint,verify=flag)"},
    forbidden=[("helper.py","app.py","disabled")])
add("PJT36","impure module-level mutation cannot supply imported function defaults",
    {"app.py":"from helper import send\nsend(False)","helper.py":SEND+"configure(requests)"},
    limited=[("app.py","local-unsupported")],forbidden=[("helper.py","app.py","disabled")])
add("PJT37","incompatible helper argument shape does not yield invoked bypass",
    {"app.py":"from helper import send\nsend(False,flag=True)","helper.py":SEND},
    forbidden=[("helper.py","app.py","disabled")])
add("PJT38","alias assigned after use does not invent a call or import",
    {"app.py":"send(False)\nfrom helper import send\nsend(True)","helper.py":SEND},
    [want("helper.py","enabled","app.py",(3,1))],forbidden=[("helper.py","app.py","disabled")])
add("PJT39","stateful shared mutable default is not a fresh disabled options object",
    {"app.py":"from helper import send\nsend()","helper.py":"import requests\ndef send(options={'verify':False}):\n    return requests.get(endpoint,**options)"},
    [want("helper.py","unknown","app.py",(2,1))],forbidden=[("helper.py","app.py","disabled")])
add("PJT40","secure case-sensitive namespace retains the exact selected module",
    {"app.py":"from Helper import send\nsend(True)","helper.py":"def send(flag): pass","Helper.py":SEND},
    [want("Helper.py","enabled","app.py",(2,1))])
add("PJT41","excluded dependency metadata is known absent but never read",
    {"app.py":"from helper import send\nsend(False)"},limited=[("app.py","local-missing")],skipped=("helper.py",))
add("PJT42","caller basename and coordinates do not collapse unrelated source files",
    {"a/app.py":"from helper import send\nsend(False)","b/app.py":"from helper import send\nsend(True)","helper.py":SEND},
    [want("helper.py","disabled","a/app.py",(2,1)),want("helper.py","enabled","b/app.py",(2,1))])
add("PJT43","CRLF and non-BMP caller prefix retain a UTF-16 invocation column",
    {"app.py":"from helper import send\r\nlabel='🌍'; send(False)","helper.py":SEND},
    [want("helper.py","disabled","app.py",(2,13))])
add("PJT44","passed factory dictionary escape cannot retain a false disabled policy",
    {"app.py":"import requests\nfrom helper import options\nx=options(False)\nopaque(x)\nrequests.get(endpoint,**x)","helper.py":OPTIONS},
    [want("app.py","unknown")],forbidden=[("app.py",None,"disabled")])
add("PJT45","unsupported scoped container escapes taint an imported helper alias",
    {"app.py":"from helper import send\nopaque([send])\nsend(False)","helper.py":SEND},
    forbidden=[("helper.py","app.py","disabled")])
add("PJT46","conditional equal returned options have a bounded common fact",
    {"app.py":"import requests\nfrom helper import options\nrequests.get(endpoint,**options(runtime))",
     "helper.py":"def options(test):\n    if test:\n        return {'verify':True}\n    return {'verify':True}"},
    [want("app.py","enabled")])
add("PJT47","conditional different returned options preserve unknown",
    {"app.py":"import requests\nfrom helper import options\nrequests.get(endpoint,**options(runtime))",
     "helper.py":"def options(test):\n    if test:\n        return {'verify':False}\n    return {'verify':True}"},
    [want("app.py","unknown")],forbidden=[("app.py",None,"disabled")])
add("PJT48","provider files do not acquire false identity from a same-name package elsewhere",
    {"app.py":"from package.helper import send\nsend(False)","package/helper.py":SEND,"requests/stub.py":""},
    forbidden=[("package/helper.py","app.py","disabled")])
add("PJT49","ordinary unrelated TLS caller sites remain direct under graph opt-in",
    {"app.py":"import requests\nrequests.get(endpoint,verify=False)","decoy.py":"banner='QS_PROJECT_SECRET'"},
    [want("app.py","disabled")])

add("PJT50","a qualified package-module monkey patch cannot keep original provider binding",
    {"app.py":"import package.helper\npackage.helper.send=replacement\npackage.helper.send(False)","package/helper.py":SEND},
    forbidden=[("package/helper.py","app.py","disabled")])
add("PJT51","unimportable basename still retains independent source-only direct observations",
    {"app-tool.py":"import requests\nrequests.get(endpoint,verify=False)"},
    [want("app-tool.py","disabled")],limited=[("app-tool.py","local-unsupported")])
add("PJT52","executed definition-time expressions make imported globals unsafe",
    {"app.py":"from helper import send\nsend(False)",
     "helper.py":SEND+"def replace(x=mutate(requests)):\n    return x"},
    limited=[("app.py","local-unsupported")],forbidden=[("helper.py","app.py","disabled")])
add("PJT53","an explicitly invoked function can contain a local direct import",
    {"app.py":"def main():\n    from helper import send\n    send(False)\nmain()", "helper.py":SEND},
    [want("helper.py","disabled","app.py",(4,1))])
add("PJT54","cycle referencing the application root itself is not a resolved helper chain",
    {"app.py":"from helper import send\nsend(False)", "helper.py":"from app import send"},
    limited=[("app.py","cycle")])

add("PJT55","repeated same-kind setup failure cannot cache a second unstable module as sound",
    {"app.py":"from opaque import x\nfrom unsafe import send\nsend(False)","opaque.py":"whatever()",
     "unsafe.py":SEND+"send=replacement()"},
    limited=[("app.py","local-unsupported")],forbidden=[("unsafe.py","app.py","disabled")])
add("PJT56","rebinding the module name invalidates an otherwise inert main guard",
    {"app.py":"from helper import send\nsend(False)","helper.py":SEND+"__name__='__main__'\nif __name__=='__main__':\n    send=replacement"},
    limited=[("app.py","local-unsupported")],forbidden=[("helper.py","app.py","disabled")])
add("PJT57","relative packages are not inferred after explicit application namespace replacement",
    {"pkg/app.py":"__package__=other\nfrom .helper import send\nsend(False)","pkg/helper.py":SEND},
    limited=[("pkg/app.py","local-unsupported")],forbidden=[("pkg/helper.py","pkg/app.py","disabled")])
add("PJT58","package initializer alias and exact submodule agree rather than conflict",
    {"app.py":"from pkg import helper\nhelper.send(True)","pkg/__init__.py":"from . import helper",
     "pkg/helper.py":SEND},
    [want("pkg/helper.py","enabled","app.py",(2,1))])


def wire(case,reverse=False):
    files=list(case["files"].items())
    if reverse:
        files.reverse()
    return {"project":True,"inputs":[{"path":name,"source":source} for name,source in files],
            "localModules":list(case["modules"]),"skippedPaths":list(case["skipped"])}


def load(worker,payload):
    proc=subprocess.run([sys.executable,"-I","-S","-B",str(worker),"--batch"],
                        input=json.dumps(payload),capture_output=True,text=True,timeout=25)
    if proc.returncode or proc.stderr:
        raise RuntimeError(f"CPython worker failed: {proc.returncode}")
    return json.loads(proc.stdout)


def summary(response):
    return {item["file"]:item for item in response}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analyzer-root",type=Path,default=ROOT)
    parser.add_argument("--csv",type=Path)
    parser.add_argument("--baseline-observation",action="store_true")
    args=parser.parse_args()
    worker=args.analyzer_root/"src/lib/python-tls-flow.py"
    csv_rows=[]
    checks=fails=rows=cross=0
    for case in CASES:
        payload=wire(case)
        result=load(worker,payload)
        index=summary(result)
        failures=[]
        def check(outcome,label):
            nonlocal checks
            checks+=1
            if not outcome:
                failures.append(label)
        check(len(result)==len(payload["inputs"]) and set(index)==set(case["files"]),"stable result paths")
        actual=[]
        for group in result:
            for item in group["result"]["observations"]:
                data={setting["name"]:setting["value"] for setting in item["settings"]}
                invoke=item.get("invocation")
                caller=item.get("callerFile")
                if caller is not None:
                    check(caller in case["files"] and caller!=group["file"] and invoke is not None,"valid internal provenance")
                actual.append((group["file"],item["consumer"],data.get("trust-chain"),caller,
                               (invoke["line"],invoke["column"]) if invoke else None,data.get("hostname-check")))
        rows+=len(actual)
        cross+=sum(bool(row[3]) for row in actual)
        for need in case["positive"]:
            check(any(all(got==expected or i==5 and expected is None for i,(got,expected) in enumerate(zip(item,need)))
                      for item in actual),f"missing {need}")
        for file,required in case["limited"]:
            match=index[file]
            reasons=match.get("projectReasons",match["result"].get("projectReasons",[]))
            check(match["limited"] and required in reasons,f"expected {required} on {file}")
        for file,caller,trust in case["forbidden"]:
            check(not any(a[0]==file and a[3]==caller and a[2]==trust for a in actual),"forbidden known state")
        for file in case["absence"]:
            check(not any(a[0]==file for a in actual),"unexpected observed site")
        check("QS_PROJECT_SECRET" not in json.dumps(result),"private fixture values escaped")
        if case["id"] in {"PJT02","PJT10","PJT24","PJT27","PJT42"} and not args.baseline_observation:
            check(index==summary(load(worker,wire(case,True))),"input order changes results")
        if failures:
            fails+=1
            if not args.baseline_observation:
                print(case["id"]+": "+"; ".join(failures))
        states="; ".join(f"{a[1]}:{a[2] or 'unspecified'}"+(" cross-file" if a[3] else "") for a in actual)
        reasons=sorted({code for group in result for code in group.get("projectReasons",group["result"].get("projectReasons",[]))})
        csv_rows.append([case["id"],case["description"],states or "none",";".join(reasons) or "none",
                         "baseline-gap" if failures and args.baseline_observation else "fail" if failures else
                         "baseline-already-handled" if args.baseline_observation else "pass",
                         "scripts/test-python-project-tls.py#"+case["id"]])
    if not args.baseline_observation:
        raw=runpy.run_path(str(worker))["batch"]
        first=next(c for c in CASES if c["id"]=="PJT01")
        p=wire(first)
        a=summary(raw(p))
        p["inputs"][0]={"path":"app.py","source":"from helper import send\nsend(True)"}
        b=summary(raw(p))
        trust=lambda groups: [s["value"] for row in groups["helper.py"]["result"]["observations"]
            for s in row["settings"] if row.get("callerFile")=="app.py" and s["name"]=="trust-chain"]
        assert trust(a)==["disabled"] and trust(b)==["enabled"],"project state persisted across same-process scans"
        plain=wire(first)
        del plain["project"]
        off=raw(plain)
        plain["project"]=False
        assert raw(plain)==off and all("projectReasons" not in item for item in off), "default wire changed"
        checks+=2
    print(f"Python ProjectTLS CPython: {len(CASES)} cases, {checks} assertions, {rows} observations, "
          f"{cross} cross-file, {fails} {'baseline gaps' if args.baseline_observation else 'unmet'}.")
    if args.csv:
        with args.csv.open("w",encoding="utf-8",newline="") as out:
            csv.writer(out,lineterminator="\n").writerows([["ID","expected","observed","reasons","status","test reference"],*csv_rows])
    return bool(fails and not args.baseline_observation)


if __name__=="__main__":
    raise SystemExit(main())

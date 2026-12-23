#!/usr/bin/env python3
"""Original inert TLS wrapper cases using the actual offline CPython batch worker."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
REQ = "import requests\n"
SSL = "import ssl\n"
HELP = REQ + "def send(flag):\n    return requests.get(endpoint, verify=flag)\n"
FACT = REQ + "def config(flag):\n    return {'verify':flag}\n"
R = "python.requests.request"
C = "python.ssl.context"
S = "python.ssl.wrap-socket"
CASES = []


def case(name,expected,source,rows,modules=(),limited=False):
    CASES.append(dict(id=name,description=expected,source=source,rows=rows,modules=modules,limited=limited))


def row(consumer, trust, call=None, *, settings=None, role="client", at=None):
    return (consumer,trust,call,settings or {},role,at)


case("PW01","direct wrapper receives caller's explicit false without changing lexical row",
     HELP+"send(False)", [row(R,"unknown"),row(R,"disabled",(4,1))])
case("PW02","two callers remain separate on one reached provider coordinate",
     HELP+"send(False)\nsend(True)", [row(R,"unknown"),row(R,"disabled",(4,1)),row(R,"enabled",(5,1))])
case("PW03","safe direct default is resolved only after invocation",
     HELP.replace("flag):","flag=False):")+"send()",[row(R,"unknown"),row(R,"disabled",(4,1))])
case("PW04","positional-only and keyword-only signature bindings",
     HELP.replace("send(flag)","send(url, /, *, flag=True)").replace("endpoint","url")+"send(target, flag=False)",
     [row(R,"unknown"),row(R,"disabled",(4,1))])
case("PW05","simple alias retains the captured function despite later rebinding",
     HELP+"saved=send\nsend=replacement\nsaved(False)\nsend(False)",[row(R,"unknown"),row(R,"disabled",(6,1))])
case("PW06","fresh returned options refine direct consumer without invocation badge",
     FACT+"requests.get(endpoint, **config(False))",[row(R,"disabled")])
case("PW07","two fresh factory states remain distinct after later alias use",
     FACT+"a=config(False)\nb=config(True)\nrequests.get(endpoint, **a)\nrequests.get(endpoint, **b)",
     [row(R,"disabled"),row(R,"enabled")])
case("PW08","explicit post-construction dictionary mutation overrides factory value",
     FACT+"a=config(False)\nb=a\nb['verify']=True\nrequests.get(endpoint, **a)",
     [row(R,"enabled")])
case("PW09","nested supported helper uses outermost application invocation",
     HELP+"def service(v):\n    return send(v)\nservice(False)\nservice(True)",
     [row(R,"unknown"),row(R,"disabled",(6,1)),row(R,"enabled",(7,1))])
case("PW10","SSL consumer checks caller's bounded setting and keeps trust/host separate",
     SSL+"def connect(check):\n    c=ssl.create_default_context()\n    c.check_hostname=check\n    c.wrap_socket(sock,server_hostname='QS_WRAP_CANARY')\nconnect(False)\nconnect(True)",
     [row(C,"enabled",role="configuration-only"),row(C,"enabled",(6,1),role="configuration-only"),
      row(C,"enabled",(7,1),role="configuration-only"),row(S,"enabled",settings={"hostname-check":"unknown"}),
      row(S,"enabled",(6,1),settings={"hostname-check":"disabled"}),row(S,"enabled",(7,1),settings={"hostname-check":"enabled"})])
case("PW11","fresh returned SSL context retains the factory's ordered configuration",
     SSL+"def make():\n    c=ssl.create_default_context()\n    c.check_hostname=False\n    c.verify_mode=ssl.CERT_NONE\n    return c\nc=make()\nc.wrap_socket(sock,server_hostname='h')",
     [row(C,"enabled",role="configuration-only"),row(C,"enabled",(7,3),role="configuration-only"),
      row(S,"disabled",settings={"hostname-check":"disabled"})])
case("PW12","safe captured default remains the definition-time value after global rebinding",
     REQ+"policy=False\ndef send(flag=policy):\n    return requests.get(endpoint, verify=flag)\npolicy=True\nsend()",
     [row(R,"unknown"),row(R,"disabled",(6,1))])
case("PW13","required argument missing gives declaration only",
     HELP+"send()",[row(R,"unknown")])
case("PW14","positional-plus-keyword duplicate cannot invoke the wrapper",
     HELP+"send(False,flag=True)",[row(R,"unknown")])
case("PW15","decorated functions retain lexical inventory but are not invoked",
     REQ+"@decorate\ndef send(flag):\n    return requests.get(endpoint, verify=flag)\nsend(False)",[row(R,"unknown")])
case("PW16","unsupported nested function rebinding does not create invoked rows",
     REQ+"def outer(flag):\n    def nested():\n        return requests.get(endpoint,verify=flag)\n    return nested()\nouter(False)",
     [row(R,"unknown")])
case("PW17","recursive factory is bounded, with explicit partial coverage",
     REQ+"def cfg(flag):\n    return cfg(flag)\nrequests.get(endpoint, **cfg(False))",[row(R,"unknown")],limited=True)
case("PW18","mutual recursion is bounded, with explicit partial coverage",
     REQ+"def first(flag):\n    return second(flag)\ndef second(flag):\n    return first(flag)\nrequests.get(endpoint, **first(False))",
     [row(R,"unknown")],limited=True)
case("PW19","loop-return factory is unsupported, never inferred as certain",
     REQ+"def config(items):\n    for item in items:\n        return {'verify':False}\nrequests.get(endpoint, **config(items))",
     [row(R,"unknown")])
case("PW20","async function call does not execute the body by direct invocation",
     HELP.replace("def send","async def send")+"send(False)",[row(R,"unknown")])
case("PW21","shared mutable default is not materialized as a fresh configured object",
     REQ+"def send(opts={'verify':False}):\n    return requests.get(endpoint, **opts)\nsend()",
     [row(R,"unknown"),row(R,"unknown",(4,1))])
case("PW22","dynamic expansion cannot bind wrapper args",
     HELP+"send(*args)\nsend(**opts)",[row(R,"unknown")])
case("PW23","conflicting conditional factory returns join the setting to unknown",
     REQ+"def config(flag):\n    if flag:\n        return {'verify':False}\n    return {'verify':True}\nrequests.get(endpoint, **config(runtime))",
     [row(R,"unknown")])
case("PW24","known branch returned options retain the reached value only",
     REQ+"def config(flag):\n    if flag:\n        return {'verify':False}\n    return {'verify':True}\nrequests.get(endpoint, **config(True))\nrequests.get(endpoint, **config(False))",
     [row(R,"disabled"),row(R,"enabled")])
case("PW25","conditional wrapper binding cannot be treated as an exact same-file call",
     HELP+"if maybe:\n    send=replacement\nsend(False)",[row(R,"unknown")])
case("PW26","unknown local shadow of a provider does not inherit its identity",
     REQ+"def send(requests, flag):\n    return requests.get(endpoint, verify=flag)\nsend(other,False)",[])
case("PW27","explicitly passed provider binding resolves only on applied caller",
     REQ+"def send(http, flag):\n    return http.get(endpoint, verify=flag)\nsend(requests,False)",
     [row(R,"disabled",(4,1))])
case("PW28","escaped factory return cannot supply stale verification policy",
     FACT+"a=config(False)\nmutate(a)\nrequests.get(endpoint, **a)",[row(R,"unknown")])
case("PW29","two same-line wrapper calls use distinct UTF-16 coordinates across CRLF",
     (HELP+"label='🌍'; send(False); send(True)").replace("\n","\r\n"),
     [row(R,"unknown"),row(R,"disabled",(4,13)),row(R,"enabled",(4,26))])
case("PW30","scalar return and alias refine a direct supported argument",
     REQ+"def choose(flag):\n    return flag\noption=choose(False)\nalias=option\nrequests.get(endpoint, verify=alias)",
     [row(R,"disabled")])
case("PW31","known literal spread and final override respect evaluation order",
     REQ+"def merge(base, flag):\n    return {**base,'verify':flag}\noriginal={'verify':False}\nrequests.get(endpoint, **merge(original,True))",
     [row(R,"enabled")])
case("PW32","local lookalike provider blocks rooted and lexical wrapper evidence",
     HELP+"send(False)",[],("requests",))
case("PW33","unreachable body suffix does not add lexical or invocation evidence",
     REQ+"def silent(flag):\n    return {'verify':flag}\n    requests.get(endpoint, verify=False)\nsilent(False)",[])
case("PW34","existing direct request stays supported without invocation badge",
     REQ+"requests.get(endpoint,verify=False)",[row(R,"disabled")])
case("PW35","syntax failure remains explicitly limited",
     REQ+"def send(v:):\n",[],limited=True)
case("PW36","equivalent conditional fresh dictionaries keep known agreed setting",
     REQ+"def create(flag):\n    if flag:\n        return {'verify':False}\n    return {'verify':False}\nrequests.get(endpoint, **create(maybe))",
     [row(R,"disabled")])
case("PW37","already-opaque wrapper arguments are not treated as known cert paths",
     FACT+"requests.get(endpoint, **config(unknown_value))",[row(R,"unknown")])
case("PW38","uninvoked wrapper declaration remains separate from real executions",
     HELP,[row(R,"unknown")])
case("PW39","mutable caller config known at site, but no escape across unrelated caller",
     REQ+"def send(opts):\n    opts['verify']=False\n    return requests.get(endpoint, **opts)\na={'verify':True}\nb={'verify':True}\nsend(a)\nrequests.get(endpoint, **b)",
     [row(R,"unknown"),row(R,"disabled",(7,1)),row(R,"enabled")])
case("PW40","definition-time snapshot of forwarded safe default does not carry a canary",
     REQ+"def send(flag='QS_WRAP_CANARY'):\n    return requests.get(endpoint,verify=flag)\nsend()",
     [row(R,"unknown"),row(R,"custom-ca",(4,1))])
case("PW41","unsupported keyword-only expansion cannot manufacture a verify value",
     REQ+"def send(**kwargs):\n    return requests.get(endpoint, **kwargs)\nsend(verify=False)",
     [row(R,"unknown")])
case("PW42","branch not taken cannot consume malformed nested input or add invoked evidence",
     REQ+"def send(flag):\n    if flag:\n        return requests.get(endpoint,verify=False)\n    return None\nsend(False)",
     [row(R,"disabled")])

case("PW43","definite boolean negation drives only the reached wrapper branch",
     REQ+"def config(on):\n    if not on:\n        return {'verify':False}\n    return {'verify':True}\nrequests.get(endpoint,**config(True))\nrequests.get(endpoint,**config(False))",
     [row(R,"enabled"),row(R,"disabled")])
case("PW44","unmodeled assertion cannot create an invoked operation on its failing path",
     REQ+"def guarded(on):\n    assert on\n    return requests.get(endpoint,verify=on)\nguarded(False)",
     [row(R,"unknown")])
case("PW45","same reached site through two inner calls under one outer call joins to unknown",
     HELP+"def outer():\n    send(False)\n    send(True)\nouter()",
     [row(R,"unknown"),row(R,"unknown",(7,1))])
case("PW46","list alias escaping to unknown code invalidates factory settings",
     REQ+"def opts(v):\n    o={'verify':v}\n    unknown([o])\n    return o\nrequests.get(endpoint,**opts(False))",
     [row(R,"unknown")])
case("PW47","nested dictionary alias escaping to unknown code invalidates settings",
     REQ+"def opts(v):\n    o={'verify':v}\n    unknown({'data':o})\n    return o\nrequests.get(endpoint,**opts(False))",
     [row(R,"unknown")])
case("PW48","Python dictionary key then value evaluation order is respected",
     REQ+"def k(o):\n    o['verify']=False\n    return 'a'\ndef v(o):\n    o['verify']=True\n    return True\ndef opts():\n    o={'verify':True}\n    x={k(o):v(o)}\n    return o\nrequests.get(endpoint,**opts())",
     [row(R,"enabled")])
case("PW49","provider namespace escape through a list suppresses invoked evidence",
     REQ+"def send(r):\n    unknown([r])\n    return r.get(endpoint,verify=False)\nsend(requests)",
     [])
case("PW50","returning caller's mutable alias is not a fresh factory and can escape",
     REQ+"def forwarding(o):\n    return o\nshared={'verify':False}\nunknown(forwarding(shared))\nrequests.get(endpoint,**shared)",
     [row(R,"unknown")])
case("PW51","overwritten helper defaults cannot reuse definition-time policy",
     HELP.replace("flag):","flag=False):")+"send.__defaults__=(True,)\nsend()",
     [row(R,"unknown")])
case("PW52","effects of later chained comparison operands are only conditional",
     REQ+"def opt(o):\n    o['verify']=False\n    return True\ndef config():\n    p={'verify':True}\n    have=3<2<opt(p)\n    return p\nrequests.get(endpoint,**config())",
     [row(R,"unknown")])

case("PW53","computed assignment key is evaluated after RHS and may change an alias",
     REQ+"def key(o):\n    o['verify']=True\n    return 'a'\ndef opts():\n    o={'verify':False}\n    outer={}\n    outer[key(o)]=1\n    return o\nrequests.get(endpoint,**opts())",
     [row(R,"enabled")])
case("PW54","discard incomplete recursive caller rows without removing other sites",
     REQ+"def f(flag):\n    requests.get(endpoint,verify=flag)\n    f(True)\nf(False)\nrequests.get(endpoint,verify=True)",
     [row(R,"unknown"),row(R,"enabled")],limited=True)
case("PW55","fanout exhaustion discards prior row from the same incomplete app call",
     HELP+"send(True)\n"*23+"def outer():\n    send(False)\n    send(True)\nouter()",
     [row(R,"unknown")]+[row(R,"enabled",(n,1)) for n in range(4,27)],limited=True)
case("PW56","opaque definition-time default escapes an existing alias",
     REQ+"o={'verify':False}\ndef f(v=opaque(o)):\n    pass\nrequests.get(endpoint,**o)",
     [row(R,"unknown")])
case("PW57","opaque decorator at declaration may alter captured options",
     REQ+"o={'verify':False}\n@opaque(o)\ndef f():\n    pass\nrequests.get(endpoint,**o)",
     [row(R,"unknown")])
case("PW58","omitted captured mutable default cannot preserve stale caller policy",
     REQ+"o={'verify':False}\ndef f(v=o):\n    v['verify']=True\nf()\nrequests.get(endpoint,**o)",
     [row(R,"unknown")])

ALIASES=",".join("requests.slot"+str(n) for n in range(130))
case("PW59","alias-cap exhaustion suppresses stale mutated Session evidence",
     REQ+"s=requests.Session()\nunknown(["+ALIASES+"])\ns.get(url,verify=False)",
     [row("python.requests.session","default",role="configuration-only")],limited=True)
case("PW60","dictionary spread after alias-cap exhaustion is limited rather than crashing the worker",
     REQ+"s={'verify':False}\nunknown(["+ALIASES+"])\na={**s}",
     [],limited=True)
case("PW61","aborted root taints any caller global kwargs it touched before recursion",
     REQ+"o={'verify':False}\ndef recur():\n    o['verify']=True\n    recur()\nrecur()\nrequests.get(endpoint,**o)",
     [row(R,"unknown")],limited=True)
case("PW62","distinct dictionaries joined at a choice cannot create a false default or crash",
     REQ+"if choice:\n    o={'verify':False}\nelse:\n    o={'verify':True}\nrequests.get(endpoint,**{**o})",
     [row(R,"unknown")])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analyzer-root",type=Path,default=ROOT)
    parser.add_argument("--csv",type=Path)
    parser.add_argument("--baseline-observation",action="store_true")
    args=parser.parse_args()
    worker=args.analyzer_root/"src/lib/python-tls-flow.py"
    fixtures={item["id"]:item for item in CASES}
    assert len(fixtures)==len(CASES)
    output={}
    checks=0
    cases_failed=0
    sites=0
    invoked=0
    csv_rows=[]
    worker_errors=0

    def measure(test_cases,modules):
        nonlocal checks
        wire={"inputs":[{"path":case["id"]+".py","source":case["source"]} for case in test_cases],
              "localModules":list(modules)}
        run=subprocess.run([sys.executable,"-I","-S","-B",str(worker),"--batch"],
                           input=json.dumps(wire),capture_output=True,text=True,timeout=35)
        if args.baseline_observation and run.returncode:
            # A baseline worker crash is not a successful limited report.
            # Bisect only the baseline run to preserve unaffected fixtures.
            if len(test_cases)>1:
                mid=len(test_cases)//2
                measure(test_cases[:mid],modules)
                measure(test_cases[mid:],modules)
            else:
                output[test_cases[0]["id"]]={"workerExit":run.returncode}
            return
        if run.returncode:
            raise RuntimeError(f"candidate worker exited {run.returncode}")
        assert not run.stderr,"worker wrote unexpected stderr"
        responses=json.loads(run.stdout)
        assert len(responses)==len(test_cases)
        for reply,case in zip(responses,test_cases):
            assert reply["file"]==case["id"]+".py" and reply["limited"]==reply["result"]["limited"]
            output[case["id"]]=reply["result"]
            checks+=2

    for modules in sorted(set(case["modules"] for case in CASES)):
        measure([case for case in CASES if case["modules"]==modules],modules)
    for case in CASES:
        response=output[case["id"]]
        if "workerExit" in response:
            worker_errors+=1
            csv_rows.append([case["id"],case["description"],f"worker exit {response['workerExit']}; no report",
                             "baseline-worker-error","scripts/test-python-tls-wrappers.py#"+case["id"]])
            continue
        expected=case["rows"]
        actual=response["observations"]
        sites+=len(actual)
        invoked+=sum("invocation" in entry for entry in actual)
        failures=[]
        def expect(ok,message):
            nonlocal checks
            checks+=1
            if not ok:
                failures.append(message)
        expect(response["limited"]==case["limited"],f"limited: {response['limited']}")
        expect(len(actual)==len(expected),f"row count {len(actual)} != {len(expected)}")
        expect("QS_WRAP_CANARY" not in json.dumps(response),"a privacy canary escaped")
        remaining=list(actual)
        for consumer,trust,invoke,fields,role,at in expected:
            def matches(site):
                coord=site.get("invocation")
                return (site["consumer"]==consumer and site["role"]==role and
                        (None if coord is None else (coord.get("line"),coord.get("column")))==invoke and
                        (at is None or at==(site["line"],site["column"])))
            i=next((index for index, site in enumerate(remaining) if matches(site)),None)
            expect(i is not None,f"missing {consumer}/{role} invoked at {invoke}")
            if i is None:
                continue
            item=remaining.pop(i)
            settings={field["name"]:field["value"] for field in item["settings"]}
            expect(settings.get("trust-chain")==trust, f"trust-chain {settings.get('trust-chain')!r} != {trust!r}")
            expect(all(settings.get(name)==value for name,value in fields.items()),f"unexpected configuration {settings}")
            if invoke is not None:
                expect(set(item["invocation"])=={"line","column"} and invoke!=(item["line"],item["column"]),
                       "invocation must be a distinct closed coordinate")
        if failures:
            cases_failed+=1
            if not args.baseline_observation:
                print(case["id"]+": "+"; ".join(failures))
        summary=[]
        for entry in actual:
            settings={s["name"]:s["value"] for s in entry["settings"]}
            coord=entry.get("invocation")
            rendered=f"{entry['consumer']} {entry['role']}:{settings.get('trust-chain','—')}"
            if "hostname-check" in settings:
                rendered+=f"/{settings['hostname-check']}"
            if coord:
                rendered+=f" via {coord['line']}:{coord['column']}"
            summary.append(rendered)
        if response["limited"]:
            summary.append("limited")
        csv_rows.append([case["id"],case["description"],"; ".join(summary) or "no observations",
                         ("baseline-gap" if args.baseline_observation else "fail") if failures else
                         ("baseline-already-handled" if args.baseline_observation else "pass"),
                         "scripts/test-python-tls-wrappers.py#"+case["id"]])
    print(f"Python TLS wrappers: {len(CASES)} cases, {checks} checked assertions, {sites} TLS sites, "
          f"{invoked} invocation-specific, {cases_failed} {'baseline gaps' if args.baseline_observation else 'unmet'}, "
          f"{worker_errors} baseline worker errors.")
    if args.csv:
        with args.csv.open("w",encoding="utf-8",newline="") as handle:
            csv.writer(handle,lineterminator="\n").writerows([["ID","expected","actual","status","test reference"],*csv_rows])
    return bool(cases_failed and not args.baseline_observation)


if __name__=="__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run the actual CPython worker against original, never executed inert TLS source."""
import argparse
import csv
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SSL = "import ssl\nc=ssl.create_default_context()\n"
REQ = "import requests\n"
HTTPX = "import httpx\n"
URL = "import ssl, urllib.request as u\n"
CONTEXT = "python.ssl.context"
WRAP = "python.ssl.wrap-socket"
REQUEST = "python.requests.request"
SESSION = "python.requests.session"
HREQUEST = "python.httpx.request"
HCLIENT = "python.httpx.client"
OPEN = "python.urllib.urlopen"
OPENER = "python.urllib.opener"
CASES = []


def row(consumer, check=None, role=None, confidence=None, absent=(), **location):
    return dict(consumer=consumer,settings=check or {},role=role,confidence=confidence,absent=absent,**location)


def add(cid,description,source,expected,modules=(),limited=False):
    CASES.append(dict(id=cid,description=description,source=source,expected=expected,modules=modules,limited=limited))


add("PY01","default client configuration and named input",SSL+"c.wrap_socket(sock,server_hostname='QS_TLS_PRIVATE_HOST')",
    [row(CONTEXT,{"trust-chain":"enabled","hostname-check":"enabled"},"configuration-only"),
     row(WRAP,{"server-hostname":"present","trust-chain":"enabled","hostname-check":"enabled"},"client")])
add("PY02","ordered opt-out on context alias is configured only",
    SSL+"other=c\nother.check_hostname=False\nother.verify_mode=ssl.CERT_NONE\nc.wrap_socket(sock,server_hostname=provided)",
    [row(CONTEXT),row(WRAP,{"trust-chain":"disabled","hostname-check":"disabled","server-hostname":"unknown"},"client")])
add("PY03","contradictory CERT_NONE while names checked does not earn disabled evidence",
    SSL+"c.verify_mode=ssl.CERT_NONE\nc.check_hostname=False\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"unknown","hostname-check":"unknown","configuration-conflict":"present"})])
add("PY04","server context uses client-cert policy, not server authentication opt-out",
    "from ssl import SSLContext, PROTOCOL_TLS_SERVER, CERT_NONE\ns=SSLContext(PROTOCOL_TLS_SERVER)\ns.verify_mode=CERT_NONE\ns.wrap_socket(sock,server_side=True)",
    [row(CONTEXT,role="configuration-only",absent=("trust-chain","hostname-check","server-hostname")),
     row(WRAP,role="server",absent=("trust-chain","hostname-check","server-hostname"))])
add("PY05","default-purpose CLIENT_AUTH creates server context",
    "from ssl import create_default_context as make, Purpose as P\nc=make(P.CLIENT_AUTH)\nc.wrap_socket(sock,server_side=True)",
    [row(CONTEXT,absent=("trust-chain",)),row(WRAP,role="server",absent=("trust-chain","server-hostname"))])
add("PY06","invalid known provider and direction combination has conflict, not verified client",
    "import ssl\nc=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"configuration-conflict":"present","trust-chain":"unknown"},"client")])
add("PY07","known min/max and customer CA without source material",
    SSL+"c.minimum_version=ssl.TLSVersion.TLSv1_2\nc.maximum_version=ssl.TLSVersion.TLSv1_3\nc.load_verify_locations(cafile='QS_TLS_PRIVATE_CA')\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(CONTEXT,{"ca-source":"custom","min-version":"tls1.2","max-version":"tls1.3"}),
     row(WRAP,{"ca-source":"custom","min-version":"tls1.2","max-version":"tls1.3"})])
add("PY08","corrected TLS interval is not a sticky contradiction",
    SSL+"c.minimum_version=ssl.TLSVersion.TLSv1_3\nc.maximum_version=ssl.TLSVersion.TLSv1_2\nc.maximum_version=ssl.TLSVersion.TLSv1_3\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"enabled","min-version":"tls1.3","max-version":"tls1.3"},absent=("configuration-conflict",))])
add("PY09","contradictory version bounds are reported separately from authentication settings",
    SSL+"c.minimum_version=ssl.TLSVersion.TLSv1_3\nc.maximum_version=ssl.TLSVersion.TLSv1_2\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"enabled","configuration-conflict":"present","min-version":"tls1.3","max-version":"tls1.2"})])
add("PY10","present server_hostname does not restore disabled endpoint-name checking",
    SSL+"c.check_hostname=False\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"hostname-check":"disabled","trust-chain":"enabled","server-hostname":"present"})])
add("PY11","missing hostname with required check is syntactic configuration conflict",
    SSL+"c.wrap_socket(sock)",[row(CONTEXT),row(WRAP,{"server-hostname":"omitted","configuration-conflict":"present"})])
add("PY12","conditionally modified hostname is ambiguous on reachable continuation",
    SSL+"if flag:\n c.check_hostname=False\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"enabled","hostname-check":"unknown"},"client","conditional")])
add("PY13","conditional reinitialization with two different context kinds stays unknown",
    SSL+"if flag:\n c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(CONTEXT,confidence="conditional"),row(WRAP,{"trust-chain":"unknown","hostname-check":"unknown"},"client","conditional")])
add("PY14","unknown consumer can mutate a captured context",
    SSL+"unknown(c)\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY15","SSL context rebound to non-provider does not retain method identity",
    SSL+"c=replacement\nc.wrap_socket(sock,server_hostname='h')",[row(CONTEXT)])
add("PY16","TLS module shadowing suppresses lexical false positive","import ssl\nssl.create_default_context()",[],("ssl",))
add("PY17","renamed import and unrelated verifying names remain distinct",
    "from requests import get as fetch\nfetch(url,verify=False)\nclient.verify(False)\nother.get(url,verify=False)",
    [row(REQUEST,{"trust-chain":"disabled","hostname-check":"disabled"},"client")])
add("PY18","requested default, explicit true, and unknown options remain distinct",
    REQ+"requests.get(url)\nrequests.get(url,verify=True)\nrequests.get(url,verify=option)",
    [row(REQUEST,{"trust-chain":"default","hostname-check":"default"}),
     row(REQUEST,{"trust-chain":"enabled","hostname-check":"enabled"}),
     row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY19","CA path and URL credentials/query never serialize",REQ+
    "requests.get('https://QS_TLS_PRIVATE_USER:QS_TLS_PRIVATE_PASSWORD@host/?token=QS_TLS_PRIVATE_QUERY',verify='QS_TLS_PRIVATE_PATH')",
    [row(REQUEST,{"trust-chain":"custom-ca","ca-source":"custom"})])
add("PY20","Session defaults, alias override, and per-call setting precedence",
    REQ+"s=requests.Session()\na=s\na.verify=False\ns.get(url)\ns.get(url,verify=True)\ns.get(url,verify=None)",
    [row(SESSION,{"trust-chain":"default"},"configuration-only"),row(REQUEST,{"trust-chain":"disabled"}),
     row(REQUEST,{"trust-chain":"enabled"}),row(REQUEST,{"trust-chain":"disabled"})])
add("PY21","literal kwargs spread and later dictionary key update precedence",
    REQ+"d={'verify':False, 'timeout':1}\na=d\nrequests.get(url,**a)\nd['verify']=True\nrequests.get(url,**a)",
    [row(REQUEST,{"trust-chain":"disabled"}),row(REQUEST,{"trust-chain":"enabled"})])
add("PY22","direct Python duplicate kwargs fail closed",
    REQ+"d={'verify':True}\nrequests.get(url,verify=False,**d)",
    [row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY23","dynamic expansion cannot guarantee non-conflicting verify option",
    REQ+"requests.get(url,verify=False,**options)",
    [row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY24","dictionary branch disagreement remains unknown",
    REQ+"d={'verify':False}\nif flag:\n d['verify']=True\nrequests.get(url,**d)",
    [row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"},confidence="conditional")])
add("PY25","missing URL retains known syntactic target but not disabled configuration",
    REQ+"requests.get(verify=False)",[row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY26","overwritten Session method is not provider-resolved",
    REQ+"s=requests.Session()\ns.get=replacement\ns.get(url,verify=False)",[row(SESSION)])
add("PY27","opaque custom Session mount prevents inherited or per-call bypass assertion",
    REQ+"s=requests.Session()\ns.verify=False\ns.mount('https://', adapter)\ns.get(url,verify=False)",
    [row(SESSION),row(REQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY28","provider namespace escaping to an unsupported callee is no longer bound",
    REQ+"mutate(requests)\nrequests.get(url,verify=False)",[])
add("PY29","local requests provider lookalike is not attributed",
    REQ+"requests.get(url,verify=False)",[],("requests.fakes",))
add("PY30","warnings suppression, comments and fake object methods are not TLS settings",
    REQ+"# requests.get(url, verify=False)\nrequests.packages.urllib3.disable_warnings()\nhelpers.verify(False)\nprint('SSL disabled')",[])
add("PY31","client with block reports actual Session consumer as conditional",
    REQ+"with requests.Session() as s:\n s.verify=False\n s.get(url)",
    [row(SESSION,role="configuration-only"),row(REQUEST,{"trust-chain":"disabled"},confidence="conditional")])
add("PY32","explicit direct HTTPX verify is distinct from client default",
    HTTPX+"httpx.get(url,verify=False)\na=httpx.Client(verify=True)\na.get(url)",
    [row(HREQUEST,{"trust-chain":"disabled"}),row(HCLIENT,{"trust-chain":"enabled"},"configuration-only"),
     row(HREQUEST,{"trust-chain":"enabled"})])
add("PY33","HTTPX client does not historically take verify per get call",
    HTTPX+"a=httpx.Client(verify=True)\na.get(url,verify=False)",
    [row(HCLIENT),row(HREQUEST,{"trust-chain":"unknown","hostname-check":"unknown"})])
add("PY34","HTTPX top-level optional argument not positional",
    HTTPX+"httpx.get(url,'unexpected',verify=False)",[row(HREQUEST,{"trust-chain":"unknown"})])
add("PY35","HTTPX resolved custom context tracks chain and host checks separately",
    SSL+HTTPX+"c.check_hostname=False\na=httpx.Client(verify=c)\na.get(url)",
    [row(CONTEXT),row(HCLIENT,{"context":"supplied","trust-chain":"enabled","hostname-check":"disabled"}),
     row(HREQUEST,{"context":"supplied","trust-chain":"enabled","hostname-check":"disabled"})])
add("PY36","opaque HTTPX custom transport prevents inherited effective settings",
    HTTPX+"a=httpx.Client(verify=False,transport=custom)\na.get(url)",
    [row(HCLIENT,{"trust-chain":"unknown"}),row(HREQUEST,{"trust-chain":"unknown"})])
add("PY37","urllib context use resolves captured config, keeps paths private",
    URL+"c=ssl.create_default_context(cafile='QS_TLS_PRIVATE_CA')\nu.urlopen(url,context=c)",
    [row(CONTEXT),row(OPEN,{"context":"supplied","trust-chain":"enabled","ca-source":"custom"},"client")])
add("PY38","urllib omitted and dynamic context do not establish customized validation",
    "from urllib.request import urlopen as read\nread(url)\nread(url,context=unknown)",
    [row(OPEN,{"context":"default","trust-chain":"default"}),row(OPEN,{"context":"unknown","trust-chain":"unknown"})])
add("PY39","urllib configured HTTPSHandler reaches genuine opener consumer",
    URL+"c=ssl.create_default_context()\nh=u.HTTPSHandler(context=c)\nop=u.build_opener(h)\nop.open(url)",
    [row(CONTEXT),row(OPENER,{"context":"supplied"},"configuration-only"),
     row(OPENER,{"context":"supplied"},"configuration-only"),row(OPENER,{"context":"supplied","trust-chain":"enabled"},"client")])
add("PY40","a nearby HTTPSHandler is not evidence of default urlopen using it",
    URL+"c=ssl.create_default_context()\nh=u.HTTPSHandler(context=c)\nu.urlopen(url)",
    [row(CONTEXT),row(OPENER),row(OPEN,{"context":"default","trust-chain":"default"})])
add("PY41","method does not capture a class-body import as a lexical free variable",
    "class Wrapper:\n import requests as local\n def fetch(self):\n  local.get(url,verify=False)",[])
add("PY42","bound provider call inside class method can still be lexical source evidence",
    "class Wrapper:\n def fetch(self):\n  import requests as genuine\n  genuine.get(url,verify=False)",
    [row(REQUEST,{"trust-chain":"disabled"},"client","conditional")])
add("PY43","an unrelated local class wrapper does not inherit provider identity",
    "class Wrapper:\n def get(self,*args,**kwargs):\n  pass\nobj=Wrapper()\nobj.get(url,verify=False)",[])
add("PY44","method/local scope rebinding does not inherit a module provider alias",
    REQ+"def fetch(requests):\n requests.get(url,verify=False)",[])
add("PY45","late-rebound module global cannot establish provider inside function",
    REQ+"def fetch():\n requests.get(url,verify=False)\nrequests=other",[])
add("PY46","two call sites, CRLF, astral and Unicode separator safe UTF-16 coordinates",
    REQ.replace("\n","\r\n")+"label='🌍\u2028'; requests.get(url,verify=False); requests.get(url,verify=True)",
    [row(REQUEST,{"trust-chain":"disabled"},line=2,column=14),
     row(REQUEST,{"trust-chain":"enabled"},line=2,column=46)])
add("PY47","store reassignment of SSL consumption method suppresses attribution",
    SSL+"c.wrap_socket=replacement\nc.wrap_socket(sock,server_hostname='h')",[row(CONTEXT)])
add("PY48","opaque conditional control does not make nested source usage unconditional",
    REQ+"ready and requests.get(url,verify=False)",[row(REQUEST,{"trust-chain":"disabled"},confidence="conditional")])
add("PY49","invalid source yields a closed limited response","import requests\nrequests.get(",[],limited=True)
add("PY50","traversal budget is explicit and no silent late site is invented",
    REQ+"a=0\n"*5000+"requests.get(url,verify=False)",[],limited=True)
add("PY51","untrusted structured TLS input values do not serialize",
    SSL+"c.load_verify_locations(cadata=b'QS_TLS_PRIVATE_PEM')\nc.wrap_socket(sock,server_hostname='QS_TLS_PRIVATE_HOST')",
    [row(CONTEXT),row(CONTEXT,{"ca-source":"custom"}),row(WRAP,{"server-hostname":"present","ca-source":"custom"})])
add("PY52","exiting branch does not contaminate continuation with its context mutation",
    "import ssl\ndef f(flag):\n c=ssl.create_default_context()\n if flag:\n  c.check_hostname=False\n  return\n c.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"enabled","hostname-check":"enabled"},confidence="conditional")])
add("PY53","version compatibility bit flags do not infer disabled authentication",
    SSL+"c.options|=ssl.OP_NO_TLSv1\nc.wrap_socket(sock,server_hostname='h')",
    [row(CONTEXT),row(WRAP,{"trust-chain":"enabled","hostname-check":"enabled","min-version":"default"})])

add("PY54","installed global urllib opener invalidates an omitted-context default proof",
    URL+"c=ssl.create_default_context()\nh=u.HTTPSHandler(context=c)\nu.install_opener(opaque)\nu.urlopen(url)\nu.urlopen(url,context=c)",
    [row(CONTEXT),row(OPENER),row(OPEN,{"context":"unknown","trust-chain":"unknown"}),
     row(OPEN,{"context":"supplied","trust-chain":"enabled"})])
add("PY55","overwritten default HTTPS context makes urllib omitted-context policy unknown",
    URL+"ssl._create_default_https_context = opaque\nu.urlopen(url)",
    [row(OPEN,{"context":"unknown","trust-chain":"unknown"})])

add("PY56","oversized syntactic token stream is limited before building the AST",
    REQ+"x=0;"*16000+"requests.get(url,verify=False)",[],limited=True)


CLOSED = {
    "trust-chain":{"enabled","disabled","default","custom-ca","optional","unknown"},
    "hostname-check":{"enabled","disabled","default","unknown"},
    "server-hostname":{"present","omitted","unknown"},
    "min-version":{"tls1","tls1.1","tls1.2","tls1.3","default","unknown"},
    "max-version":{"tls1","tls1.1","tls1.2","tls1.3","default","unknown"},
    "ca-source":{"custom","default","unknown"},
    "context":{"supplied","default","unknown"},
    "configuration-conflict":{"present","unknown"},
}


def run(worker, data, batched):
    p = subprocess.run([sys.executable,"-I","-S","-B",str(worker)]+(["--batch"] if batched else []),
                       input=json.dumps(data),capture_output=True,text=True,timeout=35,check=True)
    assert not p.stderr, p.stderr
    return json.loads(p.stdout)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--analyzer-root",type=Path,default=ROOT)
    parser.add_argument("--csv",type=Path)
    parser.add_argument("--baseline-root",type=Path)
    args=parser.parse_args()
    worker=args.analyzer_root/"src/lib/python-tls-flow.py"
    if args.baseline_root:
        print("Baseline worker:", "present" if (args.baseline_root/"src/lib/python-tls-flow.py").exists() else
              "absent (no static Python TLS worker in verified baseline; no functional baseline run)")
    rows=[]
    checks=failed=sites=0
    ids={item["id"] for item in CASES}
    assert len(ids)==len(CASES)
    observations={}
    for group in {item["modules"] for item in CASES}:
        selected=[item for item in CASES if item["modules"]==group]
        request={"localModules":list(group),"inputs":[{"path":item["id"]+".py","source":item["source"]} for item in selected]}
        batch=run(worker,request,True)
        assert len(batch)==len(selected)
        for output,item in zip(batch,selected):
            assert output["file"]==item["id"]+".py"
            assert output["limited"]==output["result"]["limited"]
            observations[item["id"]]=output["result"]
            checks+=2
    # The supported standalone entry point must emit the same closed record as batch.
    assert run(worker,{"source":CASES[0]["source"]},False)==observations[CASES[0]["id"]]
    checks+=1
    assert run(worker,{"inputs":[{"path":str(i),"source":""} for i in range(129)]},True)==[]
    checks+=1
    assert run(worker,{"source":"\ud800"},False)=={"observations":[],"limited":True}
    checks+=1
    # Batch output is bounded even for many clean but dense inputs.
    burst=REQ+"requests.get(url,verify=False)\n"*300
    large=run(worker,{"inputs":[{"path":f"bounded-{i}.py","source":burst} for i in range(16)]},True)
    assert len(large)==16 and sum(len(record["result"]["observations"]) for record in large)==4096
    assert any(record["limited"] for record in large)
    checks+=3
    for item in CASES:
        response=observations[item["id"]]
        expected=item["expected"]
        actual=response["observations"]
        sites+=len(actual)
        failures=[]
        def expect(ok, reason):
            nonlocal checks
            checks+=1
            if not ok:
                failures.append(reason)
        expect(set(response)=={"observations","limited"} and response["limited"]==item["limited"],"closed/limited")
        expect(len(actual)==len(expected),f"site count {len(actual)} != {len(expected)}")
        expect("QS_TLS_PRIVATE_" not in json.dumps(response),"privacy marker escaped")
        for match,target in zip(actual,expected):
            loc=(match["line"],match["column"])
            expect(set(match)=={"line","column","consumer","role","confidence","settings"} and all(t>=1 for t in loc),"wire/coordinate")
            expect(match["consumer"]==target["consumer"],"consumer")
            expect(target["role"] is None or match["role"]==target["role"],"role")
            expect(target["confidence"] is None or match["confidence"]==target["confidence"],"confidence")
            expect(all(match[k]==target[k] for k in ("line","column") if k in target),f"exact coordinate {loc}")
            values={setting["name"]:setting["value"] for setting in match["settings"]}
            expect(len(values)==len(match["settings"]) and all(v in CLOSED.get(k,()) for k,v in values.items()),"closed setting vocabulary")
            expect(all(values.get(k)==v for k,v in target["settings"].items()),f"expected {target['settings']}; observed {values}")
            expect(not set(target["absent"])&values.keys(),"prohibited evidence")
        if failures:
            failed+=1
            print(item["id"]+": "+"; ".join(failures))
        actual_summary="limited" if response["limited"] else "; ".join(
            f"{r['consumer']}:{r['role']}/{r['confidence']} [{', '.join(x['name']+'='+x['value'] for x in r['settings'])}]" for r in actual)
        rows.append([item["id"],item["description"],actual_summary or "no observations","fail" if failures else "pass",
                     "scripts/test-python-tls-flow.py#"+item["id"]])
    if args.csv:
        with args.csv.open("w",encoding="utf-8",newline="") as fp:
            csv.writer(fp,lineterminator="\n").writerows([["ID","expected","actual","status","test reference"],*rows])
    print(f"Python TLS CPython worker: {len(CASES)} cases, {checks} assertions, {sites} observations, {failed} unmet.")
    return bool(failed)


if __name__=="__main__":
    raise SystemExit(main())

"""Focused equivalence and direct seam contracts, scanner-owned inert AST only.

Use --observe to run on an explicit scanner source (fresh CPython isolated mode).
The parent compares actual ordered payloads, retaining hashes rather than raw source.
No target code is executed; assertions distinguish direct-internal and actual worker lanes.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
H = "import hashlib as h\n"
AES = "from Crypto.Cipher import AES\n"
KDF = "import hashlib as h\n"

# Source-first inert fixture matrix. Each ID has its own distinct behavior.
CASES = {
    "05-01": H+"h.new('sha'+'512', payload)\n",
    "05-02": H+"h.new(('sha1','sha256')[-1], payload)\n",
    "05-03": H+"h.sha256(\n payload\n)\n",
    "05-04": H+"a=h.sha512\nb=a\nc=b\nc(payload)\n",
    "05-05": H+"h.new('sha256',payload)\nh.new('sha1',payload)\n",
    "05-06": (H+"x=1\nh.md5(payload)\n").replace("\n","\r\n"),
    "05-07": H+"x='é'; h.sha256(payload)\n",
    "05-08": H+"x='🦆'; h.sha512(payload)\n",
    "05-09": H+"def run():\n\th.sha1(payload)\nrun()\n",
    "05-10": H+"@decorate(\n h.sha256(payload)\n)\ndef f(): pass\n",
    "05-11": H+"h.sha256(h.md5(payload))\n",
    "05-12": {"main.py":"import hashlib\nif :\n","good.py":H+"h.sha1(payload)\n"},
    "06-01": H+"h.new('sha256',payload)\n",
    "06-02": {"pkg/__init__.py":"","pkg/util.py":H+"def get(): return h.sha512\n","client.py":"from pkg.util import get\nget()(payload)\n"},
    "06-03": {"a.py":H+"x=('sha256','sha1')\nh.new(x[0],payload)\n","b.py":H+"x=('sha512','md5')\nh.new(x[1],payload)\n"},
    "06-04": H+"def get(f): return f\nget(h.sha256)(payload)\n",
    "06-05": H+"h.new(unknown,payload)\nh.sha1(payload)\n",
    "06-06": AES+"c=AES.new(key,AES.MODE_GCM,nonce=nonce)\nf=c.encrypt\nopaque(c)\nf(payload)\n",
    "06-07": H+"f=h.sha1\nif unknown:\n f=h.md5\nelse:\n f=h.md5\nf(payload)\n",
    "06-08": H+"\n".join("x=0" for _ in range(21000))+"\nh.sha256(payload)\n",
    "06-09": H+"def inner():\n try: raise ValueError()\n except ValueError: return h.sha512\ninner()(payload)\n",
    "06-10": H+"f=h.sha256\nf(payload)\n",
    "06-11": H+"def f(x=h.sha1): return x\nf()(payload)\n",
    "06-12": {"one/__init__.py":"","two/__init__.py":"","one/core.py":H+"get=h.sha256\n","two/core.py":H+"get=h.md5\n","main.py":"from one.core import get as g\nfrom two.core import get as d\ng(payload)\nd(payload)\n"},
    "07-01": H+"k=2**12\nh.pbkdf2_hmac('sha256',p,s,k)\n",
    "07-02": "from hashlib import sha256 as digest\ndigest(payload)\n",
    "07-03": {"north/__init__.py":"","south/__init__.py":"","north/core.py":H+"run=h.sha512\n","south/core.py":"run=unknown\n","main.py":"from north.core import run as a\nfrom south.core import run as b\na(payload)\nb(payload)\n"},
    "07-04": H+"f=h.sha1\nf=unknown\nf(payload)\n",
    "07-05": H+"f=h.sha1\nf(payload)\nf=unknown\nf(payload)\n",
    "07-06": H+"def f(h): return h.sha256(payload)\nf(unknown)\n",
    "07-07": H+"def f():\n global h\n h=unknown\n h.sha256(payload)\nf()\n",
    "07-08": H+"def f():\n g=h.sha256\n def inner():\n  nonlocal g\n  g=unknown\n  g(payload)\n inner()\nf()\n",
    "07-09": H+"from unknown import *\nh.sha256(payload)\n",
    "07-10": {"pkg/__init__.py":"","pkg/helpers.py":H+"d=h.sha384\n","pkg/main.py":"from .helpers import d\nd(payload)\n"},
    "07-11": {"a.py":"from b import d\nd(payload)\n","b.py":"from a import d\nd(payload)\n"},
    "07-12": "if cond:\n import hashlib as h\nh.sha256(payload)\n",
    "09-01": H+"import hmac\nh.sha256(payload)\nhmac.digest(k,m,'sha256')\n",
    "09-02": AES+"c=AES.new(b'k'*16,AES.MODE_CBC,iv=b'i'*16)\nc.encrypt(payload)\n",
    "09-03": "import unknown as h\nh.sha256(payload)\n",
    "09-04": AES+"c=AES.new(key,AES.MODE_GCM,nonce=nonce)\nc.decrypt_and_verify(cipher,tag)\n",
    "09-05": H+"import hmac\nresult=hmac.digest(key,msg,'sha256')\nhmac.compare_digest(result,expected)\n",
    "09-06": H+"h.new((alg:='sha1'), h.sha256(data))\n",
    "09-07": H+"h.new('sha256',name='sha1')\nh.sha512(data)\n",
    "09-08": KDF+"def derive():\n opts={'iterations':1000, **{'iterations':4096}}\n return h.pbkdf2_hmac('sha256',password,salt,**opts)\nderive()\n",
    "09-09": H+"x='🦆'; h.new('sha256',payload)\n",
    "09-10": AES+"c=AES.new(key,AES.MODE_EAX)\nc.encrypt(payload)\n",
    "09-11": H+"def digest(data): return h.sha1(data)\ndigest(a)\ndigest(b)\n",
    "09-12": H+"h.new('sha1',payload)\n",
}

def digest(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()

def open_scanner(path):
    return runpy.run_path(str(path))

def observe(path, selected=None):
    scanner = open_scanner(path)
    scan, project = scanner["analyze_flow"],scanner["ProjectFlow"]
    def evaluate(src):
        if isinstance(src,dict):
            return project(src).analyze()
        return scan(ast.parse(src.encode("utf-8") if src.startswith("\ufeff") else src),src,"sample.py")
    observations={k:evaluate(v) for k,v in CASES.items() if selected is None or k in selected}
    # Same-process repeats after unrelated work; project order reversal.
    if "06-10" in observations:
        observations["repeat"] = evaluate(CASES["06-10"])
    if "06-12" in observations:
        observations["reverse"] = evaluate(dict(reversed(list(CASES["06-12"].items()))))
    return {"sourceSha256":hashlib.sha256(path.read_bytes()).hexdigest(),"fixturesSha256":digest(CASES),"observations":observations}

def child(path, selected=None):
    # Cap bytes while reading, rather than allocating unbounded capture_output.
    # Only a scanner-owned interpreter and inert AST execute in this child.
    path=path.resolve()
    stdout=bytearray()
    stderr=bytearray()
    overflow=[]
    env=dict(os.environ,LC_ALL="C.UTF-8",TZ="UTC")
    with tempfile.TemporaryDirectory(prefix="phase5-seam-") as cwd:
        command=[sys.executable,"-I","-B",str(HERE),"--observe",str(path)]
        if selected is not None:command.extend(("--only",",".join(selected)))
        with subprocess.Popen(command,
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,cwd=cwd,env=env) as p:
            def drain(stream, data, cap):
                while True:
                    chunk=stream.read(65536)
                    if not chunk:return
                    if len(data)+len(chunk)>cap:
                        overflow.append(True)
                        p.kill()
                        return
                    data.extend(chunk)
            threads=[threading.Thread(target=drain,args=(p.stdout,stdout,16*1024*1024),daemon=True),
                     threading.Thread(target=drain,args=(p.stderr,stderr,64*1024),daemon=True)]
            for t in threads:t.start()
            timed_out=False
            try:p.wait(timeout=180)
            except subprocess.TimeoutExpired:
                timed_out=True
                p.kill()
                p.wait(timeout=10)
            for t in threads:t.join(timeout=10)
            if timed_out or overflow or any(t.is_alive() for t in threads) or p.returncode or stderr:
                raise RuntimeError(f"child outcome exit={p.returncode} timeout={timed_out} overflow={bool(overflow)} stderrSha256={hashlib.sha256(stderr).hexdigest()}")
    r=json.loads(stdout)
    assert r["sourceSha256"]==hashlib.sha256(path.read_bytes()).hexdigest()
    assert r["fixturesSha256"]==digest(CASES)
    return r

def direct(path):
    m=open_scanner(path)
    r={}
    value=m["value"]; identity=m["identity"]
    # Distinct direct tests for pure literal, selector, coordinate and value trace.
    syntax=m["StaticSyntax"]()
    r["05-01"]=syntax.static_literal(ast.parse("-17",mode="eval").body)==-17 and syntax.static_literal(ast.Name(id="opaque")) is syntax.unknown
    r["05-02"]=m["static_sequence_index"](ast.parse("-2",mode="eval").body)==-2 and m["static_sequence_index"](ast.Name(id="opaque")) is None
    text="\ufeffx='🌊'; h.sha1(data)\r\n"; parsed=ast.parse(text.encode("utf-8"))
    n=parsed.body[1].value; sites=m["SourceSites"](text.splitlines(),"sample.py")
    r["05-03"]=sites.coordinate(n)=={"line":1,"column":10} and sites.coordinate(n,True)=={"line":1,"column":22}
    trace=[{"kind":"step","line":i} for i in range(10)]; trace.insert(4,trace[0]); v=value("literal","x",trace)
    r["05-04"]=[step["line"] for step in v["trace"]]==[0,3,4,5,6,7,8,9]
    mutable=[{"line":1,"kind":"a"}]; before=digest(mutable); out=value("literal","text",mutable)
    r["05-05"]=digest(mutable)==before and out["trace"] is not mutable and identity(out)==("literal","text")
    # Explicit ownership and identity, using only scanner-owned methods.
    runtime={"steps":0,"limitReached":False,"skipped":{}}
    tree=ast.parse("a=('sha1','sha256')\na[0]\n")
    parents={c:p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    indexes={"a":1}; old=digest(indexes)
    l1=m["LexicalAuthority"](parents,{"a"},indexes,None,runtime)
    l2=m["LexicalAuthority"](parents,{"a"},indexes,None,runtime)
    r["06-01"]=l1.parents is parents and l1.integer_writes is indexes and digest(indexes)==old and syntax.unknown is not m["StaticSyntax"]().unknown
    classes={}; facts={}
    receiver=m["ReceiverState"](runtime,classes,facts)
    r["06-02"]=receiver.runtime is runtime and receiver.iterator_facts is facts and receiver.classes is classes
    l1.digest_assignment_cache[tree]=True
    r["06-03"]=not l2.digest_assignment_cache and l1.sequence_authority_cache is not l2.sequence_authority_cache and l1.namespace_authority_cache is not l2.namespace_authority_cache
    oldstacks=[[object()] for _ in range(4)]; stacks=[s+[object()] for s in oldstacks]
    frame=m["InvocationFrame"](*stacks)
    env={}
    r["06-04"]=frame.analyze(lambda st,e,c: (c,{"return":e}),[],env)==(True,{"return":env}) and stacks==oldstacks
    diagnostics=m["FlowDiagnostics"](runtime,runtime["skipped"],"sample.py")
    diagnostics.skip("control-flow-example")
    r["06-05"]=runtime["skipped"]=={"control-flow-example":1} and runtime["controlFlowByFile"]=={"sample.py":{"control-flow-example":1}}
    token=object(); binding=value("provider-instance",("Crypto.Cipher.AES",token),[])
    receiver.invalidate_receivers([binding])
    other=m["ReceiverState"](runtime,classes,facts)
    r["06-06"]=token in other.runtime["invalidProviders"] and other.runtime["invalidProviders"] is receiver.runtime["invalidProviders"]
    j=m["BindingJoins"](facts,{"hashlib"},diagnostics.skip)
    b1=value("symbol","hashlib.sha1", [{"line":1,"kind":"a"}]); b2=value("symbol","hashlib.sha1",[{"line":2,"kind":"b"}])
    path1={"f":b1};path2={"f":b2};dst={"unrelated":None}
    j.join_continuing(dst,[path1,path2])
    r["06-07"]=dst["f"]["trace"]==b1["trace"]+b2["trace"] and path1=={"f":b1} and path2=={"f":b2} and "unrelated" not in dst
    runtime["steps"]=19999
    r["06-08"]=l1.charged_iterator_step() and not l2.charged_iterator_step() and runtime["steps"]==20001 and runtime["limitReached"] is True
    stacks=[s+[object()] for s in oldstacks]
    def crash(*args): raise RuntimeError("scanner-owned deliberate fault")
    try: m["InvocationFrame"](*stacks).analyze(crash,[],{})
    except RuntimeError: r["06-09"]=stacks==oldstacks
    else:r["06-09"]=False
    # Independent direct classification controls. No emission or target evaluation.
    key=value("integer",4096,[{"line":1,"kind":"literal"}])
    node=ast.parse("h.pbkdf2_hmac('sha256',p,s,4096)",mode="eval").body
    seen=[]
    def resolve(n,e):
        seen.append(n)
        if isinstance(n,ast.Constant) and type(n.value) is int: return key
        if isinstance(n,ast.Constant) and type(n.value) is str: return value("literal",n.value,[])
    api,steps=m["classify_kdf_options"](node,{},"PBKDF2 API",False,lambda *a,**k:None,resolve,lambda n,k:{"line":n.lineno,"kind":k})
    r["09-01"]=api["kdfParameters"].get("iterations")==4096 and api["kdfParameters"]["digest"]=="sha256" and steps==key["trace"]
    state=m["aes_info"]("cryptography","GCM","high")
    inp=m["AesInputs"](sites,lambda expr,env:("unknown",None),{}, {})
    aesnode=ast.parse("c.decrypt(nonce,data,None)",mode="eval").body
    role,auth=m["classify_aes_method"](aesnode,state,"decrypt",{},inp)
    r["09-02"]=role=="decrypt" and auth=="verify-attempt" and state["fields"]["nonceArgument"]=="supplied" and state["direction"]=="decrypt"
    fake=value("provider-instance",("unknown.Provider", object()),[])
    attr=ast.parse("x.encrypt",mode="eval").body
    r["09-03"]=m["provider_member"](fake,attr,runtime,{},diagnostics.skip) is None
    r["09-05"]=m["call_display"](node,"hashlib.pbkdf2_hmac",{"operation":"key-derivation"},None,"h.pbkdf2_hmac('sha256',p,s,4096)",m["SourceSites"](["h.pbkdf2_hmac('sha256',p,s,4096)"],"").coordinate)[0]=="h.pbkdf2_hmac"
    r["09-06"]=isinstance(seen[0],ast.Constant) and seen[0].value==4096 and len(seen)==4
    missing=ast.parse("h.pbkdf2_hmac('sha256',p,s,1024,iterations=2048)",mode="eval").body
    api,trace=m["classify_kdf_options"](missing,{},"PBKDF2 API",False,lambda *a,**k:None,resolve,lambda n,k:{"line":n.lineno,"kind":k})
    r["09-07"]="iterations" not in api["kdfParameters"]
    r["09-12"]=m["aes_arg"](ast.parse("f(1,a=2)",mode="eval").body,"a",0)==(None,"unknown") and m["aes_arg"](ast.parse("f(**unknown)",mode="eval").body,"a")== (None,"unknown")
    # Direct resolver seams: arithmetics, receiver authority, lazy project index budget.
    binary=ast.parse("4*8",mode="eval").body
    val=m["resolved_binary"](binary,value("integer",4,[]),value("integer",8,[]),lambda n,k:{"kind":k,"line":n.lineno})
    r["07-01"]=val["value"]==32 and val["kind"]=="integer" and val["trace"]==[{"kind":"bounded-integer","line":1}]
    return r

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--observe",type=Path)
    ap.add_argument("--baseline",type=Path)
    ap.add_argument("--candidate",type=Path,default=ROOT)
    ap.add_argument("--only")
    ap.add_argument("--output",type=Path)
    args=ap.parse_args()
    selected=args.only.split(",") if args.only else None
    if selected is not None and (len(set(selected))!=len(selected) or not set(selected)<=set(CASES)):
        ap.error("--only must name unique known cases")
    if args.observe:
        print(json.dumps(observe(args.observe,selected),separators=(",",":")));return 0
    if args.baseline is None:ap.error("--baseline is required")
    a,b=[child(root/"src/lib/python-flow.py",selected) for root in (args.baseline,args.candidate)]
    repeat=child(args.candidate/"src/lib/python-flow.py",["06-11"]) if selected is None or "06-11" in selected else None
    checks=direct(args.candidate/"src/lib/python-flow.py")
    rows=[]
    for id in CASES:
        if args.only and id not in args.only.split(","):continue
        x,y=a["observations"][id],b["observations"][id]
        equal=digest(x)==digest(y)
        facts=y["calls"]; count=len(facts)
        conditional=True
        if id=="06-10":conditional=(digest(b["observations"]["repeat"])==digest(y)==digest(a["observations"]["repeat"]))
        if id=="06-11":conditional=digest(repeat["observations"][id])==digest(y)
        if id=="06-12":conditional=digest(b["observations"]["reverse"])==digest(y)==digest(a["observations"]["reverse"])
        if id=="06-08":conditional=y["limitReached"] is True
        if id=="05-06":conditional=count==1 and facts[0]["start"]=={"line":3,"column":1}
        if id=="05-07":conditional=count==1 and facts[0]["start"]=={"line":2,"column":8}
        if id=="05-08":conditional=count==1 and facts[0]["start"]=={"line":2,"column":9}
        if id=="05-09":conditional=count==1 and facts[0]["start"]=={"line":3,"column":2}
        if id=="05-10":conditional=count==1 and facts[0]["start"]["line"]==3
        if id=="05-11":conditional=count==2 and len({(x["start"]["line"],x["start"]["column"]) for x in facts})==2
        if id=="05-12":conditional=bool(y.get("issues")) and count==1 and facts[0]["path"]=="good.py"
        if id=="07-02":conditional=count==1 and facts[0]["algorithm"]=="SHA-256" and facts[0]["start"]["line"]==2
        if id=="07-03":conditional=count==1 and facts[0]["algorithm"]=="SHA-512"
        if id in {"07-04","07-06","07-07","07-08","07-09","07-11","07-12"}:conditional=count==0
        if id=="07-05":conditional=count==1 and facts[0]["start"]["line"]==3 and facts[0]["algorithm"]=="SHA-1"
        if id=="07-10":conditional=count==1 and facts[0]["algorithm"]=="SHA-384"
        if id=="09-01":conditional={x["algorithm"] for x in facts}=={"SHA-256","HMAC-SHA256"}
        if id=="09-02":conditional=count==2 and [x["aes"]["role"] for x in facts]==["configuration","encrypt"] and facts[1]["aes"]["ivBytes"]==16
        if id=="09-03":conditional=count==0
        if id=="09-04":conditional=count==2 and facts[1]["aes"]["authentication"]=="verify-attempt" and facts[1]["aes"]["tagArgument"]=="supplied"
        if id=="09-05":conditional=count==1 and any(e["kind"]=="consumer-mac-comparison" for e in facts[0]["evidence"])
        if id=="09-06":conditional=[x["algorithm"] for x in facts]==["SHA-256","SHA-1"]
        if id=="09-07":conditional=count==1 and facts[0]["algorithm"]=="SHA-512"
        if id=="09-08":conditional=count==1 and facts[0]["kdfParameters"]["iterations"]==4096
        if id=="09-09":conditional=count==1 and facts[0]["displaySpan"]=={"start":{"line":2,"column":15},"end":{"line":2,"column":23}}
        if id=="09-10":conditional=count==1 and facts[0]["aes"]["mode"]=="unsupported" and facts[0]["aes"]["role"]=="configuration"
        if id=="09-11":conditional=count==1 and len(facts[0]["callChains"])==2
        if id=="06-06":conditional=count==1 and facts[0]["aes"]["role"]=="configuration" and "control-flow-aes-state" in y["skippedCalls"]
        if id=="06-07":conditional=count==1 and facts[0]["algorithm"]=="MD5"
        if id=="07-11":conditional=count==0 and any(issue["reason"]=="import-cycle" for issue in y.get("issues",[]))
        rows.append(dict(id=id,status="pass" if equal and conditional and checks.get(id,True) else "fail",baselineSha=digest(x),candidateSha=digest(y),equal=equal,extraAssertion=conditional,direct=checks.get(id),calls=count,limit=y["limitReached"],baselineWorker=a["sourceSha256"],candidateWorker=b["sourceSha256"],fixtureSha=digest(CASES[id]),mode="direct-internal AST; fresh CPython isolated children"))
    text="".join(json.dumps(x,sort_keys=True)+"\n" for x in rows)
    if args.output:args.output.write_text(text)
    else:print(text,end="")
    print(json.dumps({"cases":len(rows),"passed":sum(r["status"]=="pass" for r in rows),"failures":[r["id"] for r in rows if r["status"]!="pass"]}),file=sys.stderr)
    return int(any(r["status"]!="pass" for r in rows))

if __name__=="__main__":raise SystemExit(main())

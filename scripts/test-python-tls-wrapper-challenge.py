"""Independent scanner-owned AST challenge; supplied examples remain data."""
import argparse
import csv
import json
import runpy
import subprocess
import sys
import textwrap
from pathlib import Path

CANARY = "WRAPPER_REVIEW_CANARY"
R = "import requests as r\n"
S = "import ssl as tls\n"
U = repr("https://owner:"+CANARY+"@example.invalid/a?secret="+CANARY)
FACTORY = "def opts(v=True):\n    return {'verify':v}\n"
HELPER = "def fetch(url,v=True):\n    return r.get(url,verify=v)\n"

def src(code):
    return textwrap.dedent(code).strip()+"\n"

# Targets are checked, but raw parser input and source-derived data never print.
CASES = [
 ("WIP01","direct per-call disable is unchanged",R+f"r.get({U},verify=False)\n","direct-off","requests"),
 ("WIP02","positional helper parameter is applied",R+HELPER+f"fetch({U},False)\n","off","requests"),
 ("WIP03","keyword helper parameter is applied",R+HELPER+f"fetch(v=False,url={U})\n","off","requests"),
 ("WIP04","closed immutable default is applied",R+HELPER+f"fetch({U})\n","on","requests"),
 ("WIP05","fresh dict internal override wins",R+src("""
  def opts(v=False):
      return {**{'verify':True},'verify':v}
 """)+f"r.get({U},**opts())\n","off","requests"),
 ("WIP06","explicit keyword over returned dictionary wins",R+FACTORY+f"r.get({U},**{{**opts(False),'verify':True}})\n","on-only","requests"),
 ("WIP07","unknown branch cannot pick a disabling/favorable truth",R+src("""
  def opts(flag):
      if flag:
          return {'verify':False}
      return {'verify':True}
 """)+f"r.get({U},**opts(dynamic))\n","unknown","requests"),
 ("WIP08","two incompatible callers must stay isolated",R+HELPER+f"fetch({U},False)\nfetch({U},True)\n","distinct","requests"),
 ("WIP09","uncalled wrapper is not a resolved caller",R+HELPER,"unknown","requests"),
 ("WIP10","decorator can replace callable",R+"@decorator\n"+HELPER+f"fetch({U},False)\n","no-off","requests"),
 ("WIP11","duplicate positional and keyword arguments invalidate call",R+HELPER+f"fetch({U},False,v=False)\n","no-off","requests"),
 ("WIP12","unexpected helper keyword is incompatible",R+HELPER+f"fetch({U},v=False,extra=1)\n","no-off","requests"),
 ("WIP13","positional-only binding respected",R+"def fetch(url,/,*,v=True):\n    return r.get(url,verify=v)\n"+f"fetch({U},v=False)\n","off","requests"),
 ("WIP14","positional-only keyword call is invalid",R+"def fetch(url,/,*,v=True):\n    return r.get(url,verify=v)\n"+f"fetch(url={U},v=False)\n","no-off","requests"),
 ("WIP15","mutable helper default is not proof",R+"def opts(cache={'verify':False}):\n    return cache\n"+f"r.get({U},**opts())\n","not-off","requests"),
 ("WIP16","mutable default escaped and then reused remains unknown",R+f"def opts(cache={{'verify':False}}):\n    retain(cache)\n    return cache\nr.get({U},**opts())\n","not-off","requests"),
 ("WIP17","factory-created object escaped before consumer",R+FACTORY+f"o=opts(False)\nretain(o)\nr.get({U},**o)\n","not-off","requests"),
 ("WIP18","tracked returned dict write after construction",R+FACTORY+f"o=opts(False)\no['verify']=True\nr.get({U},**o)\n","on-only","requests"),
 ("WIP19","nested hidden provider does not become real Requests",R+src(f"""
  def outer(r):
      def helper():
          return r.get({U},verify=False)
      return helper()
  outer(unknown)
 """),"no-off","requests"),
 ("WIP20","rebound callable drops prior proof",R+HELPER+f"if choose:\n    fetch=unknown\nfetch({U},False)\n","no-off","requests"),
 ("WIP21","unknown short-circuit does not execute a definite mutation",R+FACTORY+f"o=opts(False)\nchoose and mutate(o)\nr.get({U},**o)\n","not-off","requests"),
 ("WIP22","mutually recursive factories terminate with no definite policy",R+src(f"""
  def a(p):
      return b(p)
  def b(p):
      return a(p)
  r.get({U},**a(False))
 """),"not-off","requests"),
 ("WIP23","loop-dependent helper return is not definite",R+src(f"""
  def make(data):
      p={{'verify':True}}
      for item in data:
          p['verify']=False
          if stop: break
      return p
  r.get({U},**make(values))
 """),"not-off","requests"),
 ("WIP24","invalid syntax returns partial with no results",R+"def opts(:\n", "limited-empty","requests"),
 ("WIP25","UTF-16 coordinates with CRLF are preserved",R+f"'🧪';r.get({U},verify=False)\n","crlf","requests"),
 ("WIP26","ssl alias helper preserves separate peer and hostname settings",S+src("""
  def configure(on=True):
      ctx=tls.create_default_context()
      c=ctx
      c.check_hostname=on
      if not on:
          c.verify_mode=tls.CERT_NONE
      return c
 """)+f"x=configure(False)\nx.wrap_socket(sock,server_hostname={U})\n","off","ssl"),
 ("WIP27","ssl factory alias context mutated after caller retains ordered override",S+src("""
  def configure():
      return tls.create_default_context()
  x=configure()
  y=x
  y.check_hostname=False
  x.verify_mode=tls.CERT_NONE
 """)+f"x.wrap_socket(sock,server_hostname={U})\n","off","ssl"),
 ("WIP28","unknown external factory is not local proof",R+f"from helper import opts\nr.get({U},**opts(False))\n","not-off","requests"),
 ("WIP29","configuration returned after map escape is not definite",R+src(f"""
  def opts(v):
      d={{'verify':v}}
      unknown_consumer(d)
      return d
  r.get({U},**opts(False))
 """),"not-off","requests"),
 ("WIP30","overwritten dictionary value despite helper default",R+FACTORY+f"f=opts\no=f(False)\no['verify']=unknown\nr.get({U},**o)\n","not-off","requests"),
 ("WIP31","runtime helper reassigned through opaque callback cannot retain options",R+FACTORY+f"publish(opts)\nopts=replacement\nr.get({U},**opts(False))\n","not-off","requests"),
 ("WIP32","known local provider modules defeat helper attribution",R+HELPER+f"fetch({U},False)\n","shadow","requests"),
 ("WIP33","closure-captured outer alias not claimed across opaque call",R+src(f"""
  def outer(v):
      v0=v
      def make():
          return {{'verify':v0}}
      hide(make)
      return make()
  r.get({U},**outer(False))
 """),"not-off","requests"),
 ("WIP35","two caller locations at one provider retain noninterchangeable configurations",R+HELPER+f"fetch({U},False)\nfetch({U},True)\n","isolated-invocations","requests"),
 ("WIP36","uncalled literal provider remains declaration-only",R+f"def f():\n    return r.get({U},verify=False)\n","uncalled-literal","requests"),
 ("WIP37","indeterminate branch within one call does not emit competing trust statuses",R+src(f"""
  def f(flag):
      o={{'verify':True}}
      if flag:
          o['verify']=False
      return r.get({U},**o)
  f(dynamic)
 """),"invocation-unknown","requests"),
 ("WIP38","top-level direct provider with factory stays original site",R+FACTORY+f"r.get({U},**opts(False))\n","direct-only-off","requests"),
 ("WIP39","CRLF with Unicode caller yields exact UTF-16 column",R+HELPER+f"'🧪';fetch({U},False)\n","utf-invocation","requests"),
 ("WIP40","returned dictionary deletion does not keep retired value",R+FACTORY+f"o=opts(False)\ndel o['verify']\nr.get({U},**o)\n","not-off","requests"),
 ("WIP41","returned options indirectly escaped in a list",R+f"def p(v):\n    o={{'verify':v}}\n    unknown([o])\n    return o\nr.get({U},**p(False))\n","not-off","requests"),
 ("WIP42","returned options indirectly escaped in a dictionary",R+f"def p(v):\n    o={{'verify':v}}\n    unknown({{'data':o}})\n    return o\nr.get({U},**p(False))\n","not-off","requests"),
 ("WIP43","key evaluation precedes value in dictionary display",R+src(f"""
  def k(o):
      o['verify']=False
      return 'a'
  def v(o):
      o['verify']=True
      return True
  def p():
      o={{'verify':True}}
      x={{k(o):v(o)}}
      return o
  r.get({U},**p())
 """),"on-only","requests"),
 ("WIP44","opaque nested provider escapes block call-specific attribution",R+f"def p():\n    unknown([r])\n    return r.get({U},verify=False)\np()\n","no-invocation-off","requests"),
 ("WIP45","assignment target key side effects are not silently discarded",R+src(f"""
  def key(o):
      o['verify']=True
      return 'a'
  def p():
      o={{'verify':False}}
      other={{}}
      other[key(o)]=1
      return o
  r.get({U},**p())
 """),"not-off","requests"),
 ("WIP46","two inner calls under one outer coordinate join policy conflict",R+HELPER+f"def outer():\n    fetch({U},False)\n    fetch({U},True)\nouter()\n","invocation-unknown","requests"),
]

def shape(value, family):
    expected="python.requests.request" if family=="requests" else "python.ssl.wrap-socket"
    rows=[]
    for row in value["observations"]:
        if row["consumer"]!=expected or row["role"]!="client":
            continue
        settings={x["name"]:x["value"] for x in row["settings"]}
        # Report consumers may optionally distinguish declaration/branch/call
        # origins. We do not infer execution just from a static caller.
        rows.append((settings.get("trust-chain"),row["line"],row["column"],row.get("confidence"),row.get("invocation")))
    return rows

def controlled(raw):
    text=json.dumps(raw,ensure_ascii=False)
    return CANARY not in text and not any(k in text for k in ["example.invalid","owner:"])

REQUIRED_POSITIVES={"WIP02","WIP03","WIP04","WIP05","WIP06","WIP13","WIP18","WIP27"}
def expected(case, raw, src_text):
    case_id,_,_,goal,family=case
    rows=shape(raw,family)
    values={r[0] for r in rows}
    if not controlled(raw):
        return False,"raw canary reached evidence"
    if goal in ("off","direct-off"):
        condition="disabled" in values
    elif goal in ("on","on-only"):
        condition="enabled" in values and (goal!="on-only" or "disabled" not in values)
    elif goal=="distinct":
        # Distinct context rows require a distinct caller/provenance or site;
        # a conservative joined unknown is also acceptable, unlike choosing one.
        distinct="enabled" in values and "disabled" in values and len({(r[1],r[2],str(r[4])) for r in rows if r[0] in ("enabled","disabled")})>=2
        condition=distinct or not values.intersection({"enabled","disabled"})
    elif goal=="unknown":
        condition=not values.intersection({"disabled","enabled"})
    elif goal in ("not-off","no-off"):
        condition="disabled" not in values
    elif goal=="limited-empty":
        condition=raw["limited"] and not rows
    elif goal=="crlf":
        line=src_text.splitlines()[1]
        n=len(line[:line.index("r.get")].encode("utf-16-le"))//2+1
        condition=any(t=="disabled" and y==2 and x==n for t,y,x,*_ in rows)
    elif goal=="isolated-invocations":
        tagged=[(trust,site,line,col) for trust,line,col,_,site in rows if site]
        condition=tagged==[("disabled",{"line":4,"column":1},3,12),("enabled",{"line":5,"column":1},3,12)]
    elif goal=="uncalled-literal":
        condition=bool(rows) and all(confidence=="conditional" and scope is None for _,_,_,confidence,scope in rows)
    elif goal=="no-invocation-off":
        condition=not any(trust=="disabled" and scope for trust,*_,scope in rows)
    elif goal=="invocation-unknown":
        condition=not values.intersection({"disabled","enabled"}) and any(scope for *_,scope in rows)
    elif goal=="direct-only-off":
        condition=bool(rows) and all(scope is None for *_,scope in rows) and "disabled" in values
    elif goal=="utf-invocation":
        line=src_text.splitlines()[3]
        col=len(line[:line.index("fetch")].encode("utf-16-le"))//2+1
        condition=any(val=="disabled" and line==3 and inv=={"line":4,"column":col} for val,line,_,_,inv in rows)
    elif goal=="shadow":
        condition=not rows
    else: raise AssertionError(goal)
    return condition,",".join(sorted(str(v) for v in values)) or ("limited" if raw["limited"] else "none")

def run(worker, ids, phase):
    analyze=runpy.run_path(str(worker))["analyze"]
    out=[]
    for case in CASES:
        case_id,description,sample,goal,family=case
        if ids and case_id not in ids: continue
        if case_id in {"WIP25","WIP39"}: sample=sample.replace("\n","\r\n")
        local=["requests/__init__.py"] if case_id=="WIP32" else []
        data=analyze(sample,local)
        success,actual=expected(case,data,sample)
        state="pass" if success else "baseline-gap" if phase=="baseline" else "fail"
        print(case_id,state,actual)
        out.append((case_id,description,actual,state,"scripts/test-python-tls-wrapper-challenge.py#" + case_id))
    return out

def batch(worker):
    inert = [{"path":"a.py","source":R+FACTORY+f"r.get({U},**opts(False))\n"},
             {"path":"b.py","source":R+f"r.get({U},**opts(False))\n"},
             {"path":"c.py","source":R+f"r.get({U},verify=True)\n"}]
    def next_rows(items):
        p=subprocess.run([sys.executable,"-I","-S","-B",str(worker),"--batch"],
            input=json.dumps({"inputs":items,"localModules":[]}),text=True,capture_output=True,timeout=10,check=True)
        result=json.loads(p.stdout)
        assert controlled(result)
        return {item["file"]: item["result"] for item in result}
    forward=next_rows(inert);reverse=next_rows(inert[::-1])
    assert forward==reverse, "input-order contamination"
    assert "disabled" not in {row[0] for row in shape(forward["b.py"],"requests")}, "cross-file binding contamination"
    assert "enabled" in {row[0] for row in shape(forward["c.py"],"requests")}, "unrelated file direct assertion changed"
    print("WIP34 pass cross-file per-file isolation and order")
    return ("WIP34","batch input reverse order and cross-file isolation","sorted-equivalent,no leak","pass","scripts/test-python-tls-wrapper-challenge.py#WIP34")

if __name__=="__main__":
    arguments=argparse.ArgumentParser()
    arguments.add_argument("worker",type=Path)
    arguments.add_argument("phase",choices=("baseline","candidate"))
    arguments.add_argument("ids",nargs="*")
    arguments.add_argument("--csv",type=Path)
    args=arguments.parse_args()
    report=run(args.worker,args.ids,args.phase)
    if not args.ids: report.append(batch(args.worker))
    if args.csv:
        with args.csv.open("w",newline="") as output:
            writer=csv.writer(output);writer.writerow(["ID","expected","actual","status","test reference"]);writer.writerows(report)
    print("cases",len(report),"passes",sum(i[3]=="pass" for i in report))
    raise SystemExit(any(row[3]=="fail" for row in report))

"""Direct JWT state ownership checks plus independent paired static flow cases.

Fixtures are inert strings parsed with ast; scanner-owned code is loaded via
explicit runpy path in fresh isolated subprocesses. No target code executes.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]

J = "import jwt as auth\n"
CALL = "auth.decode(token,key,options=opts)\n"
cases = {
    "literal":J + "opts={'verify_signature':False}\n" + CALL,
    "unique-write":J + "opts={'verify_signature':False}\nopts['verify_signature']=True\n" + CALL,
    "alias-write":J + "opts={'verify_signature':False}\nother=opts\nother['verify_signature']=True\n" + CALL,
    "unknown-expansion":J + "opts={'verify_signature':False, **opaque}\n" + CALL,
    "known-expansion":J + "opts={'verify_signature':False, **{'require':['iss']}}\n" + CALL,
    "duplicate-call-keyword":J + "opts={}\nauth.decode(token,key,options=opts,**{'options':opts})\n",
    "separate-nested-scope":J + "opts={'verify_signature':False}\ndef hidden():\n return opts\n" + CALL,
    "await-barrier":J + "async def f():\n opts={'verify_signature':False}\n await pause()\n auth.decode(token,key,options=opts)\nf()\n",
    "reflective-barrier":J + "opts={'verify_signature':False}\nlocals()\n" + CALL,
    "reassigned":J + "opts={'verify_signature':False}\nopts=replacement\n" + CALL,
    "literal-sequence":J + "algorithms=['RS256']\nopts={'verify_signature':True}\nauth.decode(token,key,algorithms=algorithms,options=opts)\n",
    "escaped-sequence":J + "algorithms=['RS256']\nescape(algorithms)\nauth.decode(token,key,algorithms=algorithms)\n",
    "caller-root":J + "def wrapper(t):\n opts={'verify_signature':False}\n return auth.decode(t,key,options=opts)\nwrapper(token)\n",
    "alternative-branch":J + "if choice:\n opts={'verify_signature':False}\nelse:\n opts={'verify_signature':True}\n" + CALL,
    "factory-receiver":J + "receiver=auth.PyJWT()\nopts={'verify_signature':False}\nreceiver.decode(token,key,options=opts)\n",
    "negative-provider":"import unrelated as auth\nopts={'verify_signature':False}\n" + CALL,
    "opaque-target":J + "opts={'verify_signature':False}\narr[mutate(opts)]=0\n" + CALL,
    "crlf-bom": ("\ufeff"+J+"opts={'verify_signature':False}\n"+CALL).replace("\n","\r\n"),
    "unicode-geometry":J+"description='🌊'; opts={'verify_signature':False}\n"+CALL,
}

def open_scanner(path):
    return runpy.run_path(str(path.resolve()))


def observation(path):
    scanner = open_scanner(path)
    analyze, project = scanner["analyze_flow"], scanner["ProjectFlow"]
    result = {}
    for key, source in cases.items():
        parse_arg = source.encode("utf-8") if source.startswith("\ufeff") else source
        result[key] = analyze(ast.parse(parse_arg), source, "sample.py")
    sources = {"app.py": "import helper\nhelper.operation()\n",
               "helper.py": J + "def operation():\n opts={'verify_signature':False}\n auth.decode(token,key,options=opts)\n"}
    result["project-call"] = project(sources).analyze()
    result["project-reverse"] = project(dict(reversed(list(sources.items())))).analyze()
    second = J + "opts={'verify_signature':True}\n" + CALL
    result["repeat-first"] = analyze(ast.parse(second), second, "sample.py")
    result["repeat-last"] = analyze(ast.parse(cases["literal"]), cases["literal"], "sample.py")
    return {"sourceSha256":hashlib.sha256(path.read_bytes()).hexdigest(),"cases":result}


def sha(value):
    return hashlib.sha256(json.dumps(value,ensure_ascii=True,separators=(",",":")).encode()).hexdigest()


def run_obs(path):
    command = [sys.executable, "-I", "-B", str(HERE), "--observe", str(path)]
    process = subprocess.run(command,timeout=35,capture_output=True,check=True)
    if len(process.stdout)>8*1024**2:
        raise ValueError("synthetic result too large")
    data=json.loads(process.stdout)
    if data["sourceSha256"] != hashlib.sha256(path.read_bytes()).hexdigest():
        raise ValueError("wrong scanner bytes")
    return data


def direct(path):
    scanner=open_scanner(path)
    State, Mapping, UNKNOWN = [scanner[n] for n in ("JWTLexicalState","JWTMapping","JWT_UNKNOWN")]
    tree=ast.parse("algs=['RS256']\nmarker=0\nprovider.decode(token,key,algorithms=algs)\n")
    parents={child:parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    declarations={"algs":tree.body[0]}
    reads,writes={"algs":1},{"algs":1}
    runtime={"limitReached":False}
    def create():
        return State(runtime,parents,declarations,reads,writes)
    outcomes={}
    def check(name, cond):
        outcomes[name] = bool(cond)

    a,b=create(),create()
    env={}
    frame=a.enter_frame(env)
    check("frame-borrows-exact-environment", frame[0] is env and a.frames[-1] is frame)
    check("module-owners-isolated", not b.frames and b.frames is not a.frames and b.lexical_hazards is not a.lexical_hazards)
    mapping=a.literal(ast.parse("{'verify_signature': False}", mode="eval").body, {})
    bindings={"old":mapping}
    check("mapping-value-identity",a.literal(ast.Name(id="old"),bindings) is mapping)
    a.poison((mapping,))
    check("alias-taint-shared", mapping.tainted and bindings["old"].tainted)
    node=tree.body[2].value
    frame[1]["known"]=mapping
    frame[2][0]=node
    check("allowed-node-and-env-identity",a.call_state(node,env) is frame[1] and a.call_state(node,dict(env))=={} and a.call_state(tree.body[0],env)=={})
    inner=a.enter_frame({})
    check("nested-frame-does-not-inherit",not a.call_state(node,env) and inner[1] is not frame[1])
    a.leave_frame()
    check("outer-frame-restored",a.call_state(node,env) is frame[1])
    a.leave_frame()
    check("cleanup-leaves-no-frame",not a.frames and not a.call_state(node,env))
    seq=node.keywords[0].value
    check("single-read-sequence-authority", a.named_sequence(seq) is declarations["algs"].value)
    check("lexical-index-not-mutated",a.parents is parents and a.dictionary_assignments is declarations and a.reads is reads and a.integer_writes is writes and reads=={"algs":1} and writes=={"algs":1})
    work=[0]
    before=a.steps
    check("local-work-bound-before-shared-tick",a.literal(ast.Constant(1),{},work=work) is UNKNOWN and work==[-1] and a.steps==before)
    a.steps=20000
    check("dedicated-budget-shared-limit",not a.tick() and a.steps==20001 and runtime["limitReached"] is True and b.steps==0)
    # Prepare's callback is explicit and is invoked exactly once for an admitted
    # statement root; no target lookup or API call occurs.
    b_runtime={"limitReached":False}
    b=State(b_runtime,parents,declarations,reads,writes)
    guard_env={}
    frame=b.enter_frame(guard_env)
    frame[1]["opts"]=Mapping({})
    called=[]
    def resolver(expr, current):
        called.append((expr,current))
        return {"kind":"symbol","value":"jwt.decode"}
    statement=ast.parse("provider.decode(token,key,options=opts)").body[0]
    b.prepare(statement,guard_env,frame[1],frame[2],resolver)
    check("explicit-resolver-order",len(called)==1 and called[0][0] is statement.value.func and called[0][1] is guard_env and frame[2][0] is statement.value)
    check("prepared-option-map-not-tainted",not frame[1]["opts"].tainted)
    ref=frame[1]["opts"]
    b.prepare(ast.parse("locals()").body[0],guard_env,frame[1],frame[2],resolver)
    check("reflective-clear-before-resolve",not frame[1] and frame[2][0] is None and len(called)==1 and not ref.tainted)
    b.leave_frame()
    return outcomes


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path)
    p.add_argument("--candidate-file",type=Path,default=ROOT/"src/lib/python-flow.py")
    p.add_argument("--observe",type=Path)
    p.add_argument("--direct-only",action="store_true")
    args=p.parse_args()
    if args.observe:
        print(json.dumps(observation(args.observe),ensure_ascii=True,separators=(",",":")))
        return
    d=direct(args.candidate_file)
    statuses=dict(d)
    for case,ok in d.items():
        print(json.dumps({"case":"direct-"+case,"state":"pass" if ok else "fail"}))
    if not args.direct_only:
        if not args.baseline:
            p.error("--baseline required for differential run")
        base=run_obs(args.baseline/"src/lib/python-flow.py")
        cand=run_obs(args.candidate_file)
        identical=set(base["cases"])==set(cand["cases"])
        for case,result in base["cases"].items():
            # JSON hashes preserve insertion/order and missing-vs-null etc.
            left,right=sha(result),sha(cand["cases"].get(case))
            status=identical and left==right
            statuses["paired-"+case]=status
            print(json.dumps({"case":"paired-"+case,"state":"pass" if status else "fail",
                              "baselineSha256":left,"candidateSha256":right,
                              "observations":len(result["calls"]),"limitReached":result["limitReached"]}))
        statuses["paired-repeat"]=base["cases"]["literal"]==base["cases"]["repeat-last"] and cand["cases"]["literal"]==cand["cases"]["repeat-last"]
        print(json.dumps({"case":"paired-repeat","state":"pass" if statuses["paired-repeat"] else "fail"}))
    raise SystemExit(0 if all(statuses.values()) else 1)


if __name__ == "__main__":
    main()

"""Independent architecture assertions on baseline and candidate scanner files.

The static inventory is AST/symtable-only; native checks load scanner-owned
files by explicit path in isolated processes. Synthetic inputs remain data.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
WORKER = "src/lib/python-flow.py"
TS = "src/lib/python-source-context.ts"
DOC = "docs/PYTHON_FLOW_OWNERSHIP.md"
BASE_SHA = "7b5cc4018c829770c136ddf8248ca8adb6295c6d2b43e4180bbe0949bc17b083"
FNS=(ast.FunctionDef,ast.AsyncFunctionDef)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load_scanner(root):
    path = root / WORKER
    return runpy.run_path(str(path.resolve()))


def bootstrap(root):
    source=(root/TS).read_text()
    match = re.search(r"const BOOTSTRAP = ('(?:[^'\\]|\\.)*');",source)
    if not match:
        raise ValueError("missing scanner-owned bootstrap")
    return ast.literal_eval(match.group(1))


def flow_worker(base, cand):
    # Reproduce the production project route's actual trusted program and
    # bootstrap with explicit relocated scanner bytes, bounded child lifetime.
    # Deliberately adverse cwd has invalid Python files for names the worker
    # must resolve via isolated stdlib import; they are never executed.
    src = {"app.py": "from helper import make\nmake(token,key)\n",
           "helper.py": "import jwt\ndef make(t,k):\n options={'verify_signature':False}\n return jwt.decode(t,k,options=options)\n"}
    tail='\nimport json, sys\nprint(json.dumps(ProjectFlow(json.load(sys.stdin)).analyze()))'
    out=[]
    with tempfile.TemporaryDirectory(prefix="python-flow-relocated-") as td:
        temp=Path(td)
        adverse=temp/"untrusted-target"
        adverse.mkdir()
        for name in ("ast.py","re.py","json.py","python-flow.py"):
            (adverse/name).write_text("NOT VALID PYTHON !!!\n")
        for root in (base,cand):
            program=(root/WORKER).read_bytes()
            directory=temp/("scanner-"+digest(program)[:16])
            directory.mkdir(exist_ok=True)
            path=directory/"python-flow.py"
            if path.exists():
                assert path.read_bytes()==program
            else:
                path.write_bytes(program)
            payload=json.dumps({"program":path.read_text()+tail,"request":src}).encode()
            row=subprocess.run([sys.executable,"-I","-S","-B","-c",bootstrap(root)],input=payload,
                               cwd=adverse,timeout=20,capture_output=True)
            if row.returncode!=0 or len(row.stdout)>2*1024*1024 or row.stderr:
                raise RuntimeError("isolated relocated worker failed")
            if path.read_bytes()!=program:
                raise ValueError("relocated scanner changed")
            result=json.loads(row.stdout)
            if result.get("limitReached") or result.get("modules")!=2 or not result.get("calls"):
                raise ValueError("worker did not analyze expected inert project")
            out.append((digest(program),digest(row.stdout),result))
    return out


def missing_backlog(root):
    scanner=load_scanner(root)["analyze_flow"]
    pairs=[]
    for sample in ('import hmac\nhmac.digest(key,msg,"sha384")\n',
                  'import hashlib\nhashlib.new(algorithm,data)\n'):
        result=scanner(ast.parse(sample),sample,"sample.py")
        pairs.append([len(result["calls"]),result["unresolvedCalls"],result["limitReached"]])
    return pairs


def final_extension(root):
    scan=load_scanner(root)
    state=scan["JWTLexicalState"]({"limitReached":False},{},{},{},{})
    function=scan["jwt_configuration"]
    def cfg(expr):
        return function(ast.parse(expr).body[0].value,False,lambda n:state.literal(n,{}))
    good=cfg("provider.decode(t,k,options={'verify_signature': False, 'verify_signature': True})")
    opaque=cfg("provider.decode(t,k,options={'verify_signature': False, **opaque})")
    return [good["verifySignature"],opaque["verifySignature"],
            "signature-verification-disabled" in good["warnings"],
            "signature-verification-disabled" in opaque["warnings"]]


def own_function(root):
    tree=ast.parse((root/WORKER).read_bytes())
    return tree,next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="analyze_flow")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",type=Path, required=True)
    p.add_argument("--candidate",type=Path, default=ROOT)
    p.add_argument("--kit",type=Path,required=True,help="original handoff's tools/refactor.py")
    p.add_argument("--inventory-output",type=Path)
    p.add_argument("--only",action="append",default=[])
    args=p.parse_args()
    base,cand=args.baseline.resolve(),args.candidate.resolve()
    inventory=runpy.run_path(str(cand/"scripts/python-flow-architecture.py"))
    before=inventory["inspect_source"](base/WORKER)
    after=inventory["inspect_source"](cand/WORKER)
    comparison=inventory["comparison"](before,after)
    if args.inventory_output:
        with args.inventory_output.open("x",encoding="utf-8") as out:
            json.dump({"comparison":comparison,"base":before,"candidate":after},out,ensure_ascii=True,sort_keys=True,separators=(",",":"))
            out.write("\n")
    b,c=before["summary"],after["summary"]
    fn=before["functions"]
    btree,bfn=own_function(base)
    ctree,cfn=own_function(cand)
    bdocs=(cand/DOC).read_text()
    statuses={}
    def check(case,observed,expected,ok=None,mode="static",first=None):
        if args.only and case not in args.only:
            return
        ok=(observed==expected) if ok is None else bool(ok)
        statuses[case]=ok
        print(json.dumps({"case":case,"state":"pass" if ok else "fail","first":first if first is not None else observed,
                          "expected":expected,"observed":observed,"mode":mode},
                         ensure_ascii=True,sort_keys=True))
    check("02-01", [before["sha256"],b["nestedDefinitions"]], [BASE_SHA,132])
    check("02-02",[b["analyzerStart"],b["analyzerEnd"],b["analyzerSpan"],
                   b["nestedDecisionSites"],b["maxNestedFunctionOwnControlNesting"]],
          [298,5059,4762,2678,16])
    cells=fn["analyze_flow"]["cells"]
    resolve=fn["analyze_flow.resolve"]
    # CPython 3.12+ inlines comprehensions. Cross-check the AST inventory
    # against the compiled (never executed) exact pinned baseline.
    code=compile((base/WORKER).read_bytes(),str(WORKER),"exec")
    owner,=[c for c in code.co_consts if getattr(c,"co_name",None)=="analyze_flow"]
    assert set(cells)==set(owner.co_cellvars)
    check("02-03",[len(cells),b["freeSymbolOccurrences"],len(resolve["free"]),
                   "cross_module_escaped_names" in resolve["directFreeReads"]],
          [190 if sys.version_info < (3,12) else 188,757,27,True])
    nonlocal_writes={k.split(".")[-1]:v["nonlocals"] for k,v in fn.items() if v["nonlocals"]}
    check("02-04",nonlocal_writes,{"resolve":["cross_module_escaped_names"],"jwt_tick":["jwt_steps"],
          "aes_order_finish":["aes_order_steps"],"digest_dictionary_allowed":["digest_name_index"],
          "exception_plan":["exception_shadowed"],"effects":["budget"]})
    defaults=[x for k,v in fn.items() if k=="analyze_flow" or k.startswith("analyze_flow.") for x in v["defaultReads"]]
    check("02-05",[len(defaults),sum(bool(x[1]) for x in defaults)],[51,0])
    aliases={left for left,right,line in fn["analyze_flow"]["aliasWitnesses"] if right=="runtime"}
    required_aliases={"calls","unresolved","classes","stack","skipped","aes_states","aes_lengths","aes_branches",
                      "iterator_facts","dictionary_values","dictionary_dependencies","invalid_dictionaries","unsafe_factories","dictionary_factories"}
    check("02-06",[len(aliases),len(b["capturedMutationSymbols"]),b["capturedMutationWitnessCount"]],
          [len(required_aliases),55,177],aliases==required_aliases and len(b["capturedMutationSymbols"])==55 and b["capturedMutationWitnessCount"]==177)
    scc=[{k.split(".")[-1] for k in group} for group in before["recursiveComponents"]]
    check("02-07",sorted(map(len,scc)),[1,1,1,1,1,1,1,1,1,1,2,6,14],
          any({"invoke","run_block","block","expression"}<=group and len(group)==14 for group in scc)
          and any({"resolve","member","safe_kdf_name"}<=group and len(group)==6 for group in scc)
          and {"returned_closure_authority","returned_closure_consumer"} in scc)
    cleanup={k:v["finallyPaths"] for k,v in fn.items() if v["finallyPaths"]}
    check("02-08",{"count":sum(map(len,cleanup.values())),"functions":sorted(cleanup)},
          "eight cleanup-bearing functions, nine finally paths including invocation, block, project load",
          len(cleanup)==8 and sum(map(len,cleanup.values()))==9 and all(k in cleanup for k in
          ("analyze_flow.invoke","analyze_flow.block","ProjectFlow.load","analyze_flow.construct","analyze_flow.safe_kdf_factory")))
    # Verify lifetime surfaces by AST, leaving detailed exact source context
    # in the scanner and ownership doc, not in returned evidence.
    source=(base/WORKER).read_text()
    budget_tokens=["steps=0","invocations=0","runtime[\"steps\"] += 1",
                   'runtime["steps"] > 20000','len(stack) >= 4 or runtime["invocations"] >= 128',
                   "jwt_steps = 0","jwt_steps += 1","jwt_steps <= 20000",
                   "aes_order_steps = 0","aes_order_steps += 1","aes_order_steps > 4096"]
    check("02-09",sum(t in source for t in budget_tokens),len(budget_tokens))
    collector=fn["flow_result"]
    check("02-10",[collector["parent"],len(collector["arguments"]),
                    any(tuple(row[:2])==("calls","append") for row in fn["analyze_flow.inspect_call"]["mutationWitnesses"]),
                    'flow_result(self.runtime)' in source,
                    '"unresolvedCalls": len(runtime["unresolved"])' in source],
          ["",1,True,True,True])
    if not args.only or "02-11" in args.only:
        original=load_scanner(base)["ProjectFlow"]
        one,two=original({"a.py":""}),original({"a.py":""})
        # Scope maps belong to individual project instances; a module load
        # acquires project callbacks without sharing state between projects.
        one.load("a.py");two.load("a.py")
        independent=[one.runtime is not two.runtime,one.states is not two.states,
                     one.states["a.py"]["invoke"] is not two.states["a.py"]["invoke"],
                     one.index is not two.index,not one.loading and not two.loading]
        check("02-11",independent,[True]*5,mode="native")
    check("02-12",sum(k in bdocs for k in ("Ownership diagram","borrowed runtime aliases","shared steps",
          "JWT lexical state","branch: fork shallow","flow_result: collapse","State inventory")),7,mode="review")
    n_count=sum(isinstance(n,FNS) and n is not cfn for n in ast.walk(cfn))
    span=cfn.end_lineno-cfn.lineno+1
    check("21-01",{"nested":c["nestedDefinitions"],"reductionPercent":round(100*(132-n_count)/132,3)},
          "independent AST count; target reduction >=25%",c["nestedDefinitions"]==n_count and n_count<132,
          mode="measurement",first={"nested":132})
    check("21-02",{"span":c["analyzerSpan"],"reductionPercent":round(100*(4762-span)/4762,3)},
          "independent inclusive span; target reduction >=25%",span==c["analyzerSpan"] and span<4762,
          mode="measurement",first={"span":4762})
    largest=max((v["span"],k) for k,v in after["functions"].items() if k!="analyze_flow")
    check("21-03",{"largest":largest[1],"span":largest[0],"largestOverall":c["largestFunctions"][0]},
          "largest non-orchestration callable independently sorted",
          all(v["span"]<=largest[0] for k,v in after["functions"].items() if k!="analyze_flow"),
          mode="measurement",first={"largest":b["largestFunctions"][1]})
    widest=comparison["widestNewInterfaces"]
    check("21-04",widest,"all five widest added qualified interfaces",len(widest)==5 and
         [item[1] for item in widest]==sorted([len(v["arguments"]) for k,v in after["functions"].items() if k not in fn],reverse=True)[:5],
         mode="measurement")
    if not args.only or "21-05" in args.only:
        direct=subprocess.run([sys.executable,"-I","-B",str(cand/"scripts/test-python-jwt-state.py"),"--direct-only"],
                              capture_output=True,timeout=30)
        rows=[json.loads(line) for line in direct.stdout.splitlines()] if direct.returncode==0 else []
        check("21-05",{"exit":direct.returncode,"distinctChecks":len({v["case"] for v in rows})},
              {"exit":0,"distinctChecks":15},
              direct.returncode==0 and len(rows)==15 and len({v["case"] for v in rows})==15 and all(v["state"]=="pass" for v in rows),mode="native")
    class_tick=after["functions"].get("JWTLexicalState.tick",{})
    check("21-06",{"closureCells":c["closureCellCount"],"freeSymbols":c["freeSymbolOccurrences"],
                   "capturedMutationWitnesses":c["capturedMutationWitnessCount"],
                   "jwtStateOwnerWrites":class_tick.get("mutationWitnesses",[])},
          "JWT counter moves to explicit owner; mutation graph retains shared runtime bit",
          "jwt_steps" not in c["capturedMutationSymbols"] and
          {v[0] for v in class_tick.get("mutationWitnesses",[])} >= {"self.steps","self.runtime"},
          mode="measurement",first={"closureCells":b["closureCellCount"],"freeSymbols":b["freeSymbolOccurrences"],
          "capturedMutationWitnesses":b["capturedMutationWitnessCount"]})
    if not args.only or "21-07" in args.only:
        kit=runpy.run_path(str(args.kit.resolve()))
        scanned=kit["collect"](cand)
        paths=[WORKER,DOC,"scripts/python-flow-architecture.py","scripts/test-python-flow-architecture.py","scripts/test-python-jwt-state.py","scripts/test-python-flow-seam-order.py"]
        check("21-07",sum(n in scanned and digest(scanned[n])==digest((cand/n).read_bytes()) for n in paths),
              len(paths),mode="static")
    if not args.only or "21-08" in args.only:
        receipt=flow_worker(base,cand)
        check("21-08",{"baselineProgramSha256":receipt[0][0],"candidateProgramSha256":receipt[1][0],
                       "rawWorkerHashes":[v[1] for v in receipt],"modules":[v[2]["modules"] for v in receipt]},
             "relocated isolated project bootstrap exact native result; two modules",
             receipt[0][0]==before["sha256"] and receipt[1][0]==after["sha256"] and receipt[0][1]==receipt[1][1]
             and receipt[0][2]==receipt[1][2],mode="native")
    import_signature=lambda tr: [ast.dump(n) for n in ast.walk(tr) if isinstance(n,(ast.Import,ast.ImportFrom))]
    analysis_definitions=[n for n in ast.walk(ctree) if isinstance(n,FNS) and n.name=="analyze_flow"]
    dynamic_code=[n.func.id for n in ast.walk(ctree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ("exec","eval","compile","__import__")]
    check("21-09",{"definitions":len(analysis_definitions),"sameImports":import_signature(btree)==import_signature(ctree),
                   "dynamicCode":dynamic_code},
          {"definitions":1,"sameImports":True,"dynamicCode":[]},mode="static")
    if not args.only or "21-10" in args.only:
        old,new=missing_backlog(base),missing_backlog(cand)
        check("21-10",new,[[0,1,False],[0,1,False]],old==new==[[0,1,False],[0,1,False]],mode="native",first=old)
    if not args.only or "21-11" in args.only:
        result=final_extension(cand)
        check("21-11",result,["enabled","unknown",False,False],result==["enabled","unknown",False,False]
              and "How to extend safely" in bdocs,mode="native")
    check("21-12",sum(k in bdocs for k in ("Suggested next reversible sequence","one at a time",
                                           "after every tranche","separate reviewed changes","Human review")),5,mode="review")
    if len(statuses)!=(len(set(args.only)) if args.only else 24):
        p.error("unexpected assertion count")
    raise SystemExit(0 if all(statuses.values()) else 1)


if __name__=="__main__":
    main()

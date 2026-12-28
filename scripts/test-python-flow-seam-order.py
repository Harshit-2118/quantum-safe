"""Targeted state/ordering controls for extracted scanner seams, no target execution."""
import ast
import json
from pathlib import Path
import runpy
import sys

ROOT=Path(__file__).resolve().parents[1]
m=runpy.run_path(str(ROOT/"src/lib/python-flow.py"))
results={}
def check(name, ok):
    results[name]=bool(ok)
    print(json.dumps({"case":name,"state":"pass" if ok else "fail"}))

# A partial lexical index must invalidate an already-seen escape of the
# current binding but must not publish an incomplete cache.
tree=ast.parse("f()\nescape(f)\nx = 1\n")
parents={child:parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
target=tree.body[0].value.func
escape=tree.body[1].value.args[0]
nodes=list(ast.walk(tree))
escape_at=nodes.index(escape)+1
assert escape_at<len(nodes)
factory=("other.py",1)
binding={"kind":"function","value":factory}
runtime={"steps":20000-escape_at,"limitReached":False}
unsafe=set()
owner=m["ImportedFunctionEscapes"](tree,parents,runtime,unsafe)
ok=owner.charge_lookup(target,binding)
check("escape-budget-keeps-observed-invalidation",not ok and owner.escaped_names is None and unsafe=={factory} and runtime["steps"]==20001 and runtime["limitReached"])
# A subsequent exhausted call may not silently reuse a partial index.
other=("other.py",2)
ok=owner.charge_lookup(target,{"kind":"function","value":other})
check("escape-budget-does-not-publish-cache",not ok and owner.escaped_names is None and unsafe=={factory} and runtime["steps"]==20002)
fresh_runtime={"steps":0,"limitReached":False}
fresh=m["ImportedFunctionEscapes"](tree,parents,fresh_runtime,set())
a=fresh.charge_lookup(target,binding)
steps=fresh_runtime["steps"]
b=fresh.charge_lookup(target,{"kind":"function","value":other})
check("escape-rebinding-charged-once",a and b and steps==len(nodes)==fresh_runtime["steps"] and fresh.unsafe_factories=={factory,other})
check("escape-owner-no-copied-maps",owner.runtime is runtime and owner.parents is parents and owner.unsafe_factories is unsafe and fresh.escaped_names is not owner.escaped_names)

# AesOrder must issue its one-time budget diagnostic after the 4,096th
# step, preserve unknown order, and keep the actual caller-owned result row.
source="out = receiver.decrypt(blob)\nconsume(out)\n"
aes_ast=ast.parse(source)
pmap={child:parent for parent in ast.walk(aes_ast) for child in ast.iter_child_nodes(parent)}
sites=m["SourceSites"](source.splitlines(),"sample.py")
reasons=[]
order=m["AesOrder"](pmap,sites,reasons.append)
order.steps=4096
receiver=object()
state={"mode":"GCM","direction":"decrypt","stage":"py"}

def aes_frame(owner):
    frame=owner.enter()
    frame["current"]=aes_ast.body[0]
    frame["statements"].append(aes_ast.body[0])
    row={"aes":{},"evidence":[{"line":1,"kind":"call"}]}
    owner.aes_order_record(aes_ast.body[0].value,state,"decrypt","decrypt",receiver,"unknown",row)
    frame["statements"].append(aes_ast.body[1])
    linked=frame["outputs"][0][4] is row
    owner.leave()
    owner.aes_order_finish(frame)
    return row,linked
row,linked=aes_frame(order)
check("aes-order-4097-first-reason",linked and order.steps==4097 and reasons==["aes-order-budget"] and row["aes"]["authenticationOrder"]=="unknown")
again,_=aes_frame(order)
check("aes-order-4098-no-repeat",order.steps==4098 and reasons==["aes-order-budget"] and again["aes"]["authenticationOrder"]=="unknown" and not order.frames)
fresh_order=m["AesOrder"](pmap,sites,reasons.append)
fresh_order.steps=4095
good,_=aes_frame(fresh_order)
check("aes-order-budget-last-allowed-step",fresh_order.steps==4096 and good["aes"]["authenticationOrder"]=="before-check" and good["evidence"][-1]["kind"]=="aes-output-use")

# Nested frame cleanup and exception propagation keep caller markers intact.
pops=[]
class Tracking(list):
    def __init__(self,name):super().__init__([name+"-outer"]);self.name=name
    def pop(self):pops.append(self.name);return super().pop()
stacks=[Tracking(k) for k in ("stack","kdf","trace","method")]
for stack in stacks:stack.append(stack.name+"-inner")
class Expected(Exception): pass
def stop(statements,env,conditional):raise Expected()
try:
    m["InvocationFrame"](*stacks).analyze(stop,[],{})
except Expected:
    check("invocation-exception-pops-exact-order",pops==["stack","kdf","trace","method"] and all(len(s)==1 and s[0]==s.name+"-outer" for s in stacks))
else:
    check("invocation-exception-pops-exact-order",False)

# KDF callback order includes resolution of missing output size. No callback
# sees a copied env, nor is expansion skipped when conflicting keywords exist.
node=ast.parse("provider.pbkdf2_hmac('sha256',pw,b'salt',4096)").body[0].value
env={}
called=[]
def resolve(expr,current):
    assert current is env
    called.append(expr)
    if isinstance(expr,ast.Constant):
        value=expr.value
        if isinstance(value,bytes):return m["value"]("byte-literal",value.hex(),[])
        if type(value) is int:return m["value"]("integer",value,[])
        if isinstance(value,str):return m["value"]("literal",value,[])
def evidence(expr,kind):return {"line":expr.lineno,"kind":kind}
api,trace=m["classify_kdf_options"](node,env,"PBKDF2 API",False,lambda *a,**kw:None,resolve,evidence)
check("kdf-missing-and-explicit-resolver-order",called==[node.args[3],None,node.args[0],node.args[2]] and
      api["kdfParameters"]=={"iterations":4096,"digest":"sha256","saltLiteral":True,"saltBytes":4} and trace==[])
node2=ast.parse("provider.pbkdf2_hmac('sha256',pw,b'salt',4096,iterations=5,**opts)").body[0].value
calls=[]
def expand(expr,owner,current,dependencies):
    calls.append((expr,owner,current,dependencies))
    # Returning iterations from **opts duplicates the explicit keyword.
    return {"iterations":(node2.keywords[0].value,m["value"]("integer",5,[]))}
def forbidden(*a):
    raise RuntimeError("duplicate grammar must refuse before parameter resolution")
api,trace=m["classify_kdf_options"](node2,env,"PBKDF2 API",False,expand,forbidden,evidence)
check("kdf-expansion-before-duplicate-refusal",len(calls)==1 and calls[0][0] is node2.keywords[1].value and calls[0][1] is node2 and calls[0][2] is env and
      api["kdfParameters"]=={} and trace==[{"line":1,"kind":"kdf-options-dictionary"}])

raise SystemExit(0 if all(results.values()) else 1)

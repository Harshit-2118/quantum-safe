"""Independent inert development controls; scanner subprocess only, never fixture execution."""
import json
import subprocess
import sys
from pathlib import Path

WORKER = Path(__file__).resolve().parents[1] / "src/lib/python-pq-inventory.py"
K = "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\n"
S = "from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PrivateKey as S\n"
E = "import qs_pq_experimental as E\n"
cases = []
def add(name, source, expected=(), status=None, forbidden=(), paths=None):
    cases.append((name, source, set(expected), status, set(forbidden), paths))

def op(operation, parameter, provider="python-cryptography"):
    return provider, operation, parameter

G=op("key-generation","ML-KEM-768")
CA=op("encapsulation","ML-KEM-768")
DA=op("decapsulation","ML-KEM-768")
SG=op("key-generation","ML-DSA-44")
SIGN=op("sign","ML-DSA-44")
VERIFY=op("verify","ML-DSA-44")
EXP=op("encapsulation","ML-KEM-768","experimental")
add("exact-generation", K+"k=K.generate()", [G], "bounded")
add("receiver-public", K+"p=K.generate().public_key()\np.encapsulate()", [G,CA], "bounded")
add("receiver-private", K+"k=K.generate()\nk.decapsulate(ciphertext)", [G,DA], "bounded")
add("wrong-family", K+"k=K.generate()\nk.sign(data)", [G], "partial")
add("wrong-role", K+"k=K.generate()\nk.encapsulate()", [G], "partial")
add("bad-call-shape", S+"k=S.generate()\nk.sign()", [SG], "partial")
add("signature-flow", S+"k=S.generate()\nk.sign(data)\nk.public_key().verify(sig,data)", [SG,SIGN,VERIFY], "bounded")
add("key-import", K+"k=K.from_seed_bytes(seed)\nk.private_bytes_raw()", [op("key-import","ML-KEM-768"),op("key-export","ML-KEM-768")],"bounded")
add("private-export-shape", K+"k=K.generate()\nk.private_bytes()", [G], "partial")
add("public-import", "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PublicKey as P\nP.from_public_bytes(blob).encapsulate()", [op("key-import","ML-KEM-1024"),op("encapsulation","ML-KEM-1024")],"bounded")
add("public-reference", "from cryptography.hazmat.primitives.asymmetric import mlkem\nx=mlkem.MLKEM768PrivateKey", [], "bounded")
add("module-alias", "import cryptography.hazmat.primitives.asymmetric.mlkem as m\nm.MLKEM768PrivateKey.generate()", [G], "bounded")
add("module-qualified", "import cryptography.hazmat.primitives.asymmetric.mlkem\ncryptography.hazmat.primitives.asymmetric.mlkem.MLKEM768PrivateKey.generate()", [G], "bounded")
add("alias-method",K+"factory=K.generate\nfactory()",[G],"bounded")
add("reassignment",K+"K=unrelated\nK.generate()",[],"bounded")
add("unrelated-method","object.generate()\nobject.sign(data)",[],"bounded")
add("function-declaration-only",K+"def f(): return K.generate()",[],"bounded")
add("called-local",K+"def f(): return K.generate()\nf().public_key().encapsulate()",[G,CA],"bounded")
add("shadow-parameter",K+"def f(K): K.generate()\nf(unrelated)",[],"bounded")
add("shadow-lexical",K+"def f():\n K.generate()\n K=other\nf()",[],"bounded")
add("inside-function-import","def f():\n "+K+" return K.generate()\nf()",[G],"bounded")
add("returned-alias",K+"def f(x=K): return x\nf().generate()",[G],"bounded")
add("decorator", K+"@decorator\ndef f(): return K.generate()\nf()", [], "partial")
add("inherited",K+"class X(K): pass\nX.generate()",[],"partial")
add("wildcard",K+"from other import *\nK.generate()",[],"partial")
add("dynamic-lookup",K+"getattr(K, 'generate')()",[],"partial")
add("branch-same",K+"if predicate:\n a=K\nelse:\n a=K\na.generate()",[G],"bounded")
add("branch-conflicting",K+"if predicate:\n a=K\nelse:\n a=unknown\na.generate()",[],"partial")
add("loop",K+"for x in unknown: K=x\nK.generate()",[],"partial")
add("literal-config",E+"a=E.kem('ML-KEM-768')\na.encapsulate()",[EXP],"bounded")
add("options-config",E+"opts={'algorithm':'ML-KEM-768'}\na=E.kem(options=opts)\na.encapsulate()",[EXP],"bounded")
add("option-mutation",E+"opts={'algorithm':'ML-KEM-768'}\nalias=opts\nalias['algorithm']='ML-KEM-1024'\nE.kem(options=opts).encapsulate()",[],"partial")
add("option-spread",E+"E.kem(options={'algorithm':'ML-KEM-768',**opaque}).encapsulate()",[],"partial")
add("list-fallback",E+"E.kem(['ML-KEM-768','ML-KEM-1024']).encapsulate()",[],"partial")
add("wrong-experimental-family",E+"E.kem('ML-DSA-44').encapsulate()",[],"partial")
add("wrong-experimental-operation",E+"E.kem('ML-KEM-768').sign(data)",[],"partial")
add("unknown-alg-canary",E+"E.kem('PRIVATE_SOURCE_CANARY').encapsulate()",[],"partial")
add("unsupported-provider","import oqs as Q\nQ.KeyEncapsulation(unknown)",[],"partial")
add("cross-module",["from z import f\nf().public_key().encapsulate()",K+"def f(): return K.generate()"],[G,CA],"bounded",paths=["a.py","z.py"])
add("cross-constant",["from z import PARAM\n"+E+"E.kem(PARAM).encapsulate()","PARAM='ML-KEM-768'"],[EXP],"bounded",paths=["a.py","z.py"])
add("regular-package",["from p.helper import f\nf().public_key().encapsulate()","",K+"def f(): return K.generate()"],[G,CA],"bounded",paths=["a.py","p/__init__.py","p/helper.py"])
add("namespace-denied",["from p.helper import f\nf().public_key().encapsulate()",K+"def f(): return K.generate()"],[],"partial",paths=["a.py","p/helper.py"])
add("local-provider-shadow",[K+"K.generate()",""],[],"partial",paths=["a.py","cryptography.py"])
add("cycle",["from b import f\nf()","from a import x\ndef f(): return x()"],[],"partial",paths=["a.py","b.py"])
add("depth",["from b import f\nf()","from c import f","from d import f","from e import f","from g import f","from h import f",K+"def f(): return K.generate()"],[],"partial",paths=["a.py","b.py","c.py","d.py","e.py","g.py","h.py"])
add("mixed-caller",S+"def f(x): x.sign(data)\na=S.generate()\nf(a)\nf(other)",[SG],"partial")
add("conflicting-callers",S+"from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey as T\ndef f(x): x.sign(data)\nf(S.generate())\nf(T.generate())",[SG,op("key-generation","ML-DSA-65")],"partial")
add("malformed","def broken (",[],"failed")
add("comment-only","# ML-KEM-768; oqs.KeyEncapsulation",[],"bounded")
add("repeated-calls",K+"K.generate(); K.generate()",[G],"bounded")
add("astral-coord",K+"x='🌿'; K.generate()",[G],"bounded")
add("literal-dead-branch",K+"if False:\n K.generate()",[],"bounded")
add("literal-live-branch",K+"if True:\n K.generate()",[G],"bounded")
add("unknown-declaration", "from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM512PrivateKey as K\nK.generate()",[],"partial")
add("global-mutation",K+"def f():\n global K\n K=other\nf()\nK.generate()",[],"partial")
add("opaque-decorated-effects", K+"@decorator\ndef f(): pass\nf()\nK.generate()",[],"partial")
add("method-alias-escape",S+"k=S.generate()\nf=k.sign\nopaque(f)\nk.sign(data)",[SG],"partial")
add("method-alias-mutated-receiver",S+"k=S.generate()\nf=k.sign\nopaque(k)\nf(data)",[SG],"partial")
add("same-site-wrong-family",K+S+"def f(k): k.sign(data)\nf(S.generate())\nf(K.generate())",[SG,G],"partial")
add("cross-global-options",E+"opts={'algorithm':'ML-KEM-768'}\ndef mutate():\n opts.update(unknown)\nmutate()\nE.kem(options=opts).encapsulate()",[],"partial")
add("reexport-monkeypatch",["from z import K\nimport z\nz.K.generate=other\nK.generate()",K],[],"partial",paths=["a.py","z.py"])
add("loop-provider-reimport",K+"for x in opaque: K.generate=x\n"+K+"K.generate()",[],"partial")
add("boolean-monkeypatch",K+"flag and setattr(K,'generate',opaque)\nK.generate()",[],"partial")
add("comprehension-monkeypatch",K+"[setattr(K,'generate',opaque) for x in values]\nK.generate()",[],"partial")
add("lambda-not-observed",K+"f=lambda: setattr(K,'generate',opaque)\nK.generate()",[G],"partial")




def main():
    outcomes=[]
    for name, src, expected, status, forbidden, paths in cases:
        if isinstance(src,str): src=[src]
        path=paths or [f"f{i}.py" for i in range(len(src))]
        payload={"files":[{"path":p,"source":s,"input":i+1} for i,(p,s) in enumerate(zip(path,src))]}
        proc=subprocess.run([sys.executable,"-I","-S","-B",str(WORKER)],input=json.dumps(payload),text=True,capture_output=True,timeout=5)
        actual=json.loads(proc.stdout)
        got={(f["provider"],f["operation"],f["parameter"]) for f in actual["facts"] if f["state"]=="resolved"}
        passed=proc.returncode==0 and got==expected and not got&forbidden and (status is None or actual["status"]==status)
        if name=="public-reference":
            passed &= any(f["operation"]=="reference" and f["parameter"]=="ML-KEM-768" and f["state"]=="import" for f in actual["facts"])
        if name=="repeated-calls":
            passed &= sum(f["state"]=="resolved" and f["operation"]=="key-generation" for f in actual["facts"])==2
        if name=="astral-coord":
            passed &= any(f["column"]==9 and f["state"]=="resolved" for f in actual["facts"])
        if name=="unknown-alg-canary":
            passed &= "PRIVATE_SOURCE_CANARY" not in proc.stdout
        outcomes.append({"id":name,"pass":passed,"status":actual["status"],"expectedStatus":status,"actual":sorted(got),"expected":sorted(expected),"reasons":actual["reasons"]})
    print(json.dumps({"pass":sum(x["pass"] for x in outcomes),"total":len(outcomes),"outcomes":outcomes},sort_keys=True))
    return 0 if all(x["pass"] for x in outcomes) else 1

if __name__=="__main__":
    raise SystemExit(main())

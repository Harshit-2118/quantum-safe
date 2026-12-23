import json,pathlib,subprocess,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
worker=ROOT/"src/lib/python-random-inventory.py"
rows=[]
def run(payload):
 r=subprocess.run([sys.executable,"-I","-S","-B",str(worker)],input=payload,capture_output=True,timeout=10)
 out=json.loads(r.stdout)
 assert len(r.stdout)<1024*1024
 return r.returncode,out
def check(id,source,expected,unresolved=1):
 payload=json.dumps({"version":1,"files":[{"input":1,"path":"fixture.py","source":source}]}).encode()
 rc,out=run(payload)
 assert sum(f["state"]=="resolved" for f in out["facts"])==expected,id
 assert sum(f["state"]=="unresolved" for f in out["facts"])==unresolved,id
 assert rc==(2 if unresolved else 0),id
 assert "PRIVATE_CANARY_TOKEN" not in json.dumps(out),id
 rows.append({"id":"RND-BOUND-"+id,"state":"pass","fidelity":"native-python-ast"})
check("default-escape","import secrets as s\ndef f(x=configure(s)): pass\ns.token_bytes()\n",0)
check("class-mutation","import secrets as s\nclass C:\n    s.token_bytes=custom\ns.token_bytes()\n",0)
check("comp-rebind","import os\n[(os:=other) for item in xs]\nos.urandom(4)\n",0)
check("shared-provider-mutation","import secrets as s\ns.token_hex=custom\nfrom secrets import token_hex as other\nother()\n",0)
check("shadow-no-taint","import secrets as s\ndef f(s): other(s)\ns.token_hex()\n",1,0)
check("dynamic-name","import secrets\ngetattr(secrets, variable)()\n",0)
check("dynamic-context","import os\nexec(text)\nos.urandom(4)\n",0)
check("private-arg","from secrets import token_hex as draw\ndraw('PRIVATE_CANARY_TOKEN')\n",1,0)
check("provider-mismatch","import os\nos.token_hex()\n",0)
check("module-import-shadow","import os as x\ndef f():\n    import unrelated as x\n    x.urandom(3)\n",0)
for id,raw in [
 ("duplicate-key",b'{"version":1,"version":1,"files":[]}'),
 ("unsafe-path",json.dumps({"version":1,"files":[{"input":1,"path":"../secret.py","source":"import os\nos.urandom(1)"}]}).encode()),
 ("duplicate-case-path",json.dumps({"version":1,"files":[{"input":1,"path":"A.py","source":""},{"input":2,"path":"a.py","source":""}]}).encode()),
 ("duplicate-input",json.dumps({"version":1,"files":[{"input":1,"path":"a.py","source":""},{"input":1,"path":"b.py","source":""}]}).encode()),
 ("oversized-source",json.dumps({"version":1,"files":[{"input":1,"path":"a.py","source":"x"*262145}]}).encode()),
 ("unexpected-key",b'{"version":1,"files":[],"other":"PRIVATE_CANARY_TOKEN"}'),
]:
 rc,out=run(raw);assert rc==1 and out=={"version":1,"status":"rejected","files":[],"facts":[]},id
 rows.append({"id":"RND-BOUND-"+id,"state":"pass","fidelity":"native-transport-control"})
# The specimen's own side effects must never execute.
check("never-exec","raise RuntimeError('PRIVATE_CANARY_TOKEN')\nimport os\nos.urandom(4)\n",1,0)
# Unsupported dynamic contexts must not appear as complete negatives.
for id,source in [
 ("dynamic-no-known-call","exec(text)"),
 ("star-no-known-call","from secrets import *"),
 ("escape-no-known-call","import secrets as s\nregister(s)"),
]:
 rc,out=run(json.dumps({"version":1,"files":[{"input":1,"path":"fixture.py","source":source}]}).encode())
 assert rc==2 and out["status"]=="partial" and out["facts"]==[] and out["files"][0]["reason"]=="unsupported-context",id
 rows.append({"id":"RND-BOUND-"+id,"state":"pass","fidelity":"native-transport-control"})
# A malformed file does not discard an unrelated well-formed parsed source.
rc,out=run(json.dumps({"version":1,"files":[{"input":1,"path":"bad.py","source":"def (\n"},{"input":2,"path":"good.py","source":"import secrets\nsecrets.token_bytes()\n"}]}).encode())
assert rc==2 and len(out["facts"])==1 and out["facts"][0]["input"]==2
rows.append({"id":"RND-BOUND-partial-isolation","state":"pass","fidelity":"native-transport-control"})
print(json.dumps({"summary":{"pass":len(rows),"fail":0,"skip":0},"rows":rows},sort_keys=True))

"""Independent Phase 5 archive reviewer. Invoke outside the working scanner tree.

Read only the original authorized kit plus one sealed/rehearsal archive. The
original kit must accept before any returned scanner/test code is executed.
Use a fresh owned scratch output directory. No scanned program is executed.
The synthetic archive mode validates the validator, not scanner functionality.
"""
import argparse
import collections
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import warnings
import zipfile

GATES = "baseline comparator mutation architecture seams ownership resolution classification invocation flow scale parity privacy performance compatibility security focused configproof depth strict rollback clean-replay".split()
METRICS = "structure state semantics coverage omissions performance".split()
REQUIRED = {"tasks.jsonl","batches.jsonl","metrics.jsonl","gates.jsonl","REVIEW.md","REPLAY.md","LIMITS.md"}
CODE = "src/lib/python-flow.py"
SEED = "phase5-clean-independent-v1"
CAP = 24 * 1024**2
NODE = ["node","--disable-warning=MODULE_TYPELESS_PACKAGE_JSON","--import","./scripts/test-phase1-writer-loader.mjs"]

def need(condition, why):
    if not condition: raise AssertionError(why)

def sha(b): return hashlib.sha256(b).hexdigest()
def canon(x): return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
def unique(pairs):
    d = {}
    for k,v in pairs:
        if k in d: raise ValueError("duplicate field")
        d[k] = v
    return d
def reject_num(x): raise ValueError("non-finite value")
def read_json(b): return json.loads(b,object_pairs_hook=unique,parse_constant=reject_num)
def rows(b): return [read_json(x) for x in b.splitlines() if x.strip()]
def jsonl(rs): return b"".join(canon(r)+b"\n" for r in rs)
def digest_hashes(h): return sha(canon(h))
def hashes(d): return {n:sha(b) for n,b in d.items()}

def safe_path(n):
    need(isinstance(n,str) and 0<len(n)<=320 and not re.search(r'[\\:\x00-\x1f<>?"*|]',n),"unsafe path")
    for p in n.split("/"):
        need(p not in ("",".","..") and p==p.rstrip(" .") and not p.startswith(" ") and (not p.startswith(".") or p==".gitattributes"),"unsafe component")
        need(p.split(".")[0].upper() not in {"CON","PRN","AUX","NUL"}|{f"{x}{i}" for x in ("COM","LPT") for i in range(1,10)},"reserved path")
    return unicodedata.normalize("NFC",n).casefold()

def archive(path):
    out={}; folded=set()
    with zipfile.ZipFile(path) as z:
        items=z.infolist()
        need(len(items)<=5000 and sum(i.file_size for i in items)<=128*1024**2,"archive bound")
        for i in items:
            key=safe_path(i.filename)
            need(key not in folded and i.file_size<=CAP and not i.flag_bits&1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),"archive collision/type")
            folded.add(key)
            out[i.filename]=z.read(i)
    return out

def permitted_change(n):
    k=safe_path(n)
    need(k.startswith(("src/","scripts/","schemas/","docs/","tests/xxl/")) or k in ("readme.md","package.json","tsconfig.json"),"outside permitted change scope")
    need(not re.search(r'holdout|frozen-evaluation|evaluation-freeze|node_modules|__pycache__|(^|/)evaluation/|(^|/)secrets?/',k),"protected change")
    need(k.endswith((".ts",".tsx",".js",".mjs",".cjs",".py",".json",".jsonl",".md",".java",".go",".css",".csv",".txt",".html",".yaml",".toml",".yml",".rb",".jsx",".mts",".cts")),"unsupported file")

def source(kit):
    base=read_json((kit/"base.json").read_bytes()); d=archive(kit/"source.zip")
    need(hashes(d)==base["files"],"independent baseline mismatch")
    return base,d

def apply_independent(base,src,z):
    m=read_json(z["manifest.json"])
    need(set(m)=={"base","before","after","files","hashes"},"manifest fields")
    rest={k:v for k,v in z.items() if k!="manifest.json"}
    need(hashes(rest)==m["hashes"],"independent member hashes mismatch")
    need(m["base"]==base["commit"] and m["before"]==digest_hashes(hashes(src)),"independent stale base")
    d=dict(src); seen=set()
    for r in m["files"]:
        need(set(r)=={"path","before","after"},"delta fields")
        n=r["path"]; permitted_change(n)
        key=safe_path(n); need(key not in seen,"duplicate change"); seen.add(key)
        old=sha(src[n]) if n in src else None
        need(r["before"]==old and r["after"]!=old,"before/changed hash")
        if r["after"] is None:
            need(n in d and "changes/"+n not in rest,"invalid removal")
            del d[n]
        else:
            b=rest.pop("changes/"+n)
            need(sha(b)==r["after"],"independent changed file hash")
            d[n]=b
    expected=[{"path":n,"before":sha(src[n]) if n in src else None,"after":sha(d[n]) if n in d else None}
              for n in sorted(set(src)|set(d)) if src.get(n)!=d.get(n)]
    need(m["files"]==expected and bool(expected),"exact changed set")
    need(m["after"]==digest_hashes(hashes(d)),"independent candidate tree mismatch")
    need(REQUIRED<=set(rest) and all(n in REQUIRED or re.fullmatch(r'detail-[A-Za-z0-9-]+\.jsonl',n) for n in rest),"unexpected evidence members")
    keys=[safe_path(n) for n in d]; need(len(keys)==len(set(keys)),"tree case collision")
    keys=set(keys)
    need(not any("/".join(k.split("/")[:i]) in keys for k in keys for i in range(1,len(k.split("/")))),"tree path prefix collision")
    return m,d,rest

def write_zip(path,z,extra=None):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore",UserWarning) # deliberate duplicated member in negative test
        with zipfile.ZipFile(path,"x",compression=zipfile.ZIP_DEFLATED) as a:
            for n,b in sorted(z.items()): a.writestr(n,b)
            if extra is not None: a.writestr(*extra)

def synthetic(base,src,kit):
    # This is a deliberately artificial validator-input fixture. It never
    # represents successful engineering outcomes and is never packaged as evidence.
    d=dict(src)
    n="scripts/phase5-archive-canary.py";need(n not in d,"canary already exists")
    d[n]=b"# inert archive validator canary only\n"
    m={"base":base["commit"],"before":digest_hashes(hashes(src)),"after":digest_hashes(hashes(d)),
       "files":[{"path":n,"before":None,"after":sha(d[n])}]}
    tree=m["after"]
    ids=[r["id"] for r in read_json((kit/"tasks.json").read_bytes())]
    ledger=[{"id":x,"state":"blocked","reason":"synthetic validator fixture only"} for x in ids]
    for i in range(2):
        ledger[i]={"id":ids[i],"state":"pass","first":"synthetic","expected":"fixture shape only","observed":"synthetic","mode":"synthetic","batch":"SYN","test":str(i)}
    batch=[{"id":"SYN","tree":tree,"command":"synthetic fixture not executed","runtime":"synthetic","suite":n,
            "suiteSha256":sha(d[n]),"environment":"synthetic","exit":0,"tests":{"0":"pass","1":"pass"}}]
    gate=[{"id":g,"tree":tree,"status":"skip","reason":"synthetic validator fixture only"} for g in GATES]
    metric=[{"area":g,"tree":tree,"baseline":"synthetic","candidate":"synthetic","unit":"fixture shape","evidence":"synthetic","limitations":"not engineering evidence"} for g in METRICS]
    z={f"changes/{n}":d[n],"tasks.jsonl":jsonl(ledger),"batches.jsonl":jsonl(batch),"gates.jsonl":jsonl(gate),"metrics.jsonl":jsonl(metric),
       **{n:b"Synthetic archive-validation fixture only; not engineering evidence.\n" for n in ("REVIEW.md","REPLAY.md","LIMITS.md")}}
    m["hashes"]=hashes(z);z["manifest.json"]=canon(m)
    return z

def mutant(z,id):
    q=dict(z);m=read_json(q.pop("manifest.json")); extra=None
    batches=rows(q["batches.jsonl"]); ledger=rows(q["tasks.jsonl"]); gates=rows(q["gates.jsonl"])
    changed=next(n for n in q if n.startswith("changes/"))
    passrows=[x for x in ledger if x["state"]=="pass"];need(len(passrows)>=2,"two genuine passing rows required for proof mutations")
    batch=next(b for b in batches if b["id"]==passrows[0]["batch"])
    if id=="23-01": m["base"]="stale-base"
    elif id=="23-02":
        batch["suiteSha256"]="0"*64;q["batches.jsonl"]=jsonl(batches)
    elif id=="23-03": q[changed]+=b"\n# harmless tamper\n"  # keep stale hash intentionally
    elif id=="23-04": del q[changed]
    elif id=="23-05":
        passrows[1].update(batch=passrows[0]["batch"],test=passrows[0]["test"]);q["tasks.jsonl"]=jsonl(ledger)
    elif id=="23-06": q["tasks.jsonl"]=q["tasks.jsonl"].replace(b'{',b'{"id":"synthetic-duplicate",',1)
    elif id=="23-07": extra=(changed,q[changed])
    elif id=="23-08": extra=("changes/docs/../synthetic-canary.txt",b"inert")
    elif id=="23-09": extra=(changed.upper(),q[changed])
    elif id=="23-10": q["gates.jsonl"]=jsonl([g for g in gates if g["id"]!="baseline"])
    elif id=="23-11":
        batch["exit"]=1;q["batches.jsonl"]=jsonl(batches)
    elif id=="23-12": m["after"]="0"*64
    elif id=="unsupported-scope":
        n="outside-synthetic/canary.py";q["changes/"+n]=b"# inert synthetic marker\n"
        m["files"].append({"path":n,"before":None,"after":sha(q["changes/"+n])})
        m["files"].sort(key=lambda r:r["path"])
    else: raise AssertionError("unknown mutant")
    if id!="23-03": m["hashes"]=hashes(q)
    q["manifest.json"]=canon(m)
    return q,extra

class Runner:
    def __init__(self,out,kit):
        self.out=out;self.kit=kit;self.logs=out/"logs";self.logs.mkdir()
        self.receipts=[];self.py=sys.executable
        self.home=out/"home";self.home.mkdir()
        self.tmp=out/"tmp";self.tmp.mkdir()
    def env(self,root=None):
        env={k:os.environ[k] for k in ("SYSTEMROOT","WINDIR","PATH") if k in os.environ}
        env.update(HOME=str(self.home),TMPDIR=str(self.tmp),TEMP=str(self.tmp),TMP=str(self.tmp),
                   LANG="C.UTF-8",TZ="UTC",PYTHONDONTWRITEBYTECODE="1",TSX_DISABLE_CACHE="1",
                   GIT_CONFIG_NOSYSTEM="1",GIT_CONFIG_GLOBAL=os.devnull)
        if root is not None: env.update(QS_PHASE1_RUNTIME=str(root),QS_PHASE1_SOURCE_ROOT=str(root))
        return env
    def run(self,id,args,cwd,root=None,timeout=120,stdin=None):
        out=self.logs/(id+".stdout");err=self.logs/(id+".stderr")
        started=time.monotonic();reason=None
        with out.open("xb") as fo,err.open("xb") as fe:
            p=subprocess.Popen(args,cwd=cwd,env=self.env(root),stdin=subprocess.DEVNULL if stdin is None else stdin,
                               stdout=fo,stderr=fe,start_new_session=os.name=="posix")
            try:
                while p.poll() is None:
                    if time.monotonic()-started>timeout or out.stat().st_size>CAP or err.stat().st_size>2*1024**2:
                        reason="timeout" if time.monotonic()-started>timeout else "output-limit"
                        if os.name=="posix": os.killpg(p.pid,signal.SIGKILL)
                        else:p.kill()
                        break
                    time.sleep(.025)
                p.wait(timeout=5)
            finally:
                if p.poll() is None:
                    if os.name=="posix":os.killpg(p.pid,signal.SIGKILL)
                    else:p.kill()
                    p.wait()
        b=out.read_bytes();e=err.read_bytes()
        row={"run":id,"exit":p.returncode,"durationMs":round((time.monotonic()-started)*1000,1),
             "stdoutBytes":len(b),"stderrBytes":len(e),"stdoutSha256":sha(b),"stderrSha256":sha(e),"stop":reason}
        self.receipts.append(row)
        return p.returncode,b,e,reason
    def tool(self,id,*args,timeout=90):
        return self.run(id,[self.py,"-I","-B",str(self.kit/"tools/refactor.py"),*map(str,args)],self.kit,timeout=timeout)

def checked(run,why,accepted=(0,)):
    rc,out,err,stop=run;need(stop is None and rc in accepted,why);return out

def path_bytes(root,n):
    safe_path(n)
    p=root/n
    for par in p.relative_to(root).parents:
        need(not (root/par).is_symlink(),"linked directory")
    need(p.is_file() and not p.is_symlink(),"missing or linked scoped file")
    return p.read_bytes()

def install_parser(kit,root):
    with zipfile.ZipFile(kit/"development-reference.zip") as z: data=z.read("parser-kit.zip")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        need(sum(i.file_size for i in z.infolist())<128*1024**2,"kit budget")
        for i in z.infolist():
            n=i.filename.rstrip("/")
            need(n.startswith("node_modules/") and all(q not in ("",".","..") for q in n.split("/")) and not re.search(r"[\\:\x00-\x1f]",n),"unsafe parser path")
            need(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG,stat.S_IFDIR),"kit member type")
            p=root/n
            if i.is_dir():p.mkdir(parents=True,exist_ok=True);continue
            need(not p.exists(),"kit would overwrite scoped file")
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(z.read(i))
            mode=(i.external_attr>>16)&0o777
            if mode: p.chmod(mode)
    return sha(data)

def read_plan(plan,ev,tree,seed):
    ledger=rows(ev["tasks.jsonl"]);gates=rows(ev["gates.jsonl"])
    pass_by=collections.defaultdict(list)
    for r in ledger:
        if r["state"]=="pass":pass_by[r["id"][:2]].append(r["id"])
    flags=[r["id"] for r in ledger if r["state"]!="pass" or r.get("first")!=r.get("observed")]
    expected=[min(ids,key=lambda i:sha((seed+tree+i).encode())) for _,ids in sorted(pass_by.items())]
    need(plan["sample"]==expected and plan["seed"]==seed and len(expected)==len(pass_by),"fresh sample mismatch")
    need(plan["reviewAll"]==flags and plan["nonpassingGates"]==[g["id"] for g in gates if g["status"]!="pass"],"review index mismatch")
    return len(expected),len(flags)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kit",type=Path,required=True);ap.add_argument("--archive",type=Path)
    ap.add_argument("--out",type=Path,required=True);ap.add_argument("--synthetic",action="store_true")
    ap.add_argument("--structural-only",action="store_true");ap.add_argument("--expected-tree")
    a=ap.parse_args()
    need(a.synthetic != (a.archive is not None),"choose one archive or synthetic case")
    kit=a.kit.resolve();out=a.out.resolve();need(not out.exists(),"fresh output required");out.mkdir(parents=True)
    r=Runner(out,kit);cases={}
    def case(id,fn):
        try:obs=fn();cases[id]={"state":"pass","observed":obs}
        except (AssertionError,ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError,zipfile.BadZipFile) as e:
            cases[id]={"state":"fail","observed":type(e).__name__+":"+str(e)[:180]}
    checked(r.tool("original-verify","verify"),"original verification")
    base,src=source(kit)
    if a.synthetic:
        z=synthetic(base,src,kit);arc=out/"synthetic-valid.zip";write_zip(arc,z)
    else:arc=a.archive.resolve();z=archive(arc)
    m,d,ev=apply_independent(base,src,z);tree=m["after"]
    need(a.expected_tree in (None,tree),"different candidate tree")
    rebuilt=out/"rebuilt";root=rebuilt/"candidate"
    def reconstruct():
        checked(r.tool("original-review","review",arc,rebuilt,SEED),"original review")
        return {"files":len(d),"tree":tree,"base":m["base"],"archiveSha256":sha(arc.read_bytes())}
    case("24-01",reconstruct)
    def change_digests():
        for row in m["files"]:
            n=row["path"]
            if row["after"] is None:need(not (root/n).exists(),"present removed path")
            else:need(sha(path_bytes(root,n))==row["after"],"reconstruction changed bytes")
        return {"changedPaths":len(m["files"]),"added":sum(x["before"] is None for x in m["files"]),
                "modified":sum(x["before"] is not None and x["after"] is not None for x in m["files"]),
                "removed":sum(x["after"] is None for x in m["files"])}
    case("24-02",change_digests)
    def full_digest():
        need({n:sha(path_bytes(root,n)) for n in d}==hashes(d),"disk digest mismatch")
        b=checked(r.tool("original-tree-before-kit","tree",root),"original scoped tree")
        need(b.decode().strip()==tree,"original tree mismatch")
        return {"independent":tree,"original":b.decode().strip(),"files":len(d)}
    case("24-03",full_digest)
    def mutations():
        for id in [f"23-{i:02}" for i in range(1,13)]+["unsupported-scope"]:
            def one():
                q,extra=mutant(z,id);bad=out/(id+".zip");dest=out/(id+"-must-not-exist")
                write_zip(bad,q,extra)
                rc,b,e,stop=r.tool(id,"review",bad,dest,SEED)
                need(stop is None and rc!=0 and not dest.exists(),"mutation accepted or reconstructed")
                msg=(b+e).decode("utf-8","replace").splitlines()
                # Exact error classes of original validator are local. Keep compact receipt.
                return {"exit":rc,"rejectedBeforeWrite":True,"diagnostic":next((s[:150] for s in msg if s.startswith("STOP ")),"nonzero rejection")}
            case(id,one)
    mutations()
    def review_sample():
        plan=read_json((rebuilt/"review-plan.json").read_bytes())
        n,flagged=read_plan(plan,ev,tree,SEED)
        need(plan["tree"]==tree and plan["paths"]==[x["path"] for x in m["files"]],"review plan paths")
        # A second fresh seed must be checked against a new review, not just
        # accepted as the same plan. Reconstruct without any parser or tests.
        second=out/"second-review";seed=SEED+"-second"
        checked(r.tool("original-second-review","review",arc,second,seed),"second review")
        other=read_json((second/"review-plan.json").read_bytes())
        n2,flags2=read_plan(other,ev,tree,seed)
        need(n==n2 and flagged==flags2,"second review counts")
        return {"samples":n,"differentSeed":seed,"secondSamples":n2,"reviewAll":flagged}
    case("24-11",review_sample)
    def index():
        p=read_json((rebuilt/"review-plan.json").read_bytes())
        need(set(p)=={"tree","reviewAll","sample","seed","nonpassingGates","paths"},"index fields")
        need(all(path in d or path in src for path in p["paths"]),"unknown review path")
        return {"indexSha256":sha(canon(p)),"pathCount":len(p["paths"]),"nonpassingGates":p["nonpassingGates"]}
    case("24-12",index)
    if not a.synthetic and not a.structural_only and cases["24-01"]["state"]=="pass":
        native_replay(r,case,root,kit,tree,m,src,d,out)
    # Always test rollback from actual independently reconstructed bytes, not
    # the working candidate. For native runs this occurs after runtime checks.
    def remove_additions():
        added=[x["path"] for x in m["files"] if x["before"] is None]
        need(bool(added),"no additions to exercise")
        for n in added:
            need((root/n).is_file(),"missing added path before rollback");(root/n).unlink()
        need(all(not (root/n).exists() for n in added),"rollback addition remains")
        return {"removedAddedFiles":len(added)}
    case("24-08",remove_additions)
    def restore():
        changes=[x for x in m["files"] if x["before"] is not None]
        for row in changes:
            n=row["path"];p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(src[n])
            need(sha(p.read_bytes())==row["before"],"restore changed byte mismatch")
        need({n:sha(path_bytes(root,n)) for n in src}==base["files"],"rollback full original digest")
        b=checked(r.tool("original-rollback-tree","tree",root),"rollback original tree")
        need(b.decode().strip()==m["before"],"rollback tree mismatch")
        return {"restored":len(changes),"allBaseFiles":len(src),"tree":m["before"]}
    case("24-09",restore)
    if not a.synthetic and not a.structural_only and cases["24-09"]["state"]=="pass":
        case("24-10",lambda: rollback_behavior(r,root,out,m,src))
    (out/"checks.json").write_bytes(canon({"tree":tree,"sourceTree":m["before"],"synthetic":a.synthetic,"cases":cases,"runtime":sys.version.split()[0]}))
    (out/"commands.jsonl").write_bytes(jsonl(r.receipts))
    print(json.dumps({"tree":tree,"states":dict(collections.Counter(c["state"] for c in cases.values())),"failures":[k for k,v in cases.items() if v["state"]!="pass"]}))
    return int(any(c["state"]!="pass" for c in cases.values()))

WORKER_PROBE = r"""import ast,json,runpy,hashlib,sys,pathlib
p=pathlib.Path(sys.argv[1])
w=runpy.run_path(str(p))
positive='from hashlib import sha512 as make\nresult = make(b"x")\n'
negative='def make(data): return data\nresult = make(b"x")\n'
out=[w['analyze_flow'](ast.parse(x),x,'probe.py') for x in (positive,negative)]
assert len(out[0]['calls'])==1 and out[0]['calls'][0]['algorithm']=='SHA-512'
assert out[1]['calls']==[]
print(json.dumps({'sha':hashlib.sha256(p.read_bytes()).hexdigest(),'observations':out},sort_keys=True))
"""

def worker_probe(r,root,label):
    b=checked(r.run(label,[r.py,"-I","-B","-c",WORKER_PROBE,str(root/CODE)],r.tmp,root),"direct worker positive/nearest negative")
    q=read_json(b);need(q["sha"]==sha((root/CODE).read_bytes()),"wrong direct worker identity")
    return {"sha":q["sha"],"semantic":sha(canon(q["observations"]))}

def witness(r,root,label):
    # Inspect only scanner-owned bootstrap bytes. Preserve stdin as exact bytes
    # and replace this process with the real isolated interpreter.
    f=r.out/(label+"-python");log=r.out/(label+"-witness.jsonl")
    expected=(root/CODE).read_bytes().decode("utf-8")
    # Embed a length/hash, not production source, in the private diagnostic shim.
    f.write_text("#!"+r.py+"\n"+f"""import os,sys,hashlib,json,tempfile
real={r.py!r}
expected={sha(expected.encode())!r}
size={len(expected)!r}
log={str(log)!r}
args=sys.argv[1:]
if '-c' in args and 'payload=json.load(sys.stdin.buffer)' in args[args.index('-c')+1]:
 raw=sys.stdin.buffer.read(8*1024**2+1)
 if len(raw)>8*1024**2:sys.exit(9)
 obj=json.loads(raw);program=obj['program'];prefix=hashlib.sha256(program[:size].encode()).hexdigest()
 matched=prefix==expected and program[size:size+1]=='\\n'
 with open(log,'a',encoding='utf-8') as out:out.write(json.dumps({{'flowPrefix':matched,'isolated':'-I' in args,'sha':prefix if matched else None}})+'\\n')
 with tempfile.TemporaryFile() as tmp:
  tmp.write(raw);tmp.seek(0);os.dup2(tmp.fileno(),0);os.execv(real,[real,*args])
os.execv(real,[real,*args])
""",encoding="utf-8");f.chmod(0o700)
    return f,log

def cli_pair_side(r,root,target,label,interpreter):
    result={}
    for name,flags in [("ordinary",[]),("scale",["--scale-project"]),("aggregate",["--scale-project","--scale-summary"])]:
        rc,b,e,stop=r.run(label+"-"+name,NODE+["scripts/cli.ts",str(target),"--format","json","--python-syntax",str(interpreter),*flags],root,root,timeout=120)
        need(rc in (0,2) and stop is None,"unexpected CLI exit")
        x=read_json(b); raw=sha(b)
        if name!="aggregate":
            v=x.pop("generatedAt",None);need(isinstance(v,str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z',v),"unexpected volatile field type")
            volatile=sha(canon(v))
        else:
            need(x["kind"]=="scale-coverage" and set(x["languages"])=={"python","javascript","typescript","other"},"invalid aggregate")
            volatile=None
        result[name]={"semantic":sha(canon(x)),"raw":raw,"exit":rc,"volatile":volatile}
    return result

def comparable(x): return {n:(q["semantic"],q["exit"]) for n,q in x.items()}

def native_replay(r,case,root,kit,tree,m,src,d,out):
    baseline=out/"baseline"
    checked(r.tool("original-base-init","init",baseline),"fresh baseline init")
    kit_hash=install_parser(kit,root);need(install_parser(kit,baseline)==kit_hash,"parser identity")
    need(checked(r.tool("original-tree-after-kit","tree",root),"scoped tree after parser").decode().strip()==tree,"parser changed scoped tree")
    def compare():
        dest=out/"comparator.jsonl"
        checked(r.run("comparator",[r.py,"-I","-B","scripts/test-phase5-differential.py","--baseline",str(baseline),"--other",str(root),"--other-tree",tree,"--output",str(dest)],root,root,timeout=240),"comparator exact-tree self controls")
        return {"receiptSha256":sha(dest.read_bytes()),"rows":len(rows(dest.read_bytes())),"parserKitSha256":kit_hash}
    case("24-04",compare)
    def worker():
        a=worker_probe(r,baseline,"worker-baseline");b=worker_probe(r,root,"worker-rebuilt")
        need(a["sha"]==sha(src[CODE]) and b["sha"]==sha(d[CODE]) and a["semantic"]==b["semantic"],"direct worker delta")
        local=out/"worker-smoke.json";local.write_bytes(canon({"baseline":a,"candidate":b}))
        supplements=[]
        for name,cmd in [
          ("aes",[r.py,"-I","-B","scripts/test-python-aes.py"]),
          ("exceptions",[r.py,"-I","-B","scripts/test-depth-python-exceptions.py"]),
          ("jwt-state",[r.py,"-I","-B","scripts/test-python-jwt-state.py","--baseline",str(baseline)]),
          ("closure",[r.py,"-I","-B","scripts/test-closure-python-semantic.py"])]:
            rc,b,e,stop=r.run("clean-"+name,cmd,root,root,timeout=180)
            supplements.append({"suite":name,"exit":rc,"stop":stop,"stdoutSha256":sha(b)})
        need(all(x["exit"]==0 and x["stop"] is None for x in supplements),"supplementary family/seam regression")
        return {"direct":read_json(local.read_bytes()),"supplementary":supplements}
    case("24-05",worker)
    target=out/"mixed-stage";target.mkdir()
    fixtures={"lib/__init__.py":"","lib/provider.py":"from hashlib import sha512 as make\n","app.py":"from lib.provider import make\nresult=make(b'x')\n",
              "decoy.py":"def make(x): return x\nresult=make(b'x')\n","a.js":"import {createHash} from 'node:crypto'; createHash('sha256');\n",
              "b.ts":"import {createHash} from 'node:crypto'; createHash('sha384');\n"}
    for n,s in fixtures.items(): p=target/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s,encoding="utf-8")
    def mixed():
        # Exact same physical stage path and file bytes in both CLI invocations.
        # Separate flow-prefix witness file for each submitted scanner root.
        ai,al=witness(r,baseline,"baseline");bi,bl=witness(r,root,"rebuilt")
        a=cli_pair_side(r,baseline,target,"mixed-baseline",ai);b=cli_pair_side(r,root,target,"mixed-rebuilt",bi)
        need(comparable(a)==comparable(b),"mixed public CLI semantic/exit delta")
        witnesses={}
        for k,p,code in [("baseline",al,src[CODE]),("candidate",bl,d[CODE])]:
            lines=rows(p.read_bytes());matched=[x for x in lines if x["flowPrefix"]]
            need(matched and all(x["sha"]==sha(code) and x["isolated"] for x in matched),"flow worker prefix witness")
            witnesses[k]={"flowStarts":len(matched),"otherStarts":len(lines)-len(matched),"sourceSha256":sha(code)}
        (out/"mixed-smoke.json").write_bytes(canon({"baseline":a,"candidate":b,"witnesses":witnesses}))
        return {"reports":3,"baseline":a,"candidate":b,"witnesses":witnesses,"fixtureHash":digest_hashes({n:sha(s.encode()) for n,s in fixtures.items()})}
    case("24-06",mixed)
    def boundary():
        target_ids=["04-01","04-02","04-03","04-09","04-10","PY-C05-MUTATION","PY-C06-CYCLE"]
        b=checked(r.run("native-py-scale",NODE+["scripts/test-scale-python.mjs",r.py,*target_ids],root,root,timeout=240),"Python native scale boundaries")
        obs=rows(b);need({x["id"] for x in obs}==set(target_ids) and all(x["state"]=="pass" for x in obs),"Python scale membership")
        js=["05-01","05-02","05-03","06-01","06-02","06-03"]
        path=out/"scale-js.jsonl"
        args=NODE+["scripts/test-scale-javascript.mjs","--output",str(path)]+[v for i in js for v in ("--case",i)]
        checked(r.run("native-js-ts-scale",args,root,root,timeout=240),"JS/TS native scale boundaries")
        return {"pythonCases":len(obs),"jsTsCasesRequested":len(js),"pythonReceiptSha256":sha(b),"jsTsReceiptSha256":sha(path.read_bytes())}
    case("24-07",boundary)

def rollback_behavior(r,root,out,m,src):
    before=read_json((out/"worker-smoke.json").read_bytes())["baseline"]
    actual=worker_probe(r,root,"worker-restored")
    need(actual==before and actual["sha"]==sha(src[CODE]),"restored worker differs")
    # Original scanner behavior after rollback: repeat actual mixed report using
    # a fresh interpreter shim with restored source; same stage path identity.
    old=read_json((out/"mixed-smoke.json").read_bytes())["baseline"]
    i,l=witness(r,root,"rollback")
    new=cli_pair_side(r,root,out/"mixed-stage","mixed-restored",i)
    need(comparable(old)==comparable(new),"post-rollback public CLI delta")
    matched=[x for x in rows(l.read_bytes()) if x["flowPrefix"]]
    need(matched and all(x["sha"]==sha(src[CODE]) and x["isolated"] for x in matched),"restored worker witness")
    return {"worker":actual,"mixedReports":len(new),"semanticEqual":True,"restoredFlowStarts":len(matched)}

if __name__=="__main__":
    raise SystemExit(main())

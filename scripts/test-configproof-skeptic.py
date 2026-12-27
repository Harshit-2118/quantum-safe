"""Independent controls for the two source-review steps. No target execution."""
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

def readl(p): return [json.loads(s) for s in p.read_text(encoding="utf-8").splitlines() if s.strip()]
def writel(p,rows): p.write_text("".join(json.dumps(r)+"\n" for r in rows),encoding="utf-8")
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def run(cmd):
    p=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
    return p.returncode,hashlib.sha256(p.stdout).hexdigest(),hashlib.sha256(p.stderr).hexdigest()

def main():
    handoff=pathlib.Path(sys.argv[1]).resolve()
    first=pathlib.Path(sys.argv[2]).resolve()
    scripts=pathlib.Path(__file__).resolve().parent
    target_ids={x["file"] for x in readl(handoff/"configuration-queue.jsonl")}
    target_paths=[x["path"] for x in json.loads((handoff/"expansion.json").read_bytes()) if x["id"] in target_ids]
    names=["expansion.json","configuration-queue.jsonl",*target_paths]
    prior_names=["prior/detail-v3-labels.jsonl","prior/detail-jsbench-site-ledger.jsonl","prior/detail-jsbench-prediction-ledger.jsonl","prior/detail-jsbench-source-review.jsonl"]
    results=[]
    with tempfile.TemporaryDirectory(prefix="configprobe-b ") as temp:
        tmp=pathlib.Path(temp)
        fixture=tmp/"neutral-input"
        for name in names:
            dest=fixture/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(handoff/name,dest)
        src_cmd=lambda f,out: ["node",str(scripts/"configproof-skeptic.mjs"),str(f),str(out)]
        rc_cmd=lambda f,seal,out: [sys.executable,"-I","-B",str(scripts/"configproof-skeptic-reconcile.py"),str(f),str(seal),str(out)]
        def record(id,expected,r,extra=True):
            exit,stdout,stderr=r
            passed=(exit==0)==expected and extra
            results.append({"id":id,"status":"pass" if passed else "fail","observedExit":exit,"expected":"zero" if expected else "nonzero","stdoutSha256":stdout,"stderrSha256":stderr})
        first_out=tmp/"first"
        result=run(src_cmd(fixture,first_out))
        expected=(first/"detail-configproof-skeptic-source.jsonl").read_bytes()
        record("B-01-no-prior-input",True,result,(first_out/"detail-configproof-skeptic-source.jsonl").read_bytes()==expected)
        # Source mutations: isolated, restore each exact input.
        queue=fixture/"configuration-queue.jsonl"
        raw=queue.read_bytes()
        edits=[("B-02-duplicate",lambda x:x[:-1]+[x[0]]),("B-03-source-hash",lambda x:[dict(x[0],sourceSha256="0"*64)]+x[1:]),("B-04-end-shift",lambda x:[dict(x[0],end=x[0]["end"]-1)]+x[1:]),("B-05-anchor-shift",lambda x:[dict(x[0],anchorStart=x[0]["anchorStart"]+1)]+x[1:]),("B-06-wrong-admission",lambda x:[dict(x[0],file="R01")]+x[1:])]
        for id,edit in edits:
            writel(queue,edit(readl(queue)));record(id,False,run(src_cmd(fixture,tmp/id)));queue.write_bytes(raw)
        p=fixture/target_paths[0];original=p.read_bytes();p.write_bytes(original+b"\n");record("B-07-stale-source",False,run(src_cmd(fixture,tmp/"stale")));p.write_bytes(original)
        # Original source restored after tamper. Output remains byte-identical.
        clean=tmp/"restore"
        record("B-08-replay-exact",True,run(src_cmd(fixture,clean)),(clean/"detail-configproof-skeptic-source.jsonl").read_bytes()==expected)
        for n in prior_names:
            dest=fixture/n;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(handoff/n,dest)
        record("B-09-reconcile-valid",True,run(rc_cmd(fixture,first,tmp/"reconciled")))
        local_seal=tmp/"modified-review";shutil.copytree(first,local_seal)
        review=local_seal/"detail-configproof-skeptic-source.jsonl";review.write_bytes(review.read_bytes()+b"\n")
        record("B-10-stale-review",False,run(rc_cmd(fixture,local_seal,tmp/"stale-review")))
        first_id=readl(queue)[0]["id"]
        lab=fixture/prior_names[0];original=lab.read_bytes()
        for id,key,value in [("B-11-label-tier","evidenceTier","bound-static"),("B-12-label-op","operation","signing"),("B-13-label-span","start",0),("B-14-label-inclusion","inclusion","excluded")]:
            rows=readl(lab)
            next(r for r in rows if r["id"]==first_id)[key]=value
            writel(lab,rows);record(id,False,run(rc_cmd(fixture,first,tmp/id)));lab.write_bytes(original)
        site=fixture/prior_names[1];original=site.read_bytes()
        for id,k,v in [("B-15-old-category","value","algorithm-policy-syntax"),("B-16-old-state","state","unavailable")]:
            rows=readl(site)
            next(r for r in rows if r["reference"]["id"]==first_id)["reference"]["fields"]["configuration"][k]=v
            writel(site,rows);record(id,False,run(rc_cmd(fixture,first,tmp/id)));site.write_bytes(original)
        pred=fixture/prior_names[2];original=pred.read_bytes()
        rows=readl(pred)
        r=next(r for r in rows if r["file"]=="R25" and r["projected"]["start"]==3076 and r["projected"]["end"]==3134)
        r["diagnostic"]["fields"]["configuration"]["state"]="supported"
        writel(pred,rows);record("B-17-old-proof-upgrade",False,run(rc_cmd(fixture,first,tmp/"proof-upgrade")));pred.write_bytes(original)
        old=fixture/prior_names[3];original=old.read_bytes()
        rows=readl(old)
        next(r for r in rows if r["id"]==first_id)["historicalCategory"]="single-ast"
        writel(old,rows);record("B-18-history-dispute-changed",False,run(rc_cmd(fixture,first,tmp/"history-change")));old.write_bytes(original)
        record("B-19-final-restored",True,run(rc_cmd(fixture,first,tmp/"restored-rc")),sha(tmp/"reconciled"/"detail-configproof-skeptic-reconciliation.jsonl")==sha(tmp/"restored-rc"/"detail-configproof-skeptic-reconciliation.jsonl"))
    print(json.dumps({"tests":results,"pass":sum(r["status"]=="pass" for r in results),"fail":sum(r["status"]=="fail" for r in results)},sort_keys=True))
    return int(any(r["status"]=="fail" for r in results))

if __name__=="__main__": raise SystemExit(main())

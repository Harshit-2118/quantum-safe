#!/usr/bin/env python3
"""Post-first-look independent seam witnesses.

Exercises only scanner-owned helpers and AST of inert source strings. This is
not part of the sealed 144-case oracle and carries no fresh accuracy claim.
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

ROOT=Path(__file__).resolve().parents[1]
BASE='7b5cc4018c829770c136ddf8248ca8adb6295c6d2b43e4180bbe0949bc17b083'
FLOW='src/lib/python-flow.py'
PQ='src/lib/python-pq-inventory.py'
H=('from cryptography.hazmat.primitives.asymmetric import x25519 as X\n'
   'from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as K\n'
   'classical=X.X25519PrivateKey.generate()\n'
   'kem=K.generate()\n'
   'kem.public_key().encapsulate()\n')
HNEG=H.replace('kem=K.generate()', 'K=unverified\nkem=K.generate()')
def encoded(d):return json.dumps(d,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def digest(b):return hashlib.sha256(b).hexdigest()
def canonical(d):return json.dumps(d,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def capture(root):
    worker=root/FLOW;pqworker=root/PQ
    before=(digest(worker.read_bytes()),digest(pqworker.read_bytes()))
    flow=runpy.run_path(str(worker))
    rows=[]
    with tempfile.TemporaryDirectory(prefix='qs-phase5-hybrid-') as tmp:
        for src in (H,HNEG):
            x=flow['analyze_flow'](ast.parse(src),src,'scenario.py')
            req=encoded({'files':[{'input':1,'path':'scenario.py','source':src}]})
            with tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as errors:
                def restrict():
                    import resource
                    resource.setrlimit(resource.RLIMIT_FSIZE,(2**20,2**20))
                p=subprocess.run([sys.executable,'-I','-S','-B',str(pqworker)],input=req,stdout=output,stderr=errors,cwd=tmp,timeout=10,preexec_fn=restrict if os.name=='posix' else None)
                if p.returncode!=0 or output.tell()>2**20 or errors.tell()!=0:raise RuntimeError('PQ worker failure')
                output.seek(0);raw=output.read()
            y=json.loads(raw)
            rows.append(dict(flow=x,pq=y,pqRawSha256=digest(raw),sourceSha256=digest(src.encode())))
    if before!=(digest(worker.read_bytes()),digest(pqworker.read_bytes())):raise RuntimeError('changed worker during capture')
    return dict(workerSha256=before[0],pqWorkerSha256=before[1],rows=rows)
def run_capture(root):
    with tempfile.TemporaryDirectory(prefix='qs-phase5-hybrid-driver-') as tmp,tempfile.TemporaryFile() as output,tempfile.TemporaryFile() as errors:
        def restrict():
            import resource
            resource.setrlimit(resource.RLIMIT_FSIZE,(1024*1024,1024*1024))
        p=subprocess.run([sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--capture',str(root)],
                         stdout=output,stderr=errors,timeout=30,cwd=tmp,preexec_fn=restrict if os.name=='posix' else None)
        if p.returncode or errors.tell() or output.tell()>1024*1024:raise RuntimeError('capture failure')
        output.seek(0)
        return json.loads(output.read())

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--capture',type=Path);p.add_argument('--baseline',type=Path)
    p.add_argument('--candidate',type=Path,default=ROOT);p.add_argument('--output',type=Path);p.add_argument('--select',choices=['invocation-mapping','branch-merge','hybrid-components'])
    a=p.parse_args()
    if a.capture:print(encoded(capture(a.capture.resolve())).decode());return 0
    if not a.baseline or not a.output:p.error('baseline/output required')
    root=a.candidate.resolve();baseline=a.baseline.resolve();out=a.output.resolve()
    if any(out.is_relative_to(x) for x in (root,baseline)):p.error('evidence must stay outside scanners')
    worker=root/FLOW
    ns=runpy.run_path(str(worker));tree=ast.parse(worker.read_bytes())
    outer=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='analyze_flow')
    defs={n.name:n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.ClassDef))}
    results=[]
    def check(id,fn):
        if a.select and a.select!=id:return
        try:
            assertion=fn()
            results.append(dict(id=id,state='pass' if assertion['ok'] else 'fail',**assertion))
        except Exception as ex:results.append(dict(id=id,state='fail',error=type(ex).__name__,ok=False))
    def invocation():
        # Must be a real module-level implementation and called by invoke,
        # not an unused helper merely added to satisfy a metric.
        helper=defs['bind_invocation_arguments']
        invocation_fn=next(n for n in ast.walk(outer) if isinstance(n,ast.FunctionDef) and n.name=='invoke')
        called=any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='bind_invocation_arguments' for n in ast.walk(invocation_fn))
        fn=ast.parse('def consume(one, /, two=None, *, flag=None): pass').body[0]
        value1={'binding':'one'};value2={'binding':'two'};flag={'binding':'flag'}
        defaults={fn.lineno:{'two':value2,'flag':flag}}
        f=ns['bind_invocation_arguments']
        reasons=[]
        call=ast.parse('consume(actual)').body[0].value
        answer=f(fn,call,[value1],[],defaults,reasons.append)
        ok=answer is not None and answer[1]['one'] is value1 and answer[2]['two'] is value2 and answer[2]['flag'] is flag and answer[2] is defaults[fn.lineno] and not reasons
        neg=ast.parse('consume(actual, one=duplicate)').body[0].value
        before=[dict(x) for x in defaults.values()]
        ok=ok and f(fn,neg,[value1],[value2],defaults,reasons.append) is None and reasons==['invalid-arguments'] and before==list(defaults.values())
        return dict(ok=ok and called and isinstance(helper,ast.FunctionDef) and len(helper.body)>3,actualArgumentBinding=ok,moduleLevelHelper=called,duplicatePositionalOnlyRejected=reasons==['invalid-arguments'])
    def join():
        helper=defs['BindingJoins']
        ctor=any(isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='BindingJoins' for n in ast.walk(outer))
        members={n.name for n in helper.body if isinstance(n,ast.FunctionDef)}
        constructor=ns['BindingJoins'];value=ns['value'];reasons=[]
        l=value('symbol','hashlib.sha384',[{'kind':'left'}]);r=value('symbol','hashlib.sha384',[{'kind':'right'}]);other=value('symbol','hashlib.md5',[{'kind':'other'}])
        joined={};paths=[{'f':l},{'f':r}]
        obj=constructor({}, {'hashlib'},reasons.append);obj.join_continuing(joined,paths)
        agree=joined['f']['value']=='hashlib.sha384' and joined['f']['trace']==[{'kind':'left'},{'kind':'right'}] and paths[0]['f'] is l and paths[1]['f'] is r and not reasons
        obj.join_continuing(joined,[{'f':l},{'f':other}]);disagree=not joined and reasons==['control-flow-binding-join']
        before={'f':l,'safe':r};copy=obj.without_writes(before,{'f'});fork=copy=={'safe':r} and copy is not before and before['f'] is l and copy['safe'] is r
        return dict(ok=agree and disagree and fork and ctor and {'join_continuing','merge_exits','without_writes'}<=members,agreement=agree,conflict=disagree,forkIdentity=fork,moduleLevelOwner=ctor)
    def hybrid():
        base=run_capture(baseline);candidate=run_capture(root)
        if base['workerSha256']!=BASE or candidate['workerSha256']!=digest(worker.read_bytes()) or base['pqWorkerSha256']!=candidate['pqWorkerSha256']:raise RuntimeError('worker provenance')
        equal=canonical(base['rows'])==canonical(candidate['rows'])
        rows=candidate['rows']
        def classified(row):
            classical=[(v['algorithm'],v.get('operation')) for v in row['flow']['calls'] if 'X25519' in v['algorithm']]
            pq=[(v['operation'],v['parameter']) for v in row['pq']['facts'] if v['state']=='resolved']
            hybrid_claim=any('HYBRID' in str(v.get('algorithm','')).upper() for v in row['flow']['calls']) or any('HYBRID' in str(v.get('parameter','')).upper() for v in row['pq']['facts'])
            return classical,pq,hybrid_claim
        classical,pq,claim=classified(rows[0]);negclassical,negpq,negclaim=classified(rows[1])
        ok=classical==[('X25519','key-generation')] and negclassical==classical and pq==[('key-generation','ML-KEM-768'),('encapsulation','ML-KEM-768')] and not negpq and not claim and not negclaim
        return dict(ok=equal and ok,rawAndSemanticEqual=equal,componentClassification=ok,positiveClassical=len(classical),positivePq=len(pq),negativeClassical=len(negclassical),negativePq=len(negpq),hybridCredit=claim or negclaim,sourceSha256=[r['sourceSha256'] for r in rows],baselineDigest=digest(canonical(base['rows'])),candidateDigest=digest(canonical(candidate['rows'])))
    check('invocation-mapping',invocation);check('branch-merge',join);check('hybrid-components',hybrid)
    payload=dict(version=1,runtime=sys.version.split()[0],workerSha256=digest(worker.read_bytes()),results=results)
    out.write_bytes(encoded(payload)+b'\n');print(json.dumps(payload,sort_keys=True))
    return int(any(not x['ok'] for x in results))
if __name__=='__main__':raise SystemExit(main())

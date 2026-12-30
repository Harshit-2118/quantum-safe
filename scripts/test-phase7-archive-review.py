"""Cold reviewer uses original Phase7 tools only. All mutations are disposable.
No target source is executed; no candidate validator substituted.
"""
import argparse, collections, hashlib, json, pathlib, subprocess, sys, warnings, zipfile
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
digest=lambda mapping:sha(canon({k:sha(v) for k,v in mapping.items()}))
load=lambda x:json.loads(x)
def jsonl(xs):return b''.join(canon(x)+b'\n' for x in xs)
def rows(b):return [load(x) for x in b.splitlines() if x.strip()]
def bytes_map(path):
    return {p.relative_to(path).as_posix():p.read_bytes() for p in path.rglob('*') if p.is_file()}
class Reviewer:
    def __init__(self,kit,archive,out):
        self.kit,self.archive,self.out=map(lambda x:P(x).resolve(),(kit,archive,out))
        self.out.mkdir(exist_ok=False)
        self.base=load((self.kit/'base.json').read_bytes())
        self.original=sha(self.archive.read_bytes())
        self.hashes={name:h for h,name in (x.split('  ',1) for x in (self.kit/'SHA256SUMS').read_text().splitlines())}
        with zipfile.ZipFile(self.archive) as z:
            self.members={name:z.read(name) for name in z.namelist()}
        self.m=load(self.members['manifest.json'])
        self.checks=[]
    def check(self,id,ok,observed):
        self.checks.append(dict(id=id,state='pass' if ok else 'fail',observed=observed))
    def run(self,*args):
        p=subprocess.run([sys.executable,'-I','-B',str(self.kit/'tools/accuracy.py'),*map(str,args)],capture_output=True,text=True,timeout=240)
        return p.returncode,p.stdout,p.stderr
    def intact(self):
        return sha(self.archive.read_bytes())==self.original and all(sha((self.kit/n).read_bytes())==h for n,h in self.hashes.items())
    def verify_structure(self):
        code,out,err=self.run('verify')
        self.check('initial-integrity',code==0 and self.intact(),{'exit':code,'inputFiles':len(self.hashes)})
        base_dir=self.out/'baseline'
        code,out,err=self.run('init',base_dir)
        bm=bytes_map(base_dir)
        self.check('rollback-fresh-source',code==0 and {k:sha(v) for k,v in bm.items()}==self.base['files'] and digest(bm)==self.m['before'],{'exit':code,'files':len(bm),'tree':digest(bm)})
        cand={}
        cand.update(bm)
        good=True
        for row in self.m['files']:
            name=row['path']
            good=good and (sha(bm[name]) if name in bm else None)==row['before']
            if row['after'] is None:cand.pop(name,None)
            else:
                v=self.members['changes/'+name];good=good and sha(v)==row['after'];cand[name]=v
        self.check('independent-before-after',good and digest(cand)==self.m['after'],{'changed':len(self.m['files']),'candidate':len(cand),'tree':digest(cand)})
        self.check('archive-hash-recount',set(self.m['hashes'])==set(self.members)-{'manifest.json'} and all(sha(self.members[k])==v for k,v in self.m['hashes'].items()),{'members':len(self.members)-1})
        rebuild=self.out/'reviewed'
        code,_,_=self.run('review',self.archive,rebuild,'phase7-cold-review-A')
        if code!=0:
            self.check('40-37',False,{'exit':code});return
        live=bytes_map(rebuild/'candidate')
        self.check('40-37',live==cand and digest(live)==self.m['after'],{'exit':code,'files':len(live),'tree':digest(live)})
        # Actual inverse applied to a separate in-memory reconstruction and saved
        # as hashes only; no original source content enters report.
        rolled=dict(live)
        for row in self.m['files']:
            n=row['path']
            if row['before'] is None:rolled.pop(n,None)
            else:rolled[n]=bm[n]
        self.check('40-36',rolled==bm and digest(rolled)==self.m['before'],{'files':len(rolled),'tree':digest(rolled),'inverseApplied':True})
        plan=load((rebuild/'review-plan.json').read_bytes())
        ledger=rows(self.members['tasks.jsonl']); gates=rows(self.members['gates.jsonl'])
        flags=[r['id'] for r in ledger if r['state']!='pass' or r.get('first')!=r.get('observed')]
        bytrack=collections.defaultdict(list)
        for r in ledger:
            if r['state']=='pass':bytrack[r['id'][:2]].append(r['id'])
        sample=[min(ids,key=lambda i:sha((plan['seed']+plan['tree']+i).encode())) for _,ids in sorted(bytrack.items())]
        self.check('review-flag-recount',plan['reviewAll']==flags,{'flags':len(flags)})
        self.check('review-sample-recount',plan['sample']==sample,{'sampleSize':len(sample)})
        self.check('review-gate-recount',set(plan['nonpassingGates'])=={g['id']for g in gates if g['status']!='pass'},{'nonpassing':sum(g['status']!='pass' for g in gates)})
        rebuild2=self.out/'reviewed-B'
        code,_,_=self.run('review',self.archive,rebuild2,'phase7-cold-review-B')
        live2=bytes_map(rebuild2/'candidate') if code==0 else {}
        self.check('40-40',code==0 and live2==live and self.intact(),{'exit':code,'files':len(live2),'tree':digest(live2),'inputUnchanged':self.intact()})
    def mutate(self,id,fn,expected,rehash=True,duplicate=None):
        m=dict(self.members);fn(m)
        if rehash:
            man=load(m['manifest.json'])
            man['hashes']={n:sha(b) for n,b in m.items() if n!='manifest.json'}
            m['manifest.json']=canon(man)
        zip_path=self.out/f'{id}.zip'; dest=self.out/f'reject-{id}'
        sentinel=self.out/f'{id}.canary';sentinel.write_text('unchanged')
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(zip_path,'x',zipfile.ZIP_DEFLATED) as z:
                for name,content in m.items():z.writestr(name,content)
                if duplicate:z.writestr(duplicate,m[duplicate])
        before=sha(zip_path.read_bytes())
        code,_,err=self.run('review',zip_path,dest,'tamper')
        self.check(id,code!=0 and expected in err and not dest.exists() and sentinel.read_text()=='unchanged' and sha(zip_path.read_bytes())==before and self.intact(),{'exit':code,'expectedRejectionObserved':expected in err,'destinationAbsent':not dest.exists(),'originalUnchanged':self.intact()})
    def tamper(self):
        def manifest(m,fn):
            x=load(m['manifest.json']);fn(x);m['manifest.json']=canon(x)
        def evidence(m,name,fn):
            x=rows(m[name]);fn(x);m[name]=jsonl(x)
        target=next(n for n in self.members if n.startswith('changes/'))
        self.mutate('tamper-baseline-id',lambda m:manifest(m,lambda x:x.update(base='snapshot-'+'f'*64)),'wrong baseline')
        self.mutate('tamper-baseline-digest',lambda m:manifest(m,lambda x:x.update(before='f'*64)),'wrong baseline')
        self.mutate('tamper-content-hash',lambda m:m.update({target:m[target]+b'\n'}),'member hash mismatch',False)
        self.mutate('tamper-missing-content',lambda m:m.pop(target),'changes/')
        self.mutate('tamper-duplicate-entry',lambda m:None,'collision',duplicate=target)
        self.mutate('tamper-case-alias',lambda m:m.update({target.upper():b'canary'}),'collision')
        self.mutate('tamper-traversal',lambda m:m.update({'../canary.txt':b'canary'}),'unsafe component')
        def protected(m):
            path='package.json';b=b'{}';m['changes/'+path]=b
            manifest(m,lambda x:x['files'].append(dict(path=path,before=self.base['files'][path],after=sha(b))))
        self.mutate('tamper-protected-path',protected,'outside Phase 7 ownership')
        self.mutate('tamper-extra-evidence',lambda m:m.update({'extra.txt':b'extra inert data'}),'unexpected members')
        self.mutate('tamper-suite-hash',lambda m:evidence(m,'batches.jsonl',lambda x:x[0].update(suiteSha256='a'*64)),'bad suite')
        self.mutate('tamper-stale-tree',lambda m:evidence(m,'batches.jsonl',lambda x:x[0].update(tree='a'*64)),'stale batch')
        self.mutate('tamper-duplicate-json',lambda m:m.update({'manifest.json':b'{"base":"bad",'+m['manifest.json'][1:]}),'duplicate JSON field',False)
        self.mutate('tamper-missing-metric',lambda m:evidence(m,'metrics.jsonl',lambda x:x.pop()),'missing or duplicate metrics')
        self.mutate('tamper-missing-gate',lambda m:evidence(m,'gates.jsonl',lambda x:x.__setitem__(slice(None),[r for r in x if r['id']!='strict'])),'incomplete gate list')
        self.mutate('tamper-duplicate-task',lambda m:evidence(m,'tasks.jsonl',lambda x:x.append(dict(x[0]))),'unknown/duplicate')
        def reuse(m):
            x=rows(m['tasks.jsonl']); p=[r for r in x if r['state']=='pass']
            if len(p)<2:raise RuntimeError('need two passing cases')
            p[1].update(batch=p[0]['batch'],test=p[0]['test']);m['tasks.jsonl']=jsonl(x)
        self.mutate('40-38',reuse,'missing or reused proof')
        # Explicit unavailable receipt must not become a qualified pass.
        def unavailable(m):
            x=rows(m['batches.jsonl'])
            b=next(v for v in x if v['exit']==0)
            b['tests'][next(iter(b['tests']))]='fail'
            m['batches.jsonl']=jsonl(x)
        self.mutate('40-39',unavailable,'false green batch')
    def save(self):
        (self.out/'checks.jsonl').write_bytes(jsonl(self.checks))
        print(json.dumps({'checks':len(self.checks),'pass':sum(x['state']=='pass' for x in self.checks),'fail':[x['id'] for x in self.checks if x['state']!='pass']}))
def main():
    a=argparse.ArgumentParser();a.add_argument('kit');a.add_argument('archive');a.add_argument('out');a.add_argument('--structure-only',action='store_true');a.add_argument('--tamper-only',action='store_true');x=a.parse_args()
    r=Reviewer(x.kit,x.archive,x.out)
    try:
        if not x.tamper_only:r.verify_structure()
        if not x.structure_only:r.tamper()
    finally:r.save()
    return int(not r.checks or any(x['state']!='pass' for x in r.checks))
if __name__=='__main__':raise SystemExit(main())

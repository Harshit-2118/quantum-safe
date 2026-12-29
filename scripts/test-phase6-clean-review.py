#!/usr/bin/env python3
"""External cold reviewer; only original handoff and incremental return are inputs.
Runs the ORIGINAL validator, never a validator supplied by the candidate.
All mutation copies and output paths must be fresh and disposable.
"""
import argparse, hashlib, json, pathlib, subprocess, sys, zipfile, warnings, os, platform, collections, time
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
jsonl=lambda xs:b''.join(canon(x)+b'\n' for x in xs)
rows=lambda b:[json.loads(x) for x in b.splitlines() if x.strip()]
digest=lambda x:sha(canon(x))
class Review:
 def __init__(self,kit,archive,out):
  self.kit,self.archive,self.out=map(lambda p:P(p).resolve(),(kit,archive,out))
  if self.out.exists(): raise ValueError('fresh output required')
  self.out.mkdir()
  self.known={n: h for h,n in (self.kit/'SHA256SUMS').read_text().splitlines() and (line.split('  ',1) for line in (self.kit/'SHA256SUMS').read_text().splitlines())}
  self.base=json.loads((self.kit/'base.json').read_bytes())
  self.original=self.archive.read_bytes()
  with zipfile.ZipFile(self.archive) as z:self.members={i.filename:z.read(i) for i in z.infolist()}
  self.manifest=json.loads(self.members['manifest.json'])
  self.checks=[]
 def check(self,id,condition,observed):
  self.checks.append(dict(id=id,ok=bool(condition),observed=str(observed)))
 def run(self,*args):
  r=subprocess.run([sys.executable,'-I','-B',str(self.kit/'tools/accuracy.py'),*map(str,args)],capture_output=True,text=True,timeout=180)
  return r.returncode,r.stdout,r.stderr
 def intact(self):
  return all(sha((self.kit/n).read_bytes())==h for n,h in self.known.items()) and sha(self.archive.read_bytes())==sha(self.original)
 def mapping(self,root):
  return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob('*') if p.is_file()}
 def mutate(self,k,changes,expect,rehash=True,extra=()):
  m=dict(self.members); changes(m)
  if rehash:
   j=json.loads(m['manifest.json']);j['hashes']={n:sha(b) for n,b in m.items() if n!='manifest.json'};m['manifest.json']=canon(j)
  target=self.out/f'mutation-{k}.zip';dest=self.out/f'reject-{k}'
  sentinel=self.out/f'canary-{k}.txt';sentinel.write_text('unchanged harmless canary')
  with warnings.catch_warnings():
   warnings.simplefilter('ignore',UserWarning)
   with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
    for n,b in [*m.items(),*extra]:z.writestr(n,b)
  before=sha(target.read_bytes())
  code,stdout,err=self.run('review',target,dest,'tamper')
  self.check(f'46-{(k*2)-1:02}',code!=0 and expect in err,f'exit {code}, expected rejection {expect}; '+('matched' if expect in err else 'not matched'))
  self.check(f'46-{k*2:02}',not dest.exists() and sentinel.read_text()=='unchanged harmless canary' and sha(target.read_bytes())==before and self.intact(),'fresh destination absent; canary, mutation, original archive and all original kit hashes unchanged')
 def tamper(self):
  def manifest(m,fn):
   x=json.loads(m['manifest.json']);fn(x);m['manifest.json']=canon(x)
  targets=[n for n in self.members if n.startswith('changes/')]
  target=targets[0]
  self.mutate(1,lambda m:manifest(m,lambda x:x.update(base='0'*40)),'wrong baseline')
  self.mutate(2,lambda m:m.update({target:m[target]+b'\n'}),'member hash mismatch',False)
  self.mutate(3,lambda m:m.pop(target),'changes/')
  self.mutate(4,lambda m:None,'collision',extra=((target,self.members[target]),))
  self.mutate(5,lambda m:m.update({target.upper():b'canary'}),'collision')
  self.mutate(6,lambda m:m.update({'../canary-traversal.txt':b'canary'}),'unsafe component')
  def nonruntime(m):
   n='scripts/phase6-safe-sentinel.bin';b=b'inert data, not executable'
   m['changes/'+n]=b
   manifest(m,lambda x:x['files'].append(dict(path=n,before=None,after=sha(b))))
  self.mutate(7,nonruntime,'unsupported file')
  self.mutate(8,lambda m:m.update({'gates.jsonl':jsonl(rows(m['gates.jsonl'])[1:])}),'incomplete gate list')
  def stale(m):
   r=rows(m['batches.jsonl']);r[0]['suiteSha256']='f'*64;m['batches.jsonl']=jsonl(r)
  self.mutate(9,stale,'bad suite')
  def reuse(m):
   r=rows(m['tasks.jsonl']);passing=[x for x in r if x['state']=='pass'];passing[1].update(batch=passing[0]['batch'],test=passing[0]['test']);m['tasks.jsonl']=jsonl(r)
  self.mutate(10,reuse,'reused proof')
  self.mutate(11,lambda m:m.update({'manifest.json':b'{"base":"bad",'+m['manifest.json'][1:]}),'duplicate JSON field',False)
  def mismatch(m):
   r=rows(m['batches.jsonl']);r[0]['tree']='f'*64;m['batches.jsonl']=jsonl(r)
  self.mutate(12,mismatch,'stale batch')
 def structural(self):
  code,_,_=self.run('verify');self.check('47-01',code==0 and self.intact(),'original kit verification and archive identity')
  baseline=self.out/'baseline'
  code,_,_=self.run('init',baseline);bm=self.mapping(baseline)
  self.check('47-02',code==0 and len(bm)==1195 and bm==self.base['files'],f'{len(bm)} independently hashed baseline paths')
  dest=self.out/'reviewed';code,_,_=self.run('review',self.archive,dest,'phase6-cold-review-A')
  self.check('47-03',code==0 and (dest/'candidate').is_dir(),f'original trusted review exit {code}')
  if code:raise ValueError('original review rejected archive')
  plan=json.loads((dest/'review-plan.json').read_bytes());cm=self.mapping(dest/'candidate')
  expected=dict(bm)
  for r in self.manifest['files']:
   n=r['path']
   if r['after'] is None:expected.pop(n)
   else:expected[n]=r['after']
  self.check('47-04',all((bm.get(r['path'])==r['before'] and cm.get(r['path'])==r['after']) for r in self.manifest['files']),f'{len(self.manifest["files"])} exact before/after changed paths')
  code,output,_=self.run('tree',dest/'candidate')
  self.check('47-05',code==0 and output.strip()==self.manifest['after'],'original collector tree '+output.strip())
  self.check('47-06',digest(cm)==self.manifest['after'],'independent canonical path digest '+digest(cm))
  self.check('47-07',cm==expected,f'{len(cm)} files; manifest applied independently without candidate source execution')
  self.check('47-08',len(cm)==len(expected) and all(sha(self.members['changes/'+r['path']])==cm[r['path']] for r in self.manifest['files'] if r['after']),f'{sum(r["after"] is not None for r in self.manifest["files"])} archived changed contents mapped byte-exactly')
  rollback=self.out/'rollback'
  code,_,_=self.run('init',rollback)
  self.check('47-21',code==0 and self.run('tree',rollback)[1].strip()==self.manifest['before'],'fresh original rollback digest')
  rm=self.mapping(rollback)
  self.check('47-22',rm==bm and all(r['path'] not in rm for r in self.manifest['files'] if r['before'] is None),f'{len(rm)} rollback file digests and absence of additions')
  ledger=rows(self.members['tasks.jsonl']);gates=rows(self.members['gates.jsonl'])
  flagged=[r['id'] for r in ledger if r['state']!='pass' or r.get('first')!=r.get('observed')]
  self.check('48-01',plan['reviewAll']==flagged,f'{len(flagged)} nonpassing or changed IDs indexed')
  bytrack=collections.defaultdict(list)
  for r in ledger:
   if r['state']=='pass':bytrack[r['id'][:2]].append(r['id'])
  sample=[min(ids,key=lambda i:sha((plan['seed']+plan['tree']+i).encode())) for _,ids in sorted(bytrack.items())]
  self.check('48-02',plan['sample']==sample,f'{len(sample)} independently recomputed seeded track samples')
  self.check('48-03',self.run('verify')[0]==0,'fast original verify repeated')
  dest2=self.out/'fast-review';c,_,_=self.run('review',self.archive,dest2,'phase6-cold-review-B')
  self.check('48-04',c==0 and self.mapping(dest2/'candidate')==cm,'second fresh original review with separate seed; all paths match')
  self.check('48-09',set(plan['nonpassingGates'])=={g['id'] for g in gates if g['status']!='pass'},f'{len(plan["nonpassingGates"])} nonpassing gates match independent recount')
  self.check('48-10',set(r['id'] for r in ledger if r['state']!='pass')<=set(plan['reviewAll']),'all unresolved outcomes included in original review-plan index')
  self.check('48-23',set(self.manifest['hashes'])==set(self.members)-{'manifest.json'} and all(sha(self.members[n])==h for n,h in self.manifest['hashes'].items()),f'{len(self.members)-1} archive member hashes independently verified (rehearsal only)')
  self.check('48-24',self.intact() and self.mapping(dest2/'candidate')==expected,'repeated cold reconstruction is deterministic (rehearsal only)')
 def save(self):
  (self.out/'checks.jsonl').write_bytes(jsonl(self.checks))
  print('review checks',len(self.checks),'pass',sum(r['ok'] for r in self.checks))
  for r in self.checks:
   if not r['ok']: print('FAIL',r['id'],r['observed'])
def main():
 a=argparse.ArgumentParser();a.add_argument('kit');a.add_argument('archive');a.add_argument('output');a.add_argument('--tamper-only',action='store_true');a.add_argument('--structure-only',action='store_true');x=a.parse_args()
 r=Review(x.kit,x.archive,x.output)
 try:
  if not x.structure_only:r.tamper()
  if not x.tamper_only:r.structural()
 finally:r.save()
 return int(not all(c['ok'] for c in r.checks))
if __name__=='__main__':raise SystemExit(main())

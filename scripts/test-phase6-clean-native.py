#!/usr/bin/env python3
"""Cold, offline scanner replay on an original-validator reconstructed copy.
No target source execution. Supplied parser kit only; ordinary CLI uses the
Node type-stripping adapter, never presented as installed tsx qualification.
"""
import argparse, hashlib, json, os, pathlib, shutil, stat, subprocess, sys, tempfile, time, zipfile
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
canon=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def mapfiles(root):
 return {p.relative_to(root).as_posix():sha(p.read_bytes()) for p in root.rglob('*') if p.is_file() and 'node_modules' not in p.relative_to(root).parts and '__pycache__' not in p.relative_to(root).parts}
def extract(archive,dest,allowed_prefix=None):
 with zipfile.ZipFile(archive) as z:
  infos=z.infolist()
  if len(infos)>5000 or sum(i.file_size for i in infos)>128*1024**2:raise ValueError('archive budget')
  seen=set()
  for i in infos:
   n=i.filename;parts=n.split('/')
   if any(not p or p in ('.','..') or '\\' in p or ':' in p or any(ord(x)<32 for x in p) for p in parts) or n.casefold() in seen or stat.S_IFMT(i.external_attr>>16) not in (0,stat.S_IFREG) or i.flag_bits&1 or any(any(x in p.lower() for x in ('holdout','freeze')) for p in parts):raise ValueError('unsafe archive name')
   if allowed_prefix and not n.startswith(allowed_prefix):raise ValueError('unexpected prefix')
   seen.add(n.casefold());p=dest/n;p.parent.mkdir(parents=True,exist_ok=True)
   with p.open('xb') as f:f.write(z.read(i))
class Native:
 def __init__(self,a):
  self.kit,self.cold,self.out=[P(v).resolve() for v in (a.kit,a.cold,a.output)]
  self.out.mkdir();self.ref=self.out/'reference';self.ref.mkdir()
  expected=dict((n,h) for h,n in (l.split('  ',1) for l in (self.kit/'SHA256SUMS').read_text().splitlines()))
  if not all(sha((self.kit/n).read_bytes())==h for n,h in expected.items()):raise ValueError('original kit changed')
  self.candidate=self.cold/'reviewed/candidate';self.baseline=self.cold/'baseline';self.rollback=self.cold/'rollback'
  self.tree=json.loads((self.cold/'reviewed/review-plan.json').read_bytes())['tree']
  self.base_tree=sha(canon(json.loads((self.kit/'base.json').read_bytes())['files']))
  self.checks=[];self.processes=[]
  self.cwd=self.candidate
  self.node=shutil.which('node');self.py=sys.executable
  self.fixture=self.out/'fixtures';self.fixture.mkdir()
  extract(self.kit/'development-reference.zip',self.ref)
  self.temp=self.out/'process-home';self.temp.mkdir()
  for root in (self.baseline,self.candidate,self.rollback):
   extract(self.ref/'parser-kit.zip',root,'node_modules/')
  self.initial={str(p):mapfiles(p) for p in (self.baseline,self.candidate,self.rollback)}
  if sha(canon(self.initial[str(self.candidate)]))!=self.tree or any(sha(canon(self.initial[str(p)]))!=self.base_tree for p in (self.baseline,self.rollback)):raise ValueError('cold tree mismatch')
  sys.path.insert(0,str(self.baseline/'scripts'))
  import parity_provenance,parity_runner,parity_matching
  self.provenance,self.runner,self.matcher=parity_provenance,parity_runner,parity_matching
  self.manifest=self.provenance.validate_manifest(self.ref)
  for root in (self.baseline,self.candidate,self.rollback):self.runner.kit_identity(self.ref,root)
 def check(self,id,ok,observed):
  self.checks.append(dict(id=id,ok=bool(ok),observed=str(observed)))
 def invoke(self,id,argv,root=None,timeout=180):
  root=root or self.candidate
  def cmdarg(x):return str(x).replace(str(self.out),'<output>').replace(str(self.cold),'<cold>')
  env=self.runner.safe_env(root,root,P(self.node).resolve(),P(self.py).resolve(),self.temp)
  raw=self.runner.run_bounded(list(map(str,argv)),cwd=root,env=env,timeout=timeout)
  self.processes.append(dict(id=id,command=[cmdarg(x) for x in argv],exit=raw['exit'],timeout=raw['timedOut'],overflow=raw['overflow'],stdoutSha256=sha(raw['stdout']),stderrSha256=sha(raw['stderr']),timingMs=raw['timingMs']))
  return raw
 def cli(self,id,fixture,extra=(),root=None):
  return self.invoke(id,[self.node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',fixture,'--format','json',*extra],root)
 def run_scale(self):
  mixed=self.fixture/'mixed';mixed.mkdir()
  for n,b in {'a.js':"import {createHash} from 'node:crypto'; createHash('sha256');\n",'a.ts':"import {createHash as h} from 'node:crypto'; h('sha512');\n",'a.py':"import hashlib\nhashlib.sha256(b'x')\n"}.items():(mixed/n).write_text(b)
  args=['--python-syntax',self.py]
  report=self.cli('mixed-public-cli',mixed,args)
  x=json.loads(report['stdout'])
  self.check('47-15',report['exit']==0 and x['summary']['totalFindings']>0,'mixed ordinary CLI exit zero and nonempty inventory')
  mix=self.cli('mixed-scale',mixed,['--scale-project','--scale-summary',*args]);m=json.loads(mix['stdout'])
  self.check('47-16',mix['exit']==0 and all(m['languages'][l]['graphAnalyzed']==1 for l in ('python','javascript','typescript')),'mixed opt-in graph analyzed one file in each language')
  over=self.fixture/'scale';over.mkdir();secret='private-clean-review-0009';name=secret+'.js'
  for i in range(64):(over/f'inert{i:03}.js').write_text('export const v=1;\n')
  (over/name).write_text("import {createHash} from 'node:crypto'; createHash('sha256'); // "+secret+'\n')
  agg=self.cli('scale-summary',over,['--scale-project','--scale-summary']);a=json.loads(agg['stdout'])
  opaque=self.cli('scale-opaque',over,['--scale-project']);o=json.loads(opaque['stdout'])
  redact=self.cli('scale-redact',over,['--scale-project','--redact']);rr=json.loads(redact['stdout'])
  locations=[l for item in o['inventory'] for l in item['locations']]
  self.check('47-17',agg['exit']==0 and a['totals']['graphAnalyzed']==65 and a['totals']['graphAdmitted']==65 and not a['incomplete'],'65/65 graph analyzed, no incompleteness')
  self.check('47-18',a['totals']['withheld']==65 and a['privacyWithheld'] and locations and all(l['evidenceScope']=='metadata-only' and not l.get('dataFlow') and not l.get('sourceContext') for l in locations) and not o['provenance']['sourceFiles'],'65 withheld attribution and opaque facts metadata-only')
  self.check('47-19',all(r['exit']==0 and all(t.encode() not in r['stdout']+r['stderr'] for t in (secret,name,str(self.out))) for r in (agg,opaque,redact)),'all three public modes withhold marker, filename and absolute path')
  # Non-terminal output & extra flags refusal without writing any output.
  location=locations[0];target=self.out/'forbidden-public.json'
  lookup=self.invoke('private-lookup-nonterminal',[self.node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',over,'--scale-project','--lookup-private-site',location['id'],'--output',target])
  self.check('47-20',lookup['exit']==2 and not lookup['stdout'] and not target.exists() and lookup['stderr'].strip()==b'quantumsafe: Private scan or lookup refused or incomplete.','private lookup denied without output file; sanitized diagnostic')
  # Independently re-run protected report invariant suite (all critical privacy).
  p=self.invoke('critical-privacy-suite',[self.py,'-I','-B','scripts/test-scale-cli.py','--baseline',self.baseline,'--output',self.out/'privacy.jsonl',*[v for n in range(1,8) for v in ('--case',f'10-{n:02}')]],timeout=600)
  self.check('privacy-targeted',p['exit']==0,'seven original scale privacy cases exit '+str(p['exit']))
 def scrypt(self):
  ids={f'V3-R01-{i:04}' for i in range(35,39)}
  fs,labels,sources=self.matcher.load_population(self.ref);cw=self.matcher.load_crosswalk()
  rows=self.manifest;repo=next(x['repo'] for x in rows if x['id']=='R01');hash_=self.runner.sha(self.runner.canonical(rows))
  summaries={}
  for tag,root,tree in [('baseline',self.baseline,self.base_tree),('candidate',self.candidate,self.tree),('rollback',self.rollback,self.base_tree)]:
   node,py,identity=self.runner.local_tools(root,root,self.temp);identity.update(self.runner.kit_identity(self.ref,root))
   for mode,group in [('isolated',[x for x in rows if x['id']=='R01']),('project',[x for x in rows if x['repo']==repo])]:
    record=self.runner.run_one(self.ref,group,'source-inventory',mode,source_root=root,runtime_root=root,node=node,python=py,identity=identity,manifest_sha=hash_,tree=tree,timeout=120)
    keys={f['fileId'] for f in record['files']}
    run=self.matcher.build_run('source-inventory',mode,[record],{k:v for k,v in fs.items() if k in keys},{k:v for k,v in labels.items() if v['file'] in keys},{k:v for k,v in sources.items() if k in keys},cw)
    hits={x['id']:(x['state'],x['prediction']) for x in run['sites'] if x['id'] in ids}
    summaries[tag,mode]=(record['exit'],record['failure'],hits)
    self.processes.append(dict(id='scrypt-'+tag+'-'+mode,exit=record['exit'],failure=record['failure'],stdoutSha256=record['stdoutSha256'],stderrSha256=record['stderrSha256'],timingMs=record['timingMs'],sourceUnchanged=record['sourceDigestBefore']==record['sourceDigestAfter'],hits=hits))
  for mode in ('isolated','project'):
   valid=all(summaries[t,mode][1] is None and set(summaries[t,mode][2])==ids and all(x[0]=='exact' for x in summaries[t,mode][2].values()) for t in ('baseline','candidate','rollback'))
   equal=all(summaries[t,mode]==summaries['baseline',mode] for t in ('candidate','rollback'))
   self.check('47-23' if mode=='isolated' else '47-24',valid and equal,'same native source-inventory '+mode+' route: four R01 scrypt IDs and prediction IDs, baseline/candidate/restored equality')
  for root,label in ((self.rollback,'rollback'),(self.candidate,'candidate')):
   q=self.invoke('scrypt-regression-'+label,[self.py,'-I','-B','scripts/test-scrypt-defaults.py'],root)
   self.check('scrypt-regression-'+label,q['exit']==0,'original assigned 24 controls exit '+str(q['exit']))
 def suite(self,plan):
  # Only explicit scanner-owned suite paths supplied by operator, relative to reviewed candidate.
  # A positive exit is not deemed a specific control unless the plan names independently
  # verifiable actual per-case outputs; no task credit by script existence.
  for item in plan:
   rel=item['suite']
   if not rel.startswith('scripts/') or '..' in rel.split('/') or not (self.candidate/rel).is_file():raise ValueError('invalid suite path')
   argv=([self.py,'-I','-B',rel] if rel.endswith('.py') else [self.node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs',rel])
   args=[a.replace('<output>',str(self.out)).replace('<baseline>',str(self.baseline)).replace('<candidate>',str(self.candidate)) for a in item.get('args',[])]
   stdout=self.invoke('seam-'+item['id'],argv+args,timeout=600)
   self.check('seam-'+item['id'],stdout['exit']==0,'archived suite exit '+str(stdout['exit']))
 def save(self):
  (self.out/'checks.jsonl').write_bytes(b''.join(canon(r)+b'\n' for r in self.checks))
  (self.out/'processes.jsonl').write_bytes(b''.join(canon(r)+b'\n' for r in self.processes))
  print('native cold checks',len(self.checks),'passed',sum(r['ok'] for r in self.checks),'processes',len(self.processes))
  for r in self.checks:
   if not r['ok']: print('FAIL',r['id'],r['observed'])
def main():
 a=argparse.ArgumentParser();a.add_argument('kit');a.add_argument('cold');a.add_argument('output');a.add_argument('--suite-plan',type=P);x=a.parse_args()
 r=Native(x)
 try:
  r.run_scale();r.scrypt();r.suite(json.loads(x.suite_plan.read_bytes()) if x.suite_plan else [])
  r.check('48-17',all(mapfiles(P(p))==m for p,m in r.initial.items()),'all three scope trees remain byte-exact after offline parser replay')
  r.check('48-18',all(r.runner.kit_identity(r.ref,root)['typescript']=='5.9.3' for root in (r.baseline,r.candidate,r.rollback)),'pinned supplied runtime bytes successfully verified for Linux adapter')
 finally:r.save()
 return int(not all(c['ok'] for c in r.checks))
if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Cold reviewer owner handoff: exact approved source corrections and original
operator tool commands on reconstructed archive, no integrator raw inputs.
"""
import argparse,collections,hashlib,json,pathlib,subprocess,sys,zipfile
P=pathlib.Path
sha=lambda x:hashlib.sha256(x).hexdigest()
canon=lambda x:json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def main():
 p=argparse.ArgumentParser()
 p.add_argument('kit',type=P);p.add_argument('archive',type=P);p.add_argument('cold',type=P);p.add_argument('native',type=P);p.add_argument('output',type=P);p.add_argument('--mode',choices=('all','sites','operator'),default='all');a=p.parse_args()
 kit,archive,cold,native,out=[x.resolve() for x in (a.kit,a.archive,a.cold,a.native,a.output)]
 out.mkdir();checks=[];replays=[]
 baseline,candidate=cold/'baseline',cold/'reviewed/candidate'
 evidence=cold/'reviewed/evidence';plan=json.loads((cold/'reviewed/review-plan.json').read_bytes());base=json.loads((kit/'base.json').read_bytes())
 with zipfile.ZipFile(archive) as z:manifest=json.loads(z.read('manifest.json'))
 def check(id,ok,observed):checks.append(dict(id=id,ok=bool(ok),observed=observed))
 def run(*args):
  z=subprocess.run([sys.executable,'-I','-B',str(kit/'tools/accuracy.py'),*map(str,args)],capture_output=True,text=True,timeout=180)
  return z.returncode,z.stdout,z.stderr
 if a.mode in ('all','sites'):
  ref=native/'reference';temp=native/'process-home';sys.path.insert(0,str(baseline/'scripts'))
  import parity_runner as runner,parity_provenance as provenance
  mf=provenance.validate_manifest(ref);digest=runner.sha(runner.canonical(mf));project=next(r['repo'] for r in mf if r['id']=='R28')
  targets={(8432,8534,8482,8496):'V3-R28-0360',(13223,13325,13273,13287):'V3-R28-0365',(41800,41882,41848,41869):'V3-R28-0427'}
  def geometry(x):return tuple(x[f] for f in ('start','end','anchorStart','anchorEnd'))
  def target_rows(ps):return {targets[geometry(x)]:{k:x[k] for k in ('id','provider','family','operation','role','evidenceTier','uncertainty')} for x in ps if geometry(x) in targets}
  for mode,group in [('isolated',[r for r in mf if r['id']=='R28']),('project',[r for r in mf if r['repo']==project])]:
   data={}
   for key,root,tree in [('baseline',baseline,manifest['before']),('candidate',candidate,manifest['after'])]:
    node,py,ident=runner.local_tools(root,root,temp);ident.update(runner.kit_identity(ref,root))
    rec=runner.run_one(ref,group,'source-inventory',mode,source_root=root,runtime_root=root,node=node,python=py,identity=ident,manifest_sha=digest,tree=tree,timeout=120)
    preds=next(f['predictions'] for f in rec['files'] if f['fileId']=='R28');t=target_rows(preds);replays.append(dict(mode=mode,lane=key,exit=rec['exit'],failure=rec['failure'],reportSha256=rec['stdoutSha256'],sourceUnchanged=rec['sourceDigestBefore']==rec['sourceDigestAfter'],targets=t,predictionCount=len(preds)))
    data[key]=(rec,t,collections.Counter(canon(x) for x in preds if geometry(x) not in targets))
   br,bt,bo=data['baseline'];cr,ct,co=data['candidate']
   wanted={'V3-R28-0360','V3-R28-0365'}
   positive=set(bt)==wanted|{'V3-R28-0427'} and set(ct)==wanted and all(bt[k]['family']=='ECDH' and ct[k]['family']=='KDF API' and ct[k]['operation']=='kdf' and ct[k]['provider']==bt[k]['provider'] and ct[k]['evidenceTier']=='source-only' and ct[k]['uncertainty']=='provider-runtime-unverified' for k in wanted) and bt['V3-R28-0427']['operation']=='key-import'
   check('48-07' if mode=='isolated' else '48-08',positive and bo==co and br['failure'] is None and cr['failure'] is None and br['sourceDigestBefore']==cr['sourceDigestBefore'],f'approved R28 {mode}: two exact selectors downgraded ECDH to generic KDF, unsupported hybrid import withdrawn, all unrelated native predictions identical; source inventory exit baseline {br["exit"]}, candidate {cr["exit"]}')
 if a.mode in ('all','operator'):
  ledger=[json.loads(l) for l in (evidence/'tasks.jsonl').read_text().splitlines()]
  count=dict(collections.Counter(r['state'] for r in ledger));code,stdout,_=run('status',evidence/'tasks.jsonl')
  check('48-11',code==0 and len(ledger)==1152 and 'rows 1152' in stdout and 'missing 0' in stdout,f'original owner status actual exit {code}; {count}')
  # Different challenge: reviewed destination cannot be reused.
  before=sha((cold/'reviewed/review-plan.json').read_bytes());code,stdout,err=run('review',archive,cold/'reviewed','owner-existing-destination')
  check('48-12',code!=0 and 'review location already exists' in err and sha((cold/'reviewed/review-plan.json').read_bytes())==before,f'original review refuses existing destination, exit {code}, plan untouched')
  changed={r['path'] for r in manifest['files']}
  forbidden={'scripts/cli.ts','scripts/run-release-gates.py','scripts/run-unified-gates.py','src/lib/private-site-lookup.ts','package.json','tsconfig.json'}
  prohibited={n for n in changed if n in forbidden or n.startswith(('src/lib/python','src/app/','schemas/')) or n.startswith('src/') and n.endswith('.py')}
  protected={n for n in base['files'] if n in forbidden or n.startswith(('src/lib/python','src/app/','schemas/')) or n.startswith('src/') and n.endswith('.py')}
  check('48-19',not prohibited and all(sha((candidate/n).read_bytes())==base['files'][n] for n in protected),f'{len(protected)} explicitly frozen files byte-identical, no forbidden overlap; newer branch not exercised')
  # No parser upgrades/dependency churn or historical suite modification:
  nonproduction={n for n in changed if not n.startswith('src/')}
  originals=set(base['files'])
  check('48-20',not (nonproduction&originals),f'{len(nonproduction)} nonproduction changed paths are additions only; unchanged historical scripts cannot mask inherited failures')
 (out/'checks.jsonl').write_bytes(b''.join(canon(r)+b'\n' for r in checks));(out/'sites.jsonl').write_bytes(b''.join(canon(r)+b'\n' for r in replays))
 print('owner checks',sum(r['ok'] for r in checks),'/',len(checks))
 for r in checks:
  if not r['ok']:print('FAIL',r['id'])
 return int(not all(r['ok'] for r in checks))
if __name__=='__main__':raise SystemExit(main())

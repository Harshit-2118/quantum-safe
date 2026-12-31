#!/usr/bin/env python3
"""Normal optional source-inventory CLI replay for a deterministic exposed sample.
Uses only inert sealed inputs; no target imports or execution. Output is source-free.
"""
import hashlib,json,os,pathlib,subprocess,sys,tempfile

def sha(b):return hashlib.sha256(b).hexdigest()
root=pathlib.Path(sys.argv[1]).resolve(); fixture=pathlib.Path(sys.argv[2]);seal=json.load(open(sys.argv[3]));destination=pathlib.Path(sys.argv[4]);destination.mkdir(parents=True,exist_ok=False)
b=fixture.read_bytes();assert sha(b)==seal['truthAndFixturesSha256'];rows=json.loads(b)['rows']
# Fixed source-first sample: two conditions per role/language, balanced exposed structures,
# plus source-only direct lexical positive and wrong/opaque contextual companion.
ids={'40-21','41-01','42-05','43-13','44-24','45-09','46-01','47-25','48-01','49-05','50-13','51-09','52-24','53-13','54-25','55-01','56-24','57-01','58-05','59-13','60-01','61-09','62-01','63-25','64-01','65-05','66-13','67-09','68-24','69-13','70-25','71-01'}
selected=[r for r in rows if r['id'] in ids];assert len(selected)==len(ids) and all(r['split']=='exposed' for r in selected)
roleby={'hash':'digest','hmac':'mac','kdf':'key-derivation','verify':'verification'};familyby={'hash':'SHA-256','hmac':'HMAC-SHA256','kdf':'PBKDF2','verify':'Signature API'};opby={'hash':'digest','hmac':'mac','kdf':'kdf','verify':'verification'}
keys=['provider','family','operation','role','origin','evidenceTier']
env=os.environ.copy();env['QS_PHASE1_RUNTIME']=str(root);env['QS_PHASE1_SOURCE_ROOT']=str(root)
def summarize(r,report,mode):
 f=next((f for f in report['files'] if f['path']==r['main']),{});facts=f.get('facts',[])
 def site(loc,role,kind):
  if loc is None:return None
  ex={'provider':'node:crypto','family':'SHA-512' if kind=='sentinel' else familyby[role],'operation':'digest' if kind=='sentinel' else opby[role],'role':'digest' if kind=='sentinel' else roleby[role],'origin':'call','evidenceTier':'source-only'}
  exact=[x for x in facts if x['start']==loc['startByte'] and x['end']==loc['endByte'] and all(x.get(k)==ex[k] for k in keys)]
  overlap=[x for x in facts if x['start']<loc['endByte'] and x['end']>loc['startByte'] and x.get('provider')=='node:crypto' and x.get('origin')=='call']
  return {'exact':len(exact),'nativeOverlap':len(overlap)}
 return {'status':f.get('status'),'reasons':f.get('reasons',[]),'target':site(r['target'],r['role'],'target'),'sentinel':site(r['sentinel'],r['role'],'sentinel'),'contextual':site(r['contextualTarget'],r['role'],'contextual'),'factCount':len(facts)}
results=[]
for r in selected:
 folder=destination/'fixtures'/r['id'];folder.mkdir(parents=True)
 for p,s in r['files'].items():
  k=folder/p;k.parent.mkdir(parents=True,exist_ok=True);assert sha(s.encode())==r['fileDigests'][p];k.write_text(s,encoding='utf-8')
 for mode in ('project','isolated'):
  files=sorted(r['files']) if mode=='project' else [r['main']]
  cmd=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',str(root/'scripts/test-phase1-writer-loader.mjs'),str(root/'scripts/recovery-inventory.mjs'),'--root',str(folder),'--mode',mode]
  for p in files:cmd+=['--file',p]
  p=subprocess.run(cmd,env=env,capture_output=True,timeout=30); rr={'id':r['id'],'mode':mode,'exit':p.returncode,'inputDigest':sha(json.dumps({x:r['fileDigests'][x] for x in files},sort_keys=True).encode()),'stdoutDigest':sha(p.stdout)}
  try:report=json.loads(p.stdout);assert report['scope']=='local-source-only';rr['summary']=summarize(r,report,mode);rr['accepted']=p.returncode in (0,2)
  except (AssertionError,ValueError,KeyError,TypeError):rr.update(accepted=False,error='invalid-local-report')
  if mode=='project':
   q=subprocess.run(cmd+['--redact'],env=env,capture_output=True,timeout=30)
   try:
    rd=json.loads(q.stdout);assert rd['scope']=='restricted-source-only';rr['restrictedAccepted']=q.returncode in (0,2);rr['restrictedDigest']=sha(q.stdout);rr['restrictedExit']=q.returncode
   except (AssertionError,ValueError,KeyError,TypeError):rr['restrictedAccepted']=False
  results.append(rr)
(destination/'cli.jsonl').write_text(''.join(json.dumps(r,sort_keys=True)+'\n' for r in results));print(json.dumps({'rows':len(results),'accepted':sum(r['accepted'] for r in results),'restricted':sum(r.get('restrictedAccepted',False) for r in results)}));sys.exit(not all(r['accepted'] and (r['mode']!='project' or r['restrictedAccepted']) for r in results))

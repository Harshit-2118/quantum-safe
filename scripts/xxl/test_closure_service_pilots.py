"""Independent mixed-service acceptance through real scan, compare and review CLI.
Source fixtures never execute. Source facts are not framework runtime assertions.
"""
import argparse,collections,concurrent.futures,copy,hashlib,json,pathlib,subprocess,sys,tempfile,runpy
P=pathlib.Path;ap=argparse.ArgumentParser();ap.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);a=ap.parse_args();R=a.root.resolve();M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'));CLI=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')];C='QS_SERVICE_PRIVATE_MARKER_74'
def py(name):return f'import hashlib as h\nh.{name}({C!r}.encode())\n'
def js(name):return f'import {{createHash}} from "node:crypto";\ncreateHash("{name}").update({C!r});\n'
def mac(name):return f'import hmac,hashlib\nhmac.new(key,{C!r}.encode(),digestmod=hashlib.{name})\n'
def fake(lang,new):
 return {'python':f'class Lookalike:\n def {new}(self,x):return x\nLookalike().{new}("canary")\n','javascript':f'const fake={{createHash:x=>x}};fake.createHash("{new}");\n','typescript':f'const fake={{createHash:(x:string)=>x}};fake.createHash("{new}");\n','java':f'class Fake {{ static Object getInstance(String x){{return null;}} void f(){{ getInstance("{new}"); }} }}\n','go':f'// {new} is not a chosen version\n'}[lang]
django='from django.core.signing import Signer\nsigner=Signer()\n'
fast='from fastapi import FastAPI\nfrom httpx import AsyncClient\napp=FastAPI()\nclient=AsyncClient(verify=True)\n'
flask='from flask import Flask\napp=Flask(__name__)\n'
express='import express from "express";\nconst app=express();\n'
def java(alg):return f'import java.security.MessageDigest;\nclass Gateway {{ void run() throws Exception {{ MessageDigest md=MessageDigest.getInstance("{alg}"); md.digest(new byte[]{{1}}); }} }}\n'
def go(v):return f'package pilot\nimport "crypto/tls"\nfunc cfg() *tls.Config {{ return &tls.Config{{MinVersion:tls.VersionTLS{v}}} }}\n'
def pq(alg):return f'import {{generateKeyPairSync}} from "node:crypto";\ngenerateKeyPairSync("{alg}");\n'
def d(lang,fam,role='digest'):return (lang,fam,role)
plan=[
 (1,'django+node',{'django/app.py':django+py('sha1'),'node/api.mjs':js('sha256')},{'django/app.py':django+py('sha384'),'node/api.mjs':js('sha512')},'node/api.mjs',fake('javascript','sha512'),[d('python','SHA-1'),d('javascript','SHA-256')],[d('python','SHA-384'),d('javascript','SHA-512')]),
 (4,'fastapi+next',{'api/app.py':fast+py('sha1'),'web/app/actions.ts':'"use server";\n'+js('sha256')},{'api/app.py':fast+py('sha256'),'web/app/actions.ts':'"use server";\n'+js('sha384')},'web/app/actions.ts',fake('typescript','sha384'),[d('python','SHA-1'),d('typescript','SHA-256')],[d('python','SHA-256'),d('typescript','SHA-384')]),
 (7,'flask worker',{'worker.py':flask+mac('sha1')},{'worker.py':flask+mac('sha256')},'worker.py',fake('python','sha256'),[d('python','HMAC-SHA1','mac')],[d('python','HMAC-SHA256','mac')]),
 (10,'express api',{'server.mjs':express+js('sha1')},{'server.mjs':express+js('sha256')},'server.mjs',fake('javascript','sha256'),[d('javascript','SHA-1')],[d('javascript','SHA-256')]),
 (13,'java gateway',{'Gateway.java':java('SHA-1')},{'Gateway.java':java('SHA-256')},'Gateway.java',fake('java','SHA-256'),[d('java','SHA-1')],[d('java','SHA-256')]),
 (16,'go client',{'client.go':go('12')},{'client.go':go('13')},'client.go',fake('go','VersionTLS13'),[d('go','TLS','configuration')],[d('go','TLS','configuration')]),
 (19,'multi-root monorepo',{'services/a/app.py':py('sha1'),'services/b/app.mjs':js('sha256')},{'services/a/app.py':py('sha384'),'services/b/app.mjs':js('sha512')},'services/b/app.mjs',fake('javascript','sha512'),[d('python','SHA-1'),d('javascript','SHA-256')],[d('python','SHA-384'),d('javascript','SHA-512')]),
 (22,'serverless handler',{'handler.mjs':js('sha1')+'export const handler=()=>null;\n'},{'handler.mjs':js('sha384')+'export const handler=()=>null;\n'},'handler.mjs',fake('javascript','sha384'),[d('javascript','SHA-1')],[d('javascript','SHA-384')]),
 (25,'legacy + PQ declarations',{'legacy.py':py('sha1'),'keys.mjs':pq('ml-kem-768')},{'legacy.py':py('sha256'),'keys.mjs':pq('ml-kem-1024')},'keys.mjs','const fake={generateKeyPairSync:x=>x};fake.generateKeyPairSync("ml-kem-1024");\n',[d('python','SHA-1'),d('javascript','ML-KEM','key-generation')],[d('python','SHA-256'),d('javascript','ML-KEM','key-generation')])]
def run(args,out):
 try:q=subprocess.run(CLI+args+['--output',str(out)],cwd=R,capture_output=True,timeout=100)
 except subprocess.TimeoutExpired:return None,None,False
 raw=out.read_bytes() if out.exists() else b'';safe=C.encode() not in q.stdout+q.stderr+raw and str(out.parent).encode() not in q.stdout+q.stderr+raw and b'Traceback' not in q.stderr
 return q.returncode,json.loads(raw) if raw else None,safe
def scan(parent,name,files):
 t=parent/name;t.mkdir();s=t/'sources';s.mkdir();roster=[]
 for path,source in files.items():
  f=s/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(source);roster.append({'path':path,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()})
 m=t/'manifest.json';m.write_text(json.dumps({'version':1,'files':roster}));o=t/'report.json';rc,r,safe=run(['scan','--manifest',str(m),'--data-root',str(s),'--local','--cbom'],o)
 return o,rc,r,safe
def selected(x,expected,other):
 if not x:return False
 obs=collections.Counter((r['language'],r['family'],r['operation']) for r in x['inventory']['components'] if r['kind']=='operation' and (r['evidence'] in ('bound-call','conditional-call') or r['language']=='java' and r['evidence']=='unknown'))
 ex=collections.Counter(expected)
 return all(obs[k]==v for k,v in ex.items()) and not any(obs[k] for k in set(other)-set(expected))
def boundary(x):
 return bool(x and x['inventory']['humanReview']=='pending' and x['inventory']['deploymentEvidence']=='not-collected' and x['inventory']['score'] is None and M['read_cbom'](x))
def checks(case,p):
 ix,name,base,after,wrong,suffix,bexp,aexp=case;t=p/str(ix);t.mkdir();mis=base|{wrong:base[wrong]+suffix};partial={k:v for k,v in after.items() if k!=wrong}
 # One-file scenario loses required primary input but keeps a benign peer and explicit syntax uncertainty.
 if not partial:partial={'other.py':'def invalid(\n'}
 scans={k:scan(t,k,v) for k,v in [('before',base),('intended',after),('misleading',mis),('partial',partial),('restored',after)]}
 def compare(left,right,label):
  return run(['compare',str(scans[left][0]),str(scans[right][0])],t/(label+'.json'))
 cb=compare('before','intended','forward');cr=compare('intended','before','reverse');cm=compare('before','misleading','misleading');cp=compare('intended','partial','partial-diff')
 def selection(state,v):
  ok=selected(v[2],bexp if state in ('before','misleading') else aexp,bexp+aexp)
  if ix==25 and v[2] and state!='partial':
   params=[r['parameter'] for r in v[2]['inventory']['components'] if r['kind']=='operation' and r['family']=='ML-KEM' and r['operation']=='key-generation' and r['evidence']=='bound-call']
   ok=ok and params==['ML-KEM-768' if state in ('before','misleading') else 'ML-KEM-1024']
  return ok
 snapshots={k:{'exit':v[1],'status':v[2]['inventory']['status'] if v[2] else 'unavailable','privacy':v[3],'selected':selection(k,v)} for k,v in scans.items()}
 known=all(boundary(v[2]) and v[3] for v in scans.values() if v[2])
 def reversal():
  f,z=cb[1],cr[1]
  if not f or not z or cb[0]!=0 or cr[0]!=0:return False
  key=lambda v:json.dumps({k:v[k] for k in v if k not in ('before','after','delta')},sort_keys=True)
  return bool(f['changes']) and {key(v):(v['before'],v['after'],v['delta']) for v in f['changes']}=={key(v):(v['after'],v['before'],-v['delta']) for v in z['changes']} and f['scopeIdentity']==z['scopeIdentity']=='unverified-operator-must-confirm' and (ix!=25 or {(v['parameter'],v['delta']) for v in f['changes'] if v['family']=='ML-KEM'}=={('ML-KEM-768',-1),('ML-KEM-1024',1)})
 def review():
  if not scans['before'][2] or not scans['intended'][2]:return False
  x=scans['before'][2]['inventory'];r=next((v for v in x['components'] if v['kind']=='operation'),None)
  if not r:return False
  records=t/'records.json';records.write_text(json.dumps([{'reportDigest':M['digest'](x),'component':r['id'],'scope':'source-document','decision':'acknowledged','owner':'security','expires':'2030-01-01'}]))
  rc,y,s=run(['review-check',str(scans['intended'][0]),'--records',str(records),'--today','2027-01-01','--local'],t/'review-out.json')
  return bool(rc==(0 if scans['intended'][2]['inventory']['status']=='complete' else 2) and y and y['unmatchedRecords']==1 and not y['releaseApproval'] and s)
 def hidden():
  if not scans['intended'][2]:return False
  rc,x,safe=run(['export',str(scans['intended'][0])],t/'restricted.json')
  return bool(rc==(0 if scans['intended'][2]['inventory']['status']=='complete' else 2) and x and safe and x['inventory']['disclosure']=='restricted' and x['inventory']['sourceIdentity'] is None and all(v.get('position') is None for v in x['inventory']['components']))
 good=known and hidden();available=ix!=16
 normal=good and snapshots['before']['selected'] and snapshots['intended']['selected'] and reversal() and review()
 mis_selected=snapshots['before']['selected'] and snapshots['misleading']['selected']
 misleading=good and mis_selected and cm[1] and not any((v['language'],v['family'],v['operation']) in set(bexp+aexp) for v in cm[1]['changes'])
 recovered=good and cp[1] and cp[0]==2 and not cp[1]['coverageComparable'] and all(v['delta'] is None for v in cp[1]['changes']+cp[1]['graphChanges']) and scans['intended'][2]==scans['restored'][2] and snapshots['restored']['selected']
 out=[]
 for j,expected,ok in [(0,'exact selected operation substitution, reverse delta, stale review and redacted export',normal),(1,'wrong-owner lookalike preserves selected operation bins',misleading),(2,'missing-input comparison withholds direction; exact restored report replay',recovered)]:
  out.append({'id':f'74-{ix+j:02}','state':'skip' if not available else 'pass' if ok else 'fail','expected':expected,'observed':bool(ok),'service':name,'snapshot':snapshots,'comparisonExits':[cb[0],cr[0],cm[0],cp[0]],'reason':'native Go parser unavailable' if not available else ''})
 return out
with tempfile.TemporaryDirectory(prefix='qs-closure-service-')as td:
 with concurrent.futures.ThreadPoolExecutor(max_workers=2)as pool:rows=[v for group in pool.map(lambda x:checks(x,P(td)),plan) for v in group]
counts=dict(collections.Counter(v['state'] for v in rows));print(json.dumps({'rows':rows,'counts':counts},sort_keys=True));sys.exit(1 if counts.get('fail') else 2 if counts.get('skip') else 0)

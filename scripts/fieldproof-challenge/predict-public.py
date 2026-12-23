"""FieldProof270 first-look native prediction driver. Public plan only.
No sealed label path accepted, no scoring, no source snippets in output.
"""
import argparse,collections,concurrent.futures,hashlib,json,os,pathlib,re,runpy,shutil,subprocess,sys,tempfile,time
P=pathlib.Path;HERE=P(__file__).resolve().parent
PLAN_SHA="1b4f5ebacf73237ef33ec2d83abadf749a9fc9124244c4921fd543166d9bca8e"
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(x):return json.dumps(x,separators=(',',':'),ensure_ascii=False).encode()
def source_digest(c):return sha(canonical([[i,f['sha256']] for i,f in enumerate(c['files'],1)]))
def safe_path(s):
 return type(s)is str and 0<len(s)<512 and not s.startswith('/') and '\\' not in s and ':' not in s and not any(x in ('','.','..') for x in s.split('/')) and not any(ord(x)<32 for x in s)
def read_public(path):
 raw=path.read_bytes();assert sha(raw)==PLAN_SHA
 o=json.loads(raw);cs=o['cases'];assert o['version']==1 and len(cs)==111 and len({c['id'] for c in cs})==111
 for c in cs:
  assert re.fullmatch(r'FP270-D\d{3}',c['id']) and len(c['files'])<=129 and len({f['path'].casefold() for f in c['files']})==len(c['files'])
  for f in c['files']:assert safe_path(f['path']) and sha(f['source'].encode())==f['sha256'] and len(f['source'].encode())<=1024*1024
 return cs
def file_member(f,i,status,reason=None):
 return {'ordinal':i,'sha256':f['sha256'],'language':f['path'].rsplit('.',1)[-1],'status':status,'parserParsed':False,'reasonCodes':[reason] if reason else [],'observations':[],'textObservations':[],'coverage':None}
def row(c,status,reason,files=None,**kw):
 return {'id':c['id'],'language':c['language'],'requirements':c['requirements'],'sourceDigest':source_digest(c),'status':status,'reasonCodes':[reason] if reason else [],'files':files if files is not None else [file_member(f,i,status,reason) for i,f in enumerate(c['files'],1)],'settings':None,'checkerAudit':None,'capabilities':{},**kw}
def run_bounded(ns,args,timeout=60,output_limit=16*1024*1024):
 return ns['bounded_process'](args,timeout=timeout,output_limit=output_limit)
def source_root(c,folder):
 tree=folder/'synthetic-project';tree.mkdir()
 for f in c['files']:
  p=tree/f['path'];p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(f['source'].encode())
 manifest=folder/'manifest.json';manifest.write_text(json.dumps({'version':1,'files':[{'path':f['path'],'sha256':f['sha256']} for f in c['files']]}),encoding='utf8')
 return tree,manifest
def java_provider(api):
 # Worker schema validates exact closed API membership before receipt. Map to
 # provider owner, never arbitrary source identifiers or credentials.
 if not isinstance(api,str) or api=='unknown':return 'unknown'
 owners=('javax.crypto.Cipher','java.security.Signature','java.security.KeyPairGenerator','javax.crypto.KeyAgreement','java.security.MessageDigest','javax.crypto.Mac','javax.crypto.SecretKeyFactory','java.security.SecureRandom','javax.net.ssl.SSLContext','javax.net.ssl.SSLParameters','org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder','org.springframework.security.crypto.factory.PasswordEncoderFactories','org.springframework.security.oauth2.jwt.NimbusJwtDecoder','org.springframework.security.crypto.password.PasswordEncoder')
 return next((x for x in owners if api==x or api.startswith(x+'.')),'unknown')
def java_case(c,root,ns,java):
 if not java:return row(c,'unavailable','native-java-parser-unavailable')
 with tempfile.TemporaryDirectory(prefix='qs-first-look-java-') as td:
  p=P(td).resolve();tree,manifest=source_root(c,p);out=p/'result.json';start=time.monotonic()
  args=[sys.executable,'-I','-S','-B',str(root/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(manifest),'--data-root',str(tree),'--output',str(out),'--java',java]
  try:
   _,rc=run_bounded(ns,args,timeout=35,output_limit=65536)
   if rc not in (0,2) or not out.is_file() or out.stat().st_size>16*1024*1024:return row(c,'partial','java-invalid-receipt')
   obj=json.loads(out.read_bytes());rr=obj['files']
   if len(rr)!=len(c['files']) or [x['ordinal'] for x in rr]!=list(range(1,len(rr)+1)):return row(c,'partial','java-membership-mismatch')
   files=[]
   for i,(r,f) in enumerate(zip(rr,c['files']),1):
    if r['sha256']!=f['sha256']:return row(c,'partial','java-source-digest-mismatch')
    obs=[]
    for x in r['observations']:
     # Trusted adapter has already checked its closed API/family/role/context/coordinate schema.
     obs.append({'family':x['family'],'provider':java_provider(x['api']),'api':x['api'],'role':x['role'],'evidence':x['evidence'],'line':x['start']['line'],'column':x['start']['column'],'endLine':x['end']['line'],'endColumn':x['end']['column'],'context':x['context'],'purposeContext':x['context'],'certainty':x['certainty']})
    files.append({'ordinal':i,'sha256':f['sha256'],'language':'java','status':r['status'],'parserParsed':r['status']=='parsed' or bool(obs),'reasonCodes':r['reasonCodes'],'observations':obs,'textObservations':[],'coverage':None})
   state='parsed' if obj['status']=='parsed' else 'unavailable' if obj['status']=='parser-unavailable' else 'partial'
   return {'id':c['id'],'language':c['language'],'requirements':c['requirements'],'sourceDigest':source_digest(c),'status':state,'reasonCodes':[] if state=='parsed' else ['java-'+state],
    'files':files,'settings':None,'checkerAudit':None,'capabilities':{'nativeJava':state!='unavailable','springContext':'source-only' if 'spring-framework-context' in c['requirements'] else 'not-requested'},'exit':rc,'elapsedMs':round((time.monotonic()-start)*1000,3)}
  except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):return row(c,'partial','java-native-adapter-failed')
def resource_case(c,root,ns):
 with tempfile.TemporaryDirectory(prefix='qs-first-look-resource-') as td:
  p=P(td).resolve();tree,manifest=source_root(c,p);out=p/'result.json'
  args=[sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(manifest),'--data-root',str(tree),'--output',str(out),'--redact']
  if c['language']=='python':args+=['--enable-python-source','--python',sys.executable]
  if c['language'] in ('javascript','typescript'):args+=['--enable-js-source']
  if c['language']=='java':args+=['--enable-java-source']
  try:
   _,rc=run_bounded(ns,args,timeout=15,output_limit=65536)
   r=json.loads(out.read_bytes())
   if rc==2 and r['status']=='rejected' and not r['files'] and r['observations']==0:
    return row(c,'rejected','native-manifest-file-count-limit',files=[],resourceControl={'actualExit':rc,'requestedFiles':len(c['files']),'admittedRows':0,'observations':0,'status':'rejected'})
   return row(c,'partial','unexpected-resource-result',files=[],resourceControl={'actualExit':rc,'requestedFiles':len(c['files']),'admittedRows':len(r.get('files',[])),'observations':r.get('observations'),'status':r.get('status')})
  except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):return row(c,'partial','resource-adapter-unusable',files=[])
def main():
 p=argparse.ArgumentParser();p.add_argument('--checkout',type=P,required=True);p.add_argument('--public-plan',type=P,required=True);p.add_argument('--output',type=P,required=True);p.add_argument('--java',default=shutil.which('java'));a=p.parse_args()
 root=a.checkout.resolve();plan=a.public_plan.resolve();out=a.output.resolve();assert not out.exists() and not out.is_relative_to(root)
 cs=read_public(plan);ns=runpy.run_path(str(root/'scripts/depth-inventory.py'),run_name='trusted_depth_inventory')
 start=time.monotonic()
 q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').resolve().as_uri(),str(HERE/'predict-node.mjs'),str(root),sys.executable,str(plan)],capture_output=True,text=True,timeout=240,cwd=tempfile.gettempdir())
 if q.returncode!=0:raise RuntimeError('native node prediction harness failed')
 node=json.loads(q.stdout);assert node['planSha256']==PLAN_SHA
 by={x['id']:x for x in node['results']};assert len(by)==len(node['results'])
 # Isolate each Java case's admitted virtual graph; bounded independent jobs only.
 java=[c for c in cs if c['language']=='java' and 'resource-bound' not in c['requirements']]
 with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
  for c,r in zip(java,pool.map(lambda c:java_case(c,root,ns,a.java),java)):by[c['id']]=r
 for c in cs:
  if 'resource-bound' in c['requirements']:by[c['id']]=resource_case(c,root,ns)
  elif c['language']=='go':by[c['id']]=row(c,'unavailable','go-native-compiler-unavailable')
 assert len(by)==111 and set(by)=={c['id'] for c in cs}
 rows=[by[c['id']] for c in cs]
 for c,r in zip(cs,rows):assert r['sourceDigest']==source_digest(c)
 tool={'node':node['toolchain']['node'],'typescript':node['toolchain']['typescript'],'python':sys.version.split()[0],'javaAvailable':bool(a.java),'goAvailable':False,'settings':node['toolchain']['settings'],'nativeParser':node['toolchain']['parserStatus']}
 result={'version':1,'mode':'first-look-public-plan-predictions-only','publicPlanSha256':PLAN_SHA,'answersAccessed':False,'scoring':'not-run','toolchain':tool,'runtimeMs':round((time.monotonic()-start)*1000,3),'results':rows,'statusCounts':dict(collections.Counter(r['status'] for r in rows)),'byLanguage':{lang:dict(collections.Counter(r['status'] for r in rows if r['language']==lang)) for lang in sorted({r['language'] for r in rows})}}
 out.parent.mkdir(parents=True,exist_ok=True)
 with out.open('x',encoding='utf8') as f:json.dump(result,f,indent=2,ensure_ascii=True);f.write('\n')
 print(json.dumps({'cases':len(rows),'sha256':sha(out.read_bytes()),'statusCounts':result['statusCounts'],'byLanguage':result['byLanguage'],'scored':False,'answersAccessed':False}))
if __name__=='__main__':main()

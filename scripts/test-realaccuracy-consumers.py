"""Serial, uncached focused scanner-owned verification; log bytes stay external.
No build hooks, fixture execution, installs, or discovery of excluded inputs.
The standard strict/depth runners remain separate, unchanged."""
import argparse,collections,hashlib,json,pathlib,subprocess,sys,time
P=pathlib.Path
a=argparse.ArgumentParser();a.add_argument('--scanner',type=P,required=True);a.add_argument('--output',type=P,required=True);a.add_argument('--reference',type=P,required=True);a.add_argument('--lane',choices=['core','java'],default='core');args=a.parse_args()
R=args.scanner.resolve();O=args.output.resolve();REF=args.reference.resolve()
if O.exists() or O.is_relative_to(R):raise ValueError('fresh external output required')
O.mkdir(mode=0o700)
PY=[sys.executable,'-I','-B'];N=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/pq-test-register.mjs']
def sha(b):return hashlib.sha256(b).hexdigest()
# Each suite is explicitly named; no recursive test discovery. Java source-launch controls
# separately report hard timeout. Actual browser unavailability does not count as success.
core=[
('hmac-disclosure','scripts/test-realaccuracy-hmac-disclosure.mjs',N,[str(R),sys.executable]),
('js-new','scripts/test-realaccuracy-js.mjs',N,[]),
('satisfies','scripts/test-realaccuracy-satisfies.mjs',N,[]),
('js-independent-signature','scripts/test-realaccuracy-signature-independent.mjs',N,[str(R)]),
('js-independent-hmac','scripts/test-realaccuracy-hmac-independent.mjs',N,[str(R),'--protected']),
('python-purpose','scripts/test-realaccuracy-python-purpose.py',PY,[]),
('python-authority','scripts/test-realaccuracy-python-project-authority.py',PY,[]),
('python-independent','scripts/test-realaccuracy-python-independent.py',PY,['src/lib/python-flow.py']),
('privacy','scripts/xxl/test_closure_privacy_cli.py',PY,[]),
('graph','scripts/xxl/test_closure_crypto_graph.py',PY,[]),
('review','scripts/xxl/test_closure_review_comparison.py',PY,[]),
('uncertainty','scripts/xxl/test_closure_uncertainty.py',PY,[]),
('advanced-cli','scripts/xxl/test_advanced_cli.py',PY,[]),
('policy','scripts/test-closure-policy.mjs',N,[]),
('digest-privacy','scripts/test-closure-private-digest.mjs',N,[str(R),sys.executable]),
('viewer-adapter','scripts/xxl/test_closure_viewer_privacy.py',PY,[]),
('cache-selector','scripts/test-closure-affected.py',PY,['--checkout',str(R),'--real']),
('warm','scripts/test-closure-warm.mjs',N,[str(R),sys.executable]),
('labels','scripts/xxl/test_label_contract.py',PY,[]),
('scorer','scripts/xxl/test_accuracy_score.py',PY,[]),
('coordinates','scripts/test-xxl-coordinates.mjs',N,[str(R),sys.executable]),
('legacy-js','scripts/test-xxl-js-ts.mjs',N,[str(R),sys.executable]),
('legacy-webcrypto','scripts/test-fieldproof-webcrypto.mjs',N,[]),
('legacy-hmac-projection','scripts/test-fieldproof-hmac-projection.mjs',N,[]),
('legacy-hmac-pipeline','scripts/test-fieldproof08-hmac-pipeline.mjs',N,[]),
('legacy-js-semantic','scripts/test-closure-js-semantic.mjs',N,[]),
('legacy-js-post','scripts/test-closure-js-postexposure.mjs',N,[]),
('legacy-js-digest','scripts/test-field-js-digest-roles.mjs',N,[]),
('legacy-python-flow','scripts/test-xxl-python-flow.py',PY,[]),
('legacy-python-settings','scripts/test-xxl-python-settings.py',PY,[]),
('legacy-python-adversarial','scripts/test-xxl-python-adversarial.py',PY,[]),
('legacy-py-context','scripts/test-fieldproof-python-context-setup.py',PY,[]),
('legacy-py-context-adversarial','scripts/test-fieldproof-python-context-setup-adversarial.py',PY,[]),
('bridge','scripts/test-xxl-python-post-bridge.py',PY,[])]
java=[
('java-new','scripts/test-realaccuracy-java-fidelity.py',PY,['--scanner',str(R),'--output',str(O/'java-new.json')]),
('java-coordinate-cli','scripts/test-realaccuracy-java-coordinate-cli.py',PY,['--scanner',str(R),'--output',str(O/'java-coordinate-cli.json')]),
('java-forgery','scripts/test-realaccuracy-java-anchor-forgery.py',PY,['--scanner',str(R),'--output',str(O/'java-forgery.json')])]
def parse(data):
 d=json.loads(data)
 arr=d.get('rows',d.get('results',d.get('records',d.get('cases',[])))) if isinstance(d,dict) else d
 if isinstance(arr,dict):arr=[{'id':k,**v} if isinstance(v,dict) else {'id':k,'state':v} for k,v in arr.items()]
 tests={}
 for i,x in enumerate(arr):
  if not isinstance(x,dict):continue
  id=str(x.get('id',x.get('key',x.get('name',i))))
  v=x.get('state',x.get('status'))
  if v is None and type(x.get('pass')) is bool:v='pass' if x['pass'] else 'fail'
  if v in ('pass','fail','skip','disputed'):
   if id in tests:raise ValueError('duplicate result identity')
   tests[id]=v
 return tests
results=[]
for id,f,pre,extra in (java if args.lane=='java' else core):
 st=time.monotonic()
 argv=pre+[f]+extra
 try:
  q=subprocess.run(argv,cwd=R,capture_output=True,timeout=420 if id=='cache-selector' else 240);rc=q.returncode;b=q.stdout;err=q.stderr
 except subprocess.TimeoutExpired as e:rc=None;b=e.stdout or b'';err=e.stderr or b''
 except OSError:rc=None;b=b'';err=b''
 (O/(id+'.stdout')).write_bytes(b);(O/(id+'.stderr')).write_bytes(err)
 receipt=(O/(id+'.json')).read_bytes() if (O/(id+'.json')).is_file() else b
 try:tests=parse(receipt)
 except (ValueError,TypeError,KeyError):tests={}
 results.append({'id':id,'suite':f,'suiteSha256':sha((R/f).read_bytes()),'argv':argv,'exit':rc,'durationMs':round((time.monotonic()-st)*1000,2),'outputSha256':sha(b),'receiptSha256':sha(receipt),'tests':tests,'counts':dict(collections.Counter(tests.values()))})
 (O/'summary.json').write_text(json.dumps(results,indent=2))
 print(json.dumps({'id':id,'exit':rc,'counts':results[-1]['counts'],'ms':results[-1]['durationMs']}),flush=True)
raise SystemExit(int(any(r['exit'] not in (0,2) for r in results)) or (2 if any(r['exit']==2 for r in results) else 0))

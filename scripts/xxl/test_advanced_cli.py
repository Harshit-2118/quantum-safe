"""Native executable CLI/CBOM product tests; source is inert and generated."""
import hashlib,json,pathlib,subprocess,sys,tempfile
R=pathlib.Path(__file__).resolve().parents[2];CLI=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')];rows=[]
def test(id,ok,detail):rows.append({'id':id,'state':'pass' if ok else 'fail','observed':detail})
def run(args,out):
 p=subprocess.run(CLI+args+['--output',str(out)],cwd=R,capture_output=True,timeout=150)
 return p.returncode,json.loads(out.read_bytes()) if out.exists() else None
with tempfile.TemporaryDirectory(prefix='qs-advanced-cli-') as td:
 t=pathlib.Path(td);s=t/'source';s.mkdir();manifest=t/'manifest.json'
 def source(files):
  for n,v in files.items():
   p=s/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(v)
  manifest.write_text(json.dumps({'version':1,'files':[{'path':n,'sha256':hashlib.sha256((s/n).read_bytes()).hexdigest()} for n in files]}))
 def scan(out,*args):return run(['scan','--manifest',str(manifest),'--data-root',str(s),*args],t/out)
 source({'client.mjs':'import {createHash} from "node:crypto";\ncreateHash("sha384").update("ADV_PRIVATE_CONTENT_CANARY");\n'})
 rc,x=scan('local.json','--local','--cbom');inv=x['inventory'] if x else {}
 test('41-19',rc==0 and inv['status']=='complete' and any(v['kind']=='operation' and v['family']=='SHA-384' and v['provider']=='node-crypto' for v in inv['components']),{'exit':rc,'status':inv.get('status')})
 # Actual product import, schema and typed consumer.
 q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').resolve().as_uri(),str(R/'scripts/xxl/test_native_cbom.mjs')],input=(t/'local.json').read_bytes(),cwd=R,capture_output=True)
 try:extra=json.loads(q.stdout)
 except ValueError:extra={'rows':[],'counts':{'fail':1}}
 rows.extend(extra['rows'])
 rc,y=scan('restricted.json','--cbom');b=(t/'restricted.json').read_bytes()
 test('41-25',rc==0 and y['inventory']['disclosure']=='restricted' and b'ADV_PRIVATE_CONTENT_CANARY' not in b and b'client.mjs' not in b and str(s).encode() not in b and all(v.get('position') is None for v in y['inventory']['components']),{'exit':rc,'restricted':True})
 source({'client.mjs':'import {createHash} from "node:crypto";\ncreateHash("sha256");\n'})
 rc,z=scan('after.json','--local','--cbom');rc2,d=run(['compare',str(t/'local.json'),str(t/'after.json')],t/'diff.json')
 test('41-20',rc==rc2==0 and d['coverageComparable'] and {'SHA-384','SHA-256'}<={v['family'] for v in d['changes']},{'scanExit':rc,'compareExit':rc2,'changes':len(d['changes'])})
 rc,e=run(['explain',str(t/'after.json')],t/'explain.json')
 test('41-17',rc==0 and e['humanReview']=='pending' and 'rollback' in e['review'],{'exit':rc,'humanReview':e['humanReview']})
 source({'missing.go':'package main\nfunc main(){}\n','client.mjs':'import {createHash} from "node:crypto";\ncreateHash("sha256");\n'})
 rc,partial=scan('partial.json','--local','--cbom');rp=partial['inventory'];rc2,change=run(['compare',str(t/'after.json'),str(t/'partial.json')],t/'partial-compare.json')
 test('41-08-cli',rc==rc2==2 and rp['status']=='partial' and not change['coverageComparable'] and all(v['delta'] is None for v in change['changes']),{'partialExit':rc,'compareExit':rc2})
 source({'empty.mjs':'const answer=1;\n'})
 rc,empty=scan('empty.json','--cbom')
 test('41-26',rc==0 and not [v for v in empty['inventory']['components'] if v['kind']=='operation'],{'exit':rc,'operationCount':len([v for v in empty['inventory']['components'] if v['kind']=='operation'])})
 bad=t/'bad.json';bad.write_text(json.dumps({'version':99,'kind':'quantumsafe-native-cbom'}));rc,nothing=run(['validate',str(bad)],t/'no.json')
 test('41-27',rc==1 and nothing is None,{'exit':rc})
 # Explicit allowlist rejection does not open an unapproved file. Missing known synthetic path only.
 manifest.write_text(json.dumps({'version':1,'files':[{'path':'../outside-canary.py','sha256':'0'*64}]}));rc,nothing=scan('reject.json')
 test('42-18',rc==1 and nothing is None and b'ADV_PRIVATE_CONTENT_CANARY' not in (t/'local.json').read_bytes() and b'ADV_PRIVATE_CONTENT_CANARY' not in b,{'exit':rc,'canaryAbsent':True})
 rc,exp=run(['export',str(t/'after.json')],t/'export.json')
 test('42-26',rc==0 and exp['kind']=='quantumsafe-native-cbom' and exp['inventory']['disclosure']=='restricted',{'exit':rc})
print(json.dumps({'version':1,'mode':'real native CLI + TypeScript parser + Ajv + typed consumer; generated inert sources only','counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'rows':rows},sort_keys=True));sys.exit(any(r['state']=='fail' for r in rows))

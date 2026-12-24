"""Native comparison and review consumer controls; no authentic approval records."""
import argparse,collections,copy,json,pathlib,runpy,subprocess,sys,tempfile,hashlib
P=pathlib.Path;p=argparse.ArgumentParser();p.add_argument('--root',type=P,default=P(__file__).resolve().parents[2]);root=p.parse_args().root.resolve();M=runpy.run_path(str(root/'scripts/xxl/inventory_model.py'));W=runpy.run_path(str(root/'scripts/xxl/review_workflow.py'))
cli=[sys.executable,'-I','-S','-B',str(root/'scripts/advanced-inventory.py')];rows=[]
def test(id,want,fn):
 try:got=fn()
 except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):got='rejected'
 rows.append({'id':id,'expected':want,'observed':got,'state':'pass' if got==want else 'fail'})
def fact(**kw):return {'ordinal':1,'line':1,'column':1,'language':'python','family':'SHA-256','parameter':None,'provider':'python-stdlib','operation':'digest','evidence':'bound-call','reason':None}|kw
def cover(status='parsed',ordinal=1):return {'ordinal':ordinal,'language':'python','status':status,'reason':None if status=='parsed' else 'missing-parser'}
def model(fs,co=None,identity='a'*64):return M['build'](fs,co or [cover()],source_identity=identity)
a=model([fact()]);b=model([fact(family='SHA-384')],identity='b'*64)
def op(x):return next(v for v in x['components'] if v['kind']=='operation')
def rec(x,**k):return {'reportDigest':M['digest'](x),'component':op(x)['id'],'scope':'source-document','decision':'acknowledged','owner':'security','expires':'2030-01-01'}|k
def review(x,records,local=True):return W['evaluate'](x,records,'2027-01-01',not local)
def change(x,y):return M['compare'](x,y)
def no_transfer(x,records):return review(x,records)['unmatchedRecords']==len(records) and review(x,records)['counts']=={'review-required':sum(v['kind']=='operation' for v in x['components'])}
def withheld(x,y):
 q=change(x,y)
 return q['coverageComparable'] is False and q['direction']=='withheld-incomparable-coverage' and all(v['delta'] is None for v in q['changes']+q['graphChanges'])
def delta(x,y):
 q=change(x,y);return {v['family']:v['delta'] for v in q['changes']}
partial=model([fact(family='SHA-384')],[cover('partial')],identity='c'*64)
def malformed(x):
 y=copy.deepcopy(x);y['components'].append(y['components'][0]);return y
test('68-01',{'SHA-256':-1,'SHA-384':1},lambda:delta(a,b))
test('68-02','rejected',lambda:change(a,malformed(b)))
test('68-03',True,lambda:withheld(a,partial))
moved=model([fact(line=3)],identity='d'*64)
test('68-04',True,lambda:change(a,moved)['changes']==[] and change(a,moved)['scopeIdentity']=='unverified-operator-must-confirm')
test('68-05',True,lambda:no_transfer(moved,[rec(a)]))
test('68-06',True,lambda:withheld(moved,model([fact(line=3)],[cover('partial')])) and not withheld(a,moved))
unknown=model([fact(family='TLS',operation='configuration',provider='source-analyzer',evidence='unknown',reason='unknown-algorithm')])
declared=model([fact(family='TLS',operation='configuration',provider='source-analyzer',evidence='configured')],identity='e'*64)
test('68-07',True,lambda:sorted((v['evidence'],v['delta']) for v in change(unknown,declared)['changes'])==[('configured',1),('unknown',-1)])
def impossible():
 x=copy.deepcopy(unknown);next(v for v in x['components'] if v['kind']=='operation')['reason']=None;return change(x,declared)
test('68-08','rejected',impossible)
test('68-09',True,lambda:withheld(unknown,model([fact(family='TLS',operation='configuration',provider='source-analyzer',evidence='configured')],[cover('partial')])))
lost=model([], [cover('unavailable')])
test('68-10',True,lambda:withheld(a,lost) and change(a,lost)['changes'][0]['before']==1)
def false_complete():
 x=copy.deepcopy(lost);x['status']='complete';return change(a,x)
test('68-11','rejected',false_complete)
test('68-12',True,lambda:withheld(lost,a) and change(a,a)['changes']==[])
# Different admitted bytes, identical public inventory; a real CLI digest distinguishes them.
with tempfile.TemporaryDirectory(prefix='qs-closure-review-') as t:
 td=P(t);src=td/'src';src.mkdir();ff=src/'app.py';manifest=td/'manifest.json'
 def run(argv,name):
  out=td/(name+'.json');q=subprocess.run(cli+argv+['--output',str(out)],cwd=root,capture_output=True,timeout=90)
  return q.returncode,json.loads(out.read_bytes()) if out.exists() else None
 def scan(secret,name):
  ff.write_text('import hashlib\nhashlib.sha256('+repr(secret)+'.encode())\n')
  manifest.write_text(json.dumps({'version':1,'files':[{'path':ff.name,'sha256':hashlib.sha256(ff.read_bytes()).hexdigest()}]}))
  return run(['scan','--manifest',str(manifest),'--data-root',str(src),'--local'],name)
 r1,x=scan('INERT_MARKER_ALPHA','before');r2,y=scan('INERT_MARKER_BRAVO','after')
 def changed_secret():
  return r1==r2==0 and M['restrict'](x)==M['restrict'](y) and x['sourceIdentity']!=y['sourceIdentity'] and no_transfer(y,[rec(x)])
 test('68-13',True,changed_secret)
 # Restricted input cannot be converted back into a local digest by --local.
 def restricted_cli():
  if x is None:return False
  restricted=M['restrict'](x);report=td/'restricted.json';records=td/'records.json';report.write_text(json.dumps(restricted));records.write_text(json.dumps([rec(x)]))
  rc,d=run(['review-check',str(report),'--records',str(records),'--today','2027-01-01','--local'],'restricted-out')
  return rc==0 and d['disclosure']=='restricted' and d['reportDigest'] is None and d['reviewItems']==[] and d['unmatchedRecords']==1
 test('68-14',True,restricted_cli)
 ff.unlink()
 rc,nothing=run(['scan','--manifest',str(manifest),'--data-root',str(src),'--local'],'interrupted')
 test('68-15',True,lambda:rc==1 and nothing is None and no_transfer(y,[rec(x)]))
test('68-16','expired-record',lambda:review(a,[rec(a,expires='2026-12-31')])['reviewItems'][0]['reason'])
test('68-17','conflicting-records',lambda:review(a,[rec(a,expires='2026-12-31'),rec(a)])['reviewItems'][0]['reason'])
test('68-18','review-required',lambda:review(a,[])['reviewItems'][0]['state'])
split=model([fact(),fact(line=2)],identity='f'*64)
test('68-19',True,lambda:delta(a,split)=={'SHA-256':1} and len([v for v in split['components'] if v['kind']=='operation'])==2)
test('68-20',True,lambda:no_transfer(split,[rec(a)]))
test('68-21',True,lambda:withheld(split,model([fact(),fact(line=2)],[cover('partial')])) and change(split,split)['changes']==[])
co=[cover(),cover(ordinal=2)];f1=fact(service=1,protocol={'name':'TLS','endpointRole':'client'});f2=fact(ordinal=2,service=2,protocol={'name':'TLS','endpointRole':'client'})
services=model([f1,f2],co);merged=model([f1,f2|{'service':1}],co,identity='c'*64)
test('68-22',True,lambda:any(v['kind']=='service' and v['delta']==-1 for v in change(services,merged)['graphChanges']) and change(services,merged)['changes']==[])
test('68-23',True,lambda:no_transfer(merged,[rec(services)]))
test('68-24',True,lambda:withheld(services,model([f1],[cover(),cover('unavailable',2)])))
test('68-25',{'SHA-256':1,'SHA-384':-1},lambda:delta(b,a))
test('68-26',True,lambda:change(a,b)['humanReview']==change(b,a)['humanReview']=='pending' and change(b,a)['review']=='review-required')
test('68-27',True,lambda:withheld(b,model([], [cover('unavailable')])) and delta(b,a)=={'SHA-256':1,'SHA-384':-1})
# Distinct metadata-only input without source identity also cannot recover local review rows.
test('69-03-review-metadata','restricted',lambda:review(model([fact()],identity=None),[])['disclosure'])
counts=dict(collections.Counter(v['state'] for v in rows));print(json.dumps({'rows':rows,'counts':counts},sort_keys=True));sys.exit(bool(counts.get('fail')))

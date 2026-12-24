"""Native independent review: inert report mutations and CLI malformed cases."""
import argparse,pathlib,runpy,copy,json,subprocess,sys,tempfile,hashlib
P=pathlib.Path;ap=argparse.ArgumentParser();ap.add_argument('--root',type=P,required=True);ap.add_argument('--typed-fixtures',type=P,required=True);args=ap.parse_args();ROOT=args.root.resolve(strict=True);assert not args.typed_fixtures.exists() and not args.typed_fixtures.resolve().is_relative_to(ROOT)
M=runpy.run_path(str(ROOT/'scripts/xxl/inventory_model.py'))
C=runpy.run_path(str(ROOT/'scripts/advanced-inventory.py'))
out=[]
def row(id,expected,fn):
 try:actual=fn()
 except Exception as e:actual='rejected-'+type(e).__name__
 out.append({'id':id,'expected':expected,'actual':actual,'state':'pass' if expected==actual else 'fail'})
def fact(**kw):
 return dict({'ordinal':1,'line':1,'column':1,'language':'python','family':'ML-KEM','parameter':'ML-KEM-768','provider':'python-cryptography','operation':'key-generation','evidence':'bound-call','reason':None},**kw)
def cov(status='parsed',reason=None):return [{'ordinal':1,'language':'python','status':status,'reason':reason}]
def accept(f):
 M['validate'](f);return 'accepted'
def run_f(f,coverage=None):
 M['build']([f],coverage or cov());return 'accepted'
base=M['build']([fact()],cov())
# Model import parity: forged coverage cannot support a definite operation.
a=copy.deepcopy(base);a.update(status='partial',coverage=cov('unavailable','missing-parser'))
row('QADV-01','rejected-ValueError',lambda:accept(a))
# Report's own builder already enforces coverage; verify validator applies same check.
row('QADV-02','rejected-ValueError',lambda:run_f(fact(),cov('unavailable','missing-parser')))
row('QADV-03','rejected-ValueError',lambda:run_f(fact(family='unknown',parameter=None,reason='unknown-algorithm')))
row('QADV-04','rejected-ValueError',lambda:run_f(fact(evidence='conditional-call',provider='unknown',operation='unknown',reason='unresolved-owner')))
row('QADV-05','rejected-ValueError',lambda:run_f(fact(service=128)))
# A mention must not emit a relationship labelled "invokes".
mention=M['build']([fact(evidence='mention',operation='reference',reason='unverified-text')],cov())
row('QADV-06','non-invocation',lambda:'invocation' if any(e['type']=='invokes' for e in mention['relationships']) else 'non-invocation')
# Validator accepts adding implements to an import of a mention, even when no bound proof.
def forge_implements():
 x=copy.deepcopy(mention)
 p=next(c['id']for c in x['components'] if c['kind']=='provider');a=next(c['id']for c in x['components']if c['kind']=='algorithm')
 x['relationships'].append({'from':p,'type':'implements','to':a});x['relationships'].sort(key=lambda v:(v['from'],v['type'],v['to']))
 return accept(x)
row('QADV-07','rejected-ValueError',forge_implements)
# A key/certificate position may not point to an absent parser in another member.
coverage=cov()+[{'ordinal':2,'language':'python','status':'unavailable','reason':'missing-parser'}]
row('QADV-08','rejected-ValueError',lambda:run_f(fact(key={'ordinal':2,'line':1,'column':1,'role':'private','origin':'generated'}),coverage))
# Import can forge key consumption for a non-operation.
def forge_key():
 x=M['build']([fact(evidence='mention',operation='reference',reason='unverified-text',key={'ordinal':1,'line':2,'column':1,'role':'private','origin':'unknown'})],cov())
 o=next(c['id']for c in x['components']if c['kind']=='operation');k=next(c['id']for c in x['components']if c['kind']=='key')
 x['relationships'].append({'from':o,'type':'consumes','to':k});x['relationships'].sort(key=lambda v:(v['from'],v['type'],v['to']))
 return accept(x)
row('QADV-09','rejected-ValueError',forge_key)
# Valid privacy restricted shape strips position and service ordinal, preserves graph identity.
def privacy():
 x=M['restrict'](M['build']([fact(service=1,key={'ordinal':1,'line':2,'column':3,'role':'private','origin':'generated'})],cov()))
 return 'clean' if all(v.get('position') is None and (v['kind']!='service' or v['ordinal'] is None) for v in x['components']) and len(x['relationships'])>0 else 'leak'
row('QADV-10','clean',privacy)
with tempfile.TemporaryDirectory(prefix='qs-adv-review-')as td:
 r=P(td)
 def cli(data,name):
  p=r/(name+'.json');p.write_text(json.dumps(data));o=r/(name+'-out.json')
  q=subprocess.run([sys.executable,'-I','-S','-B',str(ROOT/'scripts/advanced-inventory.py'),'validate',str(p),'--output',str(o)],cwd=ROOT,capture_output=True,timeout=20)
  return {'exit':q.returncode,'outputCreated':o.exists(),'traceback':b'Traceback' in q.stderr,'privatePathLeak':str(ROOT).encode() in q.stderr}
 row('QADV-11',{'exit':1,'outputCreated':False,'traceback':False,'privatePathLeak':False},lambda:cli([], 'array'))
 malformed=copy.deepcopy(base);malformed['relationships']=[None]
 row('QADV-12',{'exit':1,'outputCreated':False,'traceback':False,'privatePathLeak':False},lambda:cli(malformed,'bad-edge'))
 row('QADV-13',{'exit':1,'outputCreated':False,'traceback':False,'privatePathLeak':False},lambda:cli(a,'bad-cov'))
 # Produce local synthetic JSON for typed review, no path/secret fields.
 typed={'valid':base,'badCoverage':a,'wrongParam':copy.deepcopy(base),'wrongOrdinal':copy.deepcopy(base),'mention':mention}
 for c in typed['wrongParam']['components']:
  if c['kind'] in ('algorithm','operation'):c['parameter']='RSA-2048'
 for c in typed['wrongOrdinal']['components']:
  if c['kind'] in ('operation','source'):c['position']={'ordinal':1,'column':1,'line':1}
 # Equivalent positions deliberately different insertion order in source vs operation.
 for c in typed['wrongOrdinal']['components']:
  if c['kind']=='source':c['position']={'line':1,'column':1,'ordinal':1}
 args.typed_fixtures.write_text(json.dumps(typed))
print(json.dumps({'version':1,'modelSha256':hashlib.sha256((ROOT/'scripts/xxl/inventory_model.py').read_bytes()).hexdigest(),'cliSha256':hashlib.sha256((ROOT/'scripts/advanced-inventory.py').read_bytes()).hexdigest(),'results':out},sort_keys=True))
raise SystemExit(any(r['state']!='pass' for r in out))

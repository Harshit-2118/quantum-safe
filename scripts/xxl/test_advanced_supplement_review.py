"""Trusted-child receipt adapter challenge; synthetic protocol stub, not native provider proof."""
import argparse,json,runpy,pathlib,hashlib,copy
p=argparse.ArgumentParser();p.add_argument('--root',type=pathlib.Path,required=True);a=p.parse_args();R=a.root.resolve()
C=runpy.run_path(str(R/'scripts/advanced-inventory.py'));scan=C['scan'];G=scan.__globals__;D=G['D'];M=G['M'];orig=D['bounded']
def f(path,src,ordinal=1):
 return {'path':path,'source':src,'ordinal':ordinal,'sha256':hashlib.sha256(src.encode()).hexdigest(),'language':'python'}
files=[f('sample.py','x=1\n')]
fq={'input':1,'line':1,'column':1,'provider':'python-cryptography','provenance':'documented','family':'ML-KEM','parameter':'ML-KEM-768','operation':'key-generation','state':'resolved','reason':'none'}
rows=[]
def test(id,mode):
 def fake(argv,req,timeout=45):
  cmd=' '.join(map(str,argv))
  if 'advanced-source-driver' in cmd:
   if mode=='missing-general':raise ValueError('synthetic unavailable')
   return {'version':1,'rows':[{'ordinal':1,'sha256':files[0]['sha256'],'status':'parsed','reason':'PRIVATE_SYNTHETIC_REASON','facts':[]}],'nodePq':None},0
  if 'python-pq-inventory' in cmd:return {'status':'bounded','facts':[fq],'reasons':[]},0
  return {'version':1,'rows':[{'ordinal':x['ordinal'],'sha256':x['sha256'],'status':'parsed','reason':None,'facts':[]}for x in req['files']]},0
 D['bounded']=fake
 try:
  x=scan(files,None,R)
  good= x['status']=='partial'and any(c['kind']=='operation'and c['family']=='ML-KEM'and c['evidence']=='bound-call'for c in x['components']) and 'PRIVATE_SYNTHETIC_REASON' not in json.dumps(x)
  obs={'status':x['status'],'coverage':x['coverage'],'operations':sum(c['kind']=='operation'for c in x['components'])}
 except Exception as e:good=False;obs={'failure':type(e).__name__,'message':str(e) if str(e) in ('fact coverage contradiction','coverage row') else 'other'}
 finally:D['bounded']=orig
 rows.append({'id':id,'mode':'synthetic-trusted-child-stub','expected':'valid independent PQ evidence remains in partial report','state':'pass'if good else 'fail','observed':obs})
test('SUP-01-independent-pq-without-general','missing-general');test('SUP-02-malformed-general-reason','invalid-reason')
print(json.dumps({'version':1,'results':rows},sort_keys=True))
raise SystemExit(any(r["state"]!="pass" for r in rows))

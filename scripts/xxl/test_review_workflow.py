import json,runpy,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2];M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'));W=runpy.run_path(str(R/'scripts/xxl/review_workflow.py'))
cov=[{'ordinal':1,'language':'python','status':'parsed','reason':None}]
def data(line=1,algorithm='SHA-256',identity='a'*64):
 return M['build']([{'ordinal':1,'line':line,'column':1,'language':'python','family':algorithm,'parameter':None,'provider':'python-stdlib','operation':'digest','evidence':'bound-call','reason':None}],cov,source_identity=identity)
x=data();id=next(r['id'] for r in x['components'] if r['kind']=='operation')
def rec(**v):return {'reportDigest':M['digest'](x),'component':id,'scope':'source-document','decision':'acknowledged','owner':'security','expires':'2030-01-01'}|v
def eval(records,report=x,local=True):return W['evaluate'](report,records,'2027-01-01',not local)
def one(r):return r['reviewItems'][0]
tests=[
 ('41-10',lambda:one(eval([rec(decision='inventory-accepted')]))['state']=='inventory-accepted' and not eval([rec()])['releaseApproval']),
 ('41-11',lambda:one(eval([rec(expires='2026-12-31')]))['reason']=='expired-record'),
 ('41-12',lambda:eval([rec()],M['restrict'](x))['unmatchedRecords']==1),
 ('41-13',lambda:one(eval([rec(),rec(decision='deferred')]))['reason']=='conflicting-records'),
 ('41-14',lambda:eval([rec(component='c99999')])['unmatchedRecords']==1 and one(eval([rec(component='c99999')]))['state']=='review-required'),
 ('41-15',lambda:eval([rec()],data(identity='b'*64))['unmatchedRecords']==1 and one(eval([rec()],data(identity='b'*64)))['reason']=='missing-record'),
 ('41-16',lambda:one(eval([rec(scope='metadata-only')]))['reason']=='metadata-only'),
 ('41-18',lambda:one(eval([rec()]))['owner']=='security' and one(eval([rec()]))['state']=='acknowledged' and eval([rec()])['humanReview']=='pending'),
 ('review-deferred',lambda:one(eval([rec(decision='deferred')]))['state']=='deferred'),
 ('review-restricted',lambda:eval([rec()],local=False)['reportDigest'] is None and eval([rec()],local=False)['reviewItems']==[]),
 ('review-plan',lambda:W['plan'](x)['reviewRequired']==1 and W['plan'](M['restrict'](x))['items']==[]),
]
rows=[]
for k,fn in tests:
 try:ok=bool(fn())
 except Exception:ok=False
 rows.append({'id':k,'state':'pass' if ok else 'fail'})
print(json.dumps({'version':1,'mode':'native workflow with synthetic operator record, not human approval','counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'rows':rows},sort_keys=True));sys.exit(any(r['state']=='fail' for r in rows))

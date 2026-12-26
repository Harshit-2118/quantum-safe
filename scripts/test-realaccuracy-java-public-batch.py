"""Exposed public Java source exact-byte diagnostic batch (not new labels).

These 16 tiny direct factory cases share a repeated top-level class name.
The batch is therefore explicitly a sensitivity lane, never independent
project coverage. Compare with available isolated original replays; direct
factory provider and coordinates can still be assessed, without graph credit.
"""
import argparse,hashlib,json,pathlib,runpy,shutil,time
P=pathlib.Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--scanner',type=P,default=P(__file__).resolve().parents[1]);p.add_argument('--output',type=P,required=True);p.add_argument('--isolated-receipt',type=P);a=p.parse_args()
 n=runpy.run_path(str(P(__file__).resolve().with_name('test-realaccuracy-java-fidelity.py')),run_name='source_review')
 J=n['load'](a.scanner/'scripts/java-depth-scan.py');cs=n['old_cases'](a.scanner/'scripts/closure-challenge/challenge-public.json')
 files=[n['fdata'](s) for _,s,_ in cs];java=shutil.which('java')
 t=time.monotonic();v1=J.scan(files,[],{},java,timeout=15);v2=J.scan(files,[],{},java,timeout=15,canonical_anchors=True);results=[];details=[]
 iso={}
 if a.isolated_receipt:
  rr=json.loads(a.isolated_receipt.read_bytes());iso={r['case']:r for r in rr['publicSourceRows']}
 def record(i,ok,expected,observed):results.append({'id':i,'state':'pass' if ok else 'fail','expected':expected,'observed':observed})
 for i,((cid,s,want),r1,r2) in enumerate(zip(cs,v1['files'],v2['files']),1):
  l=r1['observations'];b=r2['observations'];actual=n['projection'](b[0]) if len(b)==1 else None
  parity=l==[{k:v for k,v in x.items() if k!='canonicalAnchor'} for x in b]
  ok=actual==want and parity and r1['status']=='parsed' and r2['status']=='parsed'
  seen=iso.get(cid);isolatedComparable=bool(seen and seen.get('v1Status')=='parsed' and seen.get('v2Status')=='parsed')
  isolatedSame=actual==seen.get('v2') if isolatedComparable else None
  record('JBATCH-'+cid,ok and isolatedSame is not False,'exact direct factory reviewed coordinates with source-only tier; legacy unchanged; no graph credit',{'v1Status':r1['status'],'v2Status':r2['status'],'equal':actual==want,'legacyParity':parity,'isolatedComparable':isolatedComparable,'isolatedSame':isolatedSame})
  details.append({'case':cid,'sourceSha256':n['sha_source'](s),'expected':want,'v1':n['projection'](l[0]) if len(l)==1 else None,'v2':actual,'v1Status':r1['status'],'v2Status':r2['status'],'isolatedComparable':isolatedComparable,'isolatedSame':isolatedSame,'mode':'batched duplicate-class sensitivity; no cross-file graph or private label credit'})
 # Explicitly test the distinction from stronger evidence. This is neither a
 # rescore nor a recovery of missing historical label rows.
 same=[r for r in details if r['v2']==r['expected']]
 bound=[r for r in same if r['v2']['evidence']=='bound-static']
 record('JBATCH-TIER-WATERFALL',len(same)==16 and len(bound)==0,'16 exact source facts before evidence-tier requirement; zero bound-static facts',{'exactSourceFacts':len(same),'boundStaticFacts':len(bound),'tierMismatches':len(same)-len(bound),'operationCredit':0})
 receipt={'version':1,'mode':'native source-only Java exact-byte batch sensitivity','processes':2,'duration':round(time.monotonic()-t,3),'results':results,'publicSourceRows':details,'pass':sum(r['state']=='pass' for r in results),'fail':sum(r['state']=='fail' for r in results)}
 a.output.write_text(json.dumps(receipt,sort_keys=True,separators=(',',':'))+'\n');print(json.dumps({k:v for k,v in receipt.items() if k not in ('results','publicSourceRows')}|{'failIds':[r['id'] for r in results if r['state']=='fail']}))
 return bool(receipt['fail'])
if __name__=='__main__':raise SystemExit(main())

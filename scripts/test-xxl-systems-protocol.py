"""Controlled malformed envelopes at the actual source adapter boundary."""
import argparse,copy,json,pathlib,runpy,sys
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=pathlib.Path);a=p.parse_args();m=runpy.run_path(str(a.checkout.resolve()/'scripts/depth-inventory.py'))
rows=[];g=m['source_rows'].__globals__;old=g['bounded']
f=[{'ordinal':1,'sha256':'a'*64,'language':'python','path':'a.py','source':'pass'},{'ordinal':2,'sha256':'b'*64,'language':'python','path':'b.py','source':'pass'}]
base={'version':1,'files':[{'ordinal':i['ordinal'],'sha256':i['sha256'],'status':'parsed','parserParsed':True,'reasonCodes':[],'observations':[]} for i in f],'parserAvailability':{'python':True,'javascriptTypescript':False}}
def out(obj,rc=0):
 g['bounded']=lambda *a,**kw:(obj,rc)
 return m['source_rows'](f,sys.executable,False)
def add(id,x,expected):
 r=out(x);states=[v['status'] for v in r];ok=states==expected and not any(v['observations'] for v in r) and (expected==['parsed','parsed'] or all(not v['parserParsed'] and 'invalid-native-adapter-response' in v['reasonCodes'] for v in r))
 rows.append({'id':id,'state':'pass' if ok else 'fail','expected':str(expected),'observed':str(states),'mode':'adapter'})
try:
 add('20-POSITIVE',base,['parsed','parsed'])
 x=copy.deepcopy(base);x['version']=999;add('20-01',x,['partial','partial'])
 x=copy.deepcopy(base);x['files'][1]['ordinal']=1;add('20-04',x,['partial','partial'])
 x=copy.deepcopy(base);x['files'][0]['sha256']='c'*64;add('20-05',x,['partial','partial'])
 x=copy.deepcopy(base);x['files'][0]['untrusted']='SYNTHETIC-CANARY';add('20-07',x,['partial','partial'])
finally:g['bounded']=old
print(json.dumps({'version':1,'results':rows,'counts':{s:sum(r['state']==s for r in rows) for s in ['pass','fail','skip']}},sort_keys=True));sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)

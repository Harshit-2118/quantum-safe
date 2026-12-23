from pathlib import Path
import json,runpy,copy
root=Path(__file__).resolve().parents[1];m=runpy.run_path(str(root/'scripts/depth-inventory.py'));g=m['random_rows'].__globals__;old=g['bounded_process'];rows=[]
f={'ordinal':1,'language':'python','sha256':'a'*64,'source':'import secrets\nsecrets.token_hex(1)\n','path':'a.py'}
q={'version':1,'status':'complete','files':[{'input':1,'status':'complete','reason':'parsed'}],'facts':[{'input':1,'line':2,'column':1,'family':'random-source','provider':'secrets','role':'token-hex','state':'resolved','reason':'exact-import','conditional':False}]}
def test(x,rc=0,files=None):g['bounded_process']=lambda *a,**kw:(json.dumps(x).encode(),rc);return m['random_rows'](files or [f]);
def add(id,ok,detail=None):rows.append({'id':id,'state':'pass' if ok else 'fail',**({'detail':detail} if detail else {})})
def rejected(v):return v['status']=='partial' and not v['resolved'] and not v['unresolved'] and 'invalid-random-adapter-response' in v['reasonCodes']
add('RA01-complete',test(q)['resolved']==1)
x=copy.deepcopy(q);x['version']=True;add('RA02-version',rejected(test(x)))
x=copy.deepcopy(q);x['facts'][0]['role']='random-bytes';add('RA03-provider-role',rejected(test(x)))
x=copy.deepcopy(q);x['facts']*=2;add('RA04-duplicate',rejected(test(x)))
add('RA05-exit-contradiction',rejected(test(q,2)))
x=copy.deepcopy(q);x['facts'][0]['reason']='local-module-collision';add('RA06-resolved-reason',rejected(test(x)))
x=copy.deepcopy(q);x['facts'][0]['line']=9999;add('RA07-outside-source-coordinate',rejected(test(x)))
x=copy.deepcopy(q);x['facts'].append({**x['facts'][0],'provider':'os','role':'random-bytes'});add('RA08-conflicting-single-anchor',rejected(test(x)))
x=copy.deepcopy(q);x['status']='partial';x['files'][0]={'input':1,'status':'partial','reason':'parse-error'};add('RA09-parse-error-has-fact',rejected(test(x,2)))
x=copy.deepcopy(q);x['status']='partial';x['files'].append({'input':2,'status':'partial','reason':'unsupported-context'});x['facts'][0].update(state='unresolved',provider='unknown',role='unknown',reason='dynamic-context');add('RA10-complete-file-unresolved',rejected(test(x,2,[f,{**f,'ordinal':2,'path':'b.py'}])))
g['bounded_process']=old
r=m['report']([m['file_row'](f,'parsed',None,True,[])],random={'status':'complete','requestedFiles':1,'completeFiles':1,'partialFiles':0,'resolved':1,'unresolved':0,'reasonCodes':[],'distribution':[{'provider':'unknown','role':'unknown','state':'resolved','count':1}]})
try:m['validate_report'](r);ok=False
except (ValueError,TypeError,KeyError):ok=True
add('RA11-forged-comparison-random-authority',ok)
r=m['report']([m['file_row'](f,'parsed',None,True,[])],random={'status':'complete','requestedFiles':2,'completeFiles':2,'partialFiles':0,'resolved':0,'unresolved':0,'reasonCodes':[],'distribution':[]})
try:m['validate_report'](r);ok=False
except (ValueError,TypeError,KeyError):ok=True
add('RA12-random-admission-mismatch',ok)
print(json.dumps({'version':1,'lane':'independent synthetic root random receipt boundary, no target code','results':rows,'counts':{s:sum(x['state']==s for x in rows) for s in ('pass','fail')}},sort_keys=True))

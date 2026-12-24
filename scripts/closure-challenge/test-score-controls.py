"""Task-addressable scorer controls using real parser-backed product rows.
The deliberately contradictory/stale/unavailable rows are synthetic mutations
of actual observations, not claimed native parser or provider behavior.
"""
import argparse,copy,hashlib,json,pathlib,subprocess,sys,collections
P=pathlib.Path;A=argparse.ArgumentParser();A.add_argument('--checkout',type=P,default=P(__file__).resolve().parents[2]);a=A.parse_args();root=a.checkout.resolve()
sys.path.insert(0,str(root/'scripts/xxl'))
from accuracy_score import score
from label_contract import deduplicate_labels
H=lambda b:hashlib.sha256(b).hexdigest()
def check(v,msg='contract'):
 if not v:raise AssertionError(msg)
# All three inert sources + expected anchors predeclared; never execute target.
S=[
 ('PY','python','import hashlib\na=hashlib.sha256(b"x"); b=hashlib.sha512(b"y")\n',[(2,3,'hashlib','SHA-256','digest'),(2,27,'hashlib','SHA-512','digest')]),
 ('JS','javascript-typescript',"import * as crypt from 'node:crypto';\nlet a=crypt.createHash('sha256');\n",[(2,7,'node:crypto','SHA-256','digest')]),
 ('TS','javascript-typescript',"import {createHash} from 'node:crypto';\nconst a='sha384' as const;createHash(a);\n",[(2,27,'node:crypto','SHA-384','digest')]),
 ('PYC','python','import hashlib\nx=hashlib.sha256(b"l"); y=hashlib.sha256(b"r")\n',[(2,3,'hashlib','SHA-256','digest'),(2,27,'hashlib','SHA-256','digest')])
]
inputs=[{'id':id,'sha256':H(s.encode()),'source':s,'language':lang,'sourceSuffix':'.py' if id.startswith('PY') else '.ts' if id=='TS' else '.js'} for id,lang,s,f in S]
q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri(),str(root/'scripts/field-source-scan.mjs'),str(root),sys.executable],input=json.dumps(inputs),capture_output=True,text=True,timeout=100)
if q.returncode!=0:raise RuntimeError('native scanner command failed')
raw=json.loads(q.stdout);check(len(raw['files'])==len(S),'membership')
def row(id,unit,line,col,p,f,r,state='eligible',available=True,context='unknown'):
 return {'id':id,'case':unit,'unit':1,'project':unit,'language':{'PY':'python','PYC':'python','JS':'javascript','TS':'typescript'}[unit],'line':line,'column':col,'endLine':None,'endColumn':None,'provider':p,'family':f,'role':r,'evidence':'bound-static','state':state,'available':available,'context':context}
E=[];PRED=[]
for f,(id,lang,s,expected) in zip(raw['files'],S):
 check(f['id']==id and f['sha256']==H(s.encode()) and f['status']=='parsed','real parser source identity')
 for n,(l,c,p,fa,r) in enumerate(expected,1): E.append(row(id+':E'+str(n),id,l,c,p,fa,r))
 for x in f['rows']:
  if x['evidence']!='bound':continue
  anchor=x['sourceAnchor'];check(anchor is not None,'unanchored control')
  callee=x.get('callee') or ''; p=callee.split('.')[0] if id.startswith('PY') else ('node:crypto' if callee.startswith(('node:crypto.','crypto.')) else 'unknown')
  role=x['operation'] or ('digest' if x['callee'].endswith(('.sha256','.sha512','.createHash')) else 'unknown')
  PRED.append({**row(id+':P'+str(x['ordinal']),id,anchor['line'],anchor['column'],p,x['rule'],role,'definite-static',context='unknown'),'lexicalContext':x.get('context'),'advice':x.get('fieldAdvice') or {}})
# Test predeclared source coordinates exactly (typed UTF16, 1-based). No
# output-driven label edits. A baseline discrepancy fails and remains visible.
def pick(rows,id):return [x for x in rows if x['case']==id]
pyE=pick(E,'PY');pyP=pick(PRED,'PY');jsE=pick(E,'JS');jsP=pick(PRED,'JS');tsE=pick(E,'TS');tsP=pick(PRED,'TS');collisionE=pick(E,'PYC');collisionP=pick(PRED,'PYC')
def trip(s):return (s['tp'],s['fp'],s['fn'])
def change(r,**kw):return dict(r,**kw)
def raises(fn,reason):
 try:fn()
 except ValueError as e:return str(e)==reason
 return False
def expect(e,p,triple,**kw):return trip(score(e,p,normalized=True,**kw))==triple
def base():return expect(pyE,pyP,(2,0,0)) and expect(jsE,jsP,(1,0,0)) and expect(tsE,tsP,(1,0,0)) and expect(collisionE,collisionP,(2,0,0))
def one(e,p):return e[0],p[0]
e,p=one(jsE,jsP);f,q1=one(pyE,pyP)
rows=[]
def test(id,expected,fn):
 try:actual=fn();state='pass' if actual else 'fail'
 except Exception as x:actual=type(x).__name__;state='fail'
 rows.append({'id':id,'state':state,'expected':expected,'observed':str(actual),'mode':'measurement'})
# Duplicate prediction: one valid observation, then duplicate ID and distinct
# duplicate occurrence, then unavailable parser can't turn stale row into TP.
test('70-01','real bound row plus distinct duplicate -> 1TP/1FP/0FN',lambda:expect([e],[p,change(p,id='new-p')],(1,1,0)))
test('70-02','duplicate prediction ID rejected',lambda:raises(lambda:score([e],[p,p]),'duplicate-prediction-id'))
test('70-03','unavailable duplicate claims retained as contradictory, no TP',lambda:(z:=score([change(e,available=False)],[change(p,available=False),change(p,id='new-p',available=False)],normalized=True))['contradictoryUnavailable']==[p['id'],'new-p'] and trip(z)==(0,0,1))
# Distinct expected semantic keys at same source anchor: exactly one consumed.
test('70-04','one prediction cannot satisfy two distinct expected semantic identities',lambda:expect([e,change(e,id='other-role',role='signature-configuration')],[p],(1,0,1)))
test('70-05','duplicate label core, even distinct label IDs, rejected',lambda:raises(lambda:score([e,change(e,id='dup-label')],[p]),'duplicate-label-core'))
test('70-06','missing input retains both expected labels as unavailable',lambda:(z:=score([change(e,available=False),change(e,id='other-role',role='signature-configuration',available=False)],[]))['unavailable']==2 and trip(z)==(0,0,2))
# Family mismatches don't match via same coordinate/provider.
test('70-07','real two SHA families retain separate exact matches',lambda:expect(pyE,pyP,(2,0,0)))
test('70-08','stale prediction family wrong at same site -> extra+miss',lambda:expect([e],[change(p,family='SHA-512')],(0,1,1)))
test('70-09','unknown family cannot satisfy an eligible known-family label',lambda:(z:=score([e],[change(p,family='unknown',state='unknown')],normalized=True))['unknownPredictions']==[p['id']] and trip(z)==(0,0,1))
# Provider identity kept separate from spelling aliases.
test('70-10','actual node provider matched only in closed provider identity',lambda:expect([e],[p],(1,0,0)) and p['provider']=='node:crypto')
test('70-11','same family/location but deceptive owner yields miss+extra',lambda:expect([e],[change(p,provider='local-lookalike')],(0,1,1)))
test('70-12','conflicting stale source availability not admitted',lambda:raises(lambda:score([change(e,available=False)],[p]),'source-availability-conflict'))
# Purpose mismatch not operation recall; explicit unknown no guessed context.
test('70-13','actual bound digest without consumer keeps purpose unresolved and verifies context',lambda:(z:=score([e],[p],normalized=True))['context']=={'unknown':1} and trip(z)==(1,0,0) and p['advice'].get('recommendation')=='verify-context' and p['advice'].get('runtimeEvidence')=='not-collected')
test('70-14','wrong purpose separately diagnosed; no duplicate operation count',lambda:(z:=score([change(e,context='password-storage')],[change(p,context='file-integrity')],normalized=True))['context']=={'wrong':1} and trip(z)==(1,0,0))
test('70-15','unknown purpose remains explicit even with operation known',lambda:(z:=score([change(e,context='file-integrity')],[change(p,context='unknown')],normalized=True))['context']=={'unknown':1} and trip(z)==(1,0,0))
# Missing parser is a scorer unavailability control, not a native parser claim.
test('70-16','available actual native scanner positive and unavailable peer preserve denominator',lambda:(z:=score([e,change(f,available=False)],[p],normalized=True))['conditionalParsedRecall']==1 and z['unavailable']==1 and trip(z)==(1,0,1))
test('70-17','definite claim from unavailable parser explicitly contradictory',lambda:(z:=score([change(f,available=False)],[change(q1,available=False)]))['contradictoryUnavailable']==[q1['id']] and z['unavailable']==1)
test('70-18','missing parser followed by recovered actual native row replaces unavailable fact',lambda:trip(score([change(e,available=False)],[]))==(0,0,1) and expect([e],[p],(1,0,0)))
# Explicit duplicate-source alias controls, never silent dedup.
test('70-19','admitted alias of actual source pairs only once',lambda:expect([e],[change(p,unit=2)],(1,0,0),aliases={('JS',2):('JS',1)}))
test('70-20','cross-case duplicate-source alias rejected',lambda:raises(lambda:score([e],[p],aliases={('PY',1):('JS',1)}),'invalid-alias'))
test('70-21','unavailable alias cannot override source availability, later admitted alias can match',lambda:raises(lambda:score([e],[change(p,unit=2,available=False)],aliases={('JS',2):('JS',1)}),'source-availability-conflict') and expect([e],[change(p,unit=2)],(1,0,0),aliases={('JS',2):('JS',1)}))
# Undefined metrics, not arbitrary perfect scores.
test('70-22','empty actual language stratum has all undefined rates',lambda:all(score([],[])[k] is None for k in ('precision','recall','f1')))
test('70-23','orphan prediction gives precision zero, recall undefined',lambda:(z:=score([],[p]))['precision']==0 and z['recall'] is None and z['f1']==0)
test('70-24','unavailable label with no predictions precision undefined, recall zero',lambda:(z:=score([change(e,available=False)],[]))['precision'] is None and z['recall']==0 and z['unavailable']==1)
# Two actual same-line calls must pair by anchor.
test('70-25','actual same-line distinct anchors both score',lambda:len(collisionP)==2 and collisionP[0]['family']==collisionP[1]['family'] and collisionP[0]['line']==collisionP[1]['line'] and collisionP[0]['column']!=collisionP[1]['column'] and expect(collisionE,collisionP,(2,0,0)))
test('70-26','forced coordinate collision retains one extra and one miss',lambda:expect(collisionE,[collisionP[0],change(collisionP[1],column=collisionP[0]['column'])],(1,1,1)))
test('70-27','absent zero coordinate cannot become anchor; recovery via original real observation',lambda:raises(lambda:score(collisionE,[change(collisionP[0],column=0),collisionP[1]]),'source-position') and expect(collisionE,collisionP,(2,0,0)))
# Distinct non-credit synthetic advice control; independent real purposes absent.
test('03-23-synthetic','actual bound digest plus unsupported proposed migration is diagnosed',lambda:(z:=score([e],[change(p,recommendation='migrate')],normalized=True))['unsupportedAdvice']==[p['id']] and trip(z)==(1,0,0))
# Add actual complete native rows as verification context, not extra task credit.
print(json.dumps({'version':1,'suite':'closure-score-controls','sourceCases':4,'scannerDigest':H(q.stdout.encode()),'scannerCaseRows':{k:len(pick(PRED,k)) for k in ('PY','JS','TS','PYC')},'baselineCoordinateChecks':base(),'results':rows,'counts':dict(collections.Counter(r['state'] for r in rows))},separators=(',',':')))
sys.exit(0 if all(r['state']=='pass' for r in rows) and base() else 1)

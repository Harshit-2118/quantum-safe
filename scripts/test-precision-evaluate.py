"""Inert exact matcher controls; no genuine source or scanner predicates."""
import copy,json,runpy
from pathlib import Path
m=runpy.run_path(str(Path(__file__).with_name('precision-evaluate.py')))['measure'];digest='a'*64;other='b'*64
entry={'sourceId':'a','entryId':'a','sha256':digest,'language':'python'}
lab={'id':'a1','sourceId':'a','entryId':'a','sha256':digest,'startLine':1,'startColumn':1,'endLine':1,'endColumn':12,'family':'SHA-256','role':'hash','provider':'hashlib','context':'unknown','state':'operation','scope':'eligible-supported','confidence':'high'}
raw={'ordinal':1,'line':1,'column':4,'rule':'SHA-256','operation':None,'callee':'hashlib.sha256','evidence':'bound','sourceAnchor':{'line':1,'column':1}}
f={'id':'a','sha256':digest,'language':'python','status':'parsed','rows':[raw]}
L={'entries':[entry],'labels':[lab]};N={'files':[f]};rows=[]
def case(id,fn):
 try:fn();rows.append({'id':id,'state':'pass'})
 except AssertionError:rows.append({'id':id,'state':'fail'})
def check(x):assert x
def variant(l=None,n=None):return m(l or copy.deepcopy(L),n or copy.deepcopy(N))
case('PE-01-anchor-display',lambda:check(variant()['anchorExact']['tp']==1 and variant()['displayExact']['fn']==1))
D=copy.deepcopy(N);D['files'][0]['rows'].append({**raw,'ordinal':2});case('PE-02-duplicate-prediction',lambda:check(variant(n=D)['anchorExact']['fp']==1))
D=copy.deepcopy(N);D['files'][0]['rows'][0]['rule']='MD5';case('PE-03-wrong-family',lambda:check(variant(n=D)['anchorExact']['fp']==1 and variant(n=D)['anchorExact']['fn']==1))
D=copy.deepcopy(N);D['files'][0]['rows'][0]['sourceAnchor']=None;case('PE-04-missing-anchor',lambda:check(variant(n=D)['anchorExact']['fp']==1 and variant(n=D)['anchorExact']['fn']==1))
D=copy.deepcopy(N);D['files'][0]['status']='parser-unavailable';case('PE-05-unavailable',lambda:check(variant(n=D)['parsedEligible']==0 and variant(n=D)['anchorExact']['recall'] is None and len(variant(n=D)['unavailableLabelIds'])==1))
A=copy.deepcopy(L);A['labels'].append({**lab,'id':'a2'});case('PE-06-duplicate-source-label',lambda:check(variant(l=A)['eligible']==1 and variant(l=A)['duplicateLabelIds']==['a2']))
A=copy.deepcopy(L);A['labels'][0]['scope']='outside-contract';case('PE-07-outside-exact-compatible',lambda:check(len(variant(l=A)['unscoredBound'])==1 and variant(l=A)['anchorExact']['fp']==0))
D=copy.deepcopy(N);D['files'][0]['rows'][0]['rule']='MD5';case('PE-08-outside-wrong-family-not-exempt',lambda:check(variant(l=A,n=D)['anchorExact']['fp']==1))
A=copy.deepcopy(L);A['labels'][0]['scope']='negative';case('PE-09-negative-false-positive',lambda:check(variant(l=A)['anchorExact']['fp']==1))
A=copy.deepcopy(L);A['labels'][0]['scope']='unknown';case('PE-10-unknown-definite-not-exempt',lambda:check(variant(l=A)['anchorExact']['fp']==1))
A=copy.deepcopy(L);A['labels'].append({**lab,'id':'a2','scope':'negative'})
def conflict():
 try:variant(l=A)
 except ValueError:return
 assert False
case('PE-11-conflict',conflict)
D=copy.deepcopy(N);D['files'][0]['rows'][0]['sourceAnchor']['column']=8;case('PE-12-relaxed-separated',lambda:check(variant(n=D)['anchorExact']['tp']==0 and variant(n=D)['anchorRelaxedFamilyRoleLine']['tp']==1))
print(json.dumps({'results':rows,'passed':sum(x['state']=='pass' for x in rows),'failed':sum(x['state']=='fail' for x in rows)}));raise SystemExit(any(x['state']=='fail' for x in rows))

"""Owner-controlled source-only worksheet, not release approval."""
import collections,datetime,runpy
from pathlib import Path
M=runpy.run_path(str(Path(__file__).resolve().parent/'inventory_model.py'))
DECISIONS=('review-required','deferred','acknowledged','inventory-accepted')
OWNERS=('security','application','platform','compliance','unassigned')
def plan(x):
 M['validate'](x);digest=M['digest'](x)
 return {'version':1,'kind':'quantumsafe-advanced-review-plan','reportDigest':digest if x['disclosure']=='local' and x['sourceIdentity'] is not None else None,'disclosure':x['disclosure'],'humanReview':'pending','deploymentEvidence':'not-collected','items':[{'component':r['id'],'owner':'unassigned','state':'review-required','reason':'confirm-source-purpose-and-runtime'} for r in x['components'] if r['kind']=='operation'] if x['disclosure']=='local' else [],'reviewRequired':sum(r['kind']=='operation' for r in x['components'])}
def date(v):
 try:return isinstance(v,str) and len(v)==10 and datetime.date.fromisoformat(v)
 except ValueError:return False
def evaluate(x,records,today,restricted=True):
 M['validate'](x);M['require'](type(records)is list and len(records)<=M['MAX_FACTS'] and date(today),'invalid review request');cur=datetime.date.fromisoformat(today)
 # Disclosing a previously restricted input is never reversible, even with an
 # explicit local output flag. No local digest or component review rows emerge.
 restricted=restricted or x['disclosure']!='local' or x['sourceIdentity'] is None
 d=M['digest'](x);sites={r['id']:r for r in x['components'] if r['kind']=='operation'};by=collections.defaultdict(list);unknown=0
 for r in records:
  M['require'](M['exact'](r,('reportDigest','component','scope','decision','owner','expires')) and type(r['reportDigest'])is str and len(r['reportDigest'])==64 and all(c in '0123456789abcdef' for c in r['reportDigest']) and type(r['component'])is str and M['ID'].fullmatch(r['component']) and r['scope'] in ('source-document','metadata-only') and r['decision'] in DECISIONS and r['owner'] in OWNERS and date(r['expires']),'review row')
  if r['reportDigest']!=d or r['component'] not in sites:unknown+=1;continue
  by[r['component']].append(r)
 rows=[]
 for id in sorted(sites):
  v=by[id];state='review-required';owner='unassigned';reason='missing-record'
  if len(v)>1:reason='conflicting-records'
  elif v:
   r=v[0]
   if x['disclosure']!='local' or x['sourceIdentity'] is None or r['scope']!='source-document':reason='metadata-only'
   elif datetime.date.fromisoformat(r['expires'])<cur:reason='expired-record'
   elif r['owner']=='unassigned':reason='owner-unassigned'
   else:state=r['decision'];owner=r['owner'];reason='explicit-inventory-disposition'
  rows.append({'component':id,'state':state,'owner':owner,'reason':reason})
 counts=dict(sorted(collections.Counter(r['state'] for r in rows).items()))
 return {'version':1,'kind':'quantumsafe-advanced-review-result','disclosure':'restricted' if restricted else 'local','reportDigest':None if restricted else d,'reviewItems':[] if restricted else rows,'counts':counts,'unmatchedRecords':unknown,'humanReview':'pending','deploymentEvidence':'not-collected','releaseApproval':False}

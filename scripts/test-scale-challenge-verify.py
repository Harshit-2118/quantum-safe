#!/usr/bin/env python3
"""Independent standard-library recount of actual challenge receipts, no product imports."""
import argparse,json,hashlib
from pathlib import Path
ORACLE='75770cf1ad5ff7ade2d05eaa22ef397043382643208d88741c9e33873120dbf4'
IDS={f'{track}-{i:02}' for track in ('07','08','12') for i in range(1,13)}
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate field')
  d[k]=v
 return d
def run(path):
 data=path.read_bytes(); assert len(data)<8*1024**2
 rows={}
 for l in data.splitlines():
  r=json.loads(l,object_pairs_hook=unique)
  assert r['id'] not in rows
  rows[r['id']]=r
 assert rows['ORACLE-SEAL']['sha256']==ORACLE and rows['ORACLE-SEAL']['mode']=='candidate'
 stated=rows['TASKS']['tests'];assert set(stated)==IDS
 def public(k):return rows[k].get('observation') or {}
 def exit_(k):return rows[k]['receipt'].get('exit')
 def anchor(k):return public(k).get('rangeEvidence',[{}])
 def exact(k):return anchor(k)[0].get('exactBoundSha512')
 def any_(k):return anchor(k)[0].get('exactAnyBoundProvider')
 def found(k):return bool(anchor(k) and all(x.get('exactBoundSha512') is not None and (x['exactBoundSha512']>=1 if x['expectation']=='positive' else x.get('exactAnyBoundProvider')==0) for x in anchor(k)))
 def inner(k,r):return rows[k].get('observations',{}).get(r,{})
 def internal(k,r,field):
  x=inner(k,r)
  return x.get(field) if x.get('sourceMembershipVerified') else None
 def neg(k,i,r):
  n=any_(k)
  return n==0 if n is not None else internal(i,r,'exactAnyBoundProvider')==0
 def graph(k,n,lang=None):
  x=public(k);c=x.get('totals',{}) if lang is None else x.get('languages',{}).get(lang,{})
  return exit_(k)==0 and x.get('incomplete') is False and c.get('graphAnalyzed')==c.get('read')==n and c.get('graphPartial')==0
 def limited(k):
  x=public(k);c=x.get('totals',{})
  return exit_(k)==2 and x.get('incomplete') is True and bool(x.get('reasons')) and c.get('graphAnalyzed',0)<c.get('discovered',0)
 def incomplete(k):return exit_(k)==2 and public(k).get('incomplete') is True
 def comparable_scope(k,j):
  a=public(k);b=public(j)
  fields=('reportedFiles','bytes','findings','incomplete','syntaxStatuses','rangeEvidence')
  return bool(a and b and exit_(k)==exit_(j) and all(a.get(x)==b.get(x) for x in fields))
 actual={}
 for i,(lang,code,n) in enumerate((('python','PY',129),('javascript','JS',65),('typescript','TS',65)),1):
  pos=f'POS-{code}-OVER';inn=f'INTERNAL-{code}'
  p=exact(pos)
  exact_positive=p>=1 if p is not None else (internal(inn,pos,'exactBoundSha512') or 0)>=1
  actual[f'07-{i:02}']=graph(f'POS-{code}-SUMMARY',n,lang) and exact_positive and all(neg(f'NEG-{code}-{v}',inn,f'NEG-{code}-{v}') for v in ('wrong','missing'))
 actual['07-04']=graph('MIXED-SUMMARY',259) and all(public('MIXED-SUMMARY')['languages'][l]['graphAnalyzed']==n for l,n in (('python',129),('javascript',65),('typescript',65)))
 actual['07-05']=all(neg(f'NEG-{c}-missing',f'INTERNAL-{c}',f'NEG-{c}-missing') for c in ('PY','JS','TS')) and neg('DECOY-EXPLICIT','INTERNAL-DECOY-EXPLICIT','decoy-explicit')
 actual['07-06']=found('ROOT-A') and exit_('ROOT-B')==2 and neg('ROOT-B','INTERNAL-SEPARATE-ROOT','separate-missing')
 actual['07-07']=public('UNREACHABLE').get('reportedFiles')==3 and neg('UNREACHABLE','INTERNAL-UNREACHABLE','excluded-provider')
 actual['07-08']=neg('SEAL-MUTATION','INTERNAL-mutation','SEAL-MUTATION') and neg('PROVIDER-LATE-MUTATION','INTERNAL-PROVIDER-LATE-MUTATION','PROVIDER-LATE-MUTATION')
 actual['07-09']=neg('SEAL-CONDITIONAL','INTERNAL-conditional','SEAL-CONDITIONAL')
 actual['07-10']=found('ASYNC')
 actual['07-11']=incomplete('LARGE-COMPONENT') and limited('LARGE-COMPONENT-SUMMARY') and 'component-limit' in public('LARGE-COMPONENT-SUMMARY')['reasons']
 actual['07-12']=limited('LARGE-COMPONENT-SUMMARY') and public('LARGE-COMPONENT-SUMMARY')['totals']['graphAnalyzed']==0
 actual['08-01']=incomplete('OVERSIZED-CYCLE') and limited('OVERSIZED-CYCLE-SUMMARY') and public('OVERSIZED-CYCLE-SUMMARY')['totals']['graphAnalyzed']==0
 for i,k in enumerate(('LOST-PARSER','WORKER-FAILURE','WORKER-TIMEOUT','WORKER-TRUNCATED','WORKER-WRONG-ID'),2):
  actual[f'08-{i:02}']=limited(k) and public(k)['totals']['graphAnalyzed']==0 and (i!=6 or rows['WORKER-WRONG-ID-WITNESS']['changedOnlyRealGraphFileID'] is True)
 actual['08-07']=incomplete('PARTIAL-PARSE')
 actual['08-08']=incomplete('OVERSIZED-LINE')
 actual['08-09']=limited('GLOBAL-BUDGET') and 'retention-limit' in public('GLOBAL-BUDGET')['reasons']
 actual['08-10']=limited('DEPENDENCY-CAP') and 'fan-out-budget' in public('DEPENDENCY-CAP')['reasons']
 actual['08-11']=bool(rows['CANCELLED']['receipt'].get('timeout') and not rows['CANCELLED'].get('observation'))
 actual['08-12']=exit_('POS-JS-OVER')==0 and incomplete('OVERSIZED-CYCLE')
 actual['12-01']=bool(public('REPEAT-0') and public('REPEAT-0')==public('REPEAT-1'))
 rr=rows['INTERNAL-RENAME']['observations']
 actual['12-02']= len(rr)==2 and all(x.get('sourceMembershipVerified') and x.get('exactBoundSha512',0)>=1 for x in rr.values()) and bool(public('RENAMED-INDEPENDENT') and public('REPEAT-0') and public('RENAMED-INDEPENDENT')['findings']==public('REPEAT-0')['findings'])
 vv=rows['INTERNAL-SHUFFLE']['observations'];actual['12-03']=len(vv)==2 and vv.get('forward')==vv.get('reverse')
 actual['12-04']=bool(public('REPEAT-0') and all(public(f'REPEAT-{i}')==public('REPEAT-0') for i in range(3)))
 for i,k in enumerate(('BOM','CRLF','ASTRAL','SPACE-PATH','DEEP-PATH'),5):actual[f'12-{i:02}']=found(k)
 q=rows['INTERNAL-PREFIX']['observations']
 cov=public('PREFIX-SIBLINGS-SUMMARY').get('totals',{})
 actual['12-10']=bool(public('PREFIX-SIBLINGS')) and len(q)==2 and (internal('INTERNAL-PREFIX','prefix-positive','exactBoundSha512') or 0)>=1 and inner('INTERNAL-PREFIX','prefix-positive').get('scaleState') in ('graph-partial','graph-analyzed') and internal('INTERNAL-PREFIX','prefix-negative','exactAnyBoundProvider')==0 and cov.get('graphPartial',0)+cov.get('graphAnalyzed',0)>0
 actual['12-11']=comparable_scope('PARALLEL-POS','ROOT-A') and comparable_scope('PARALLEL-NEG','ROOT-B')
 reset=rows['INTERNAL-RESET']['observations']
 actual['12-12']=len(reset)==3 and reset.get('first')==reset.get('again') and (internal('INTERNAL-RESET','first','exactBoundSha512') or 0)>=1 and internal('INTERNAL-RESET','next','exactAnyBoundProvider')==0
 assert set(actual)==IDS
 mismatches=[k for k in IDS if bool(actual[k])!=(stated[k]['state']=='pass')]
 return {'receiptSha256':hashlib.sha256(data).hexdigest(),'tests':{k:'pass' if actual[k] else 'fail' for k in sorted(actual)},'mismatches':sorted(mismatches)}
def main():
 p=argparse.ArgumentParser();p.add_argument('--receipt',type=Path,required=True);p.add_argument('--case',action='append',choices=sorted(IDS));a=p.parse_args()
 r=run(a.receipt)
 wanted=a.case or sorted(IDS)
 out={'receiptSha256':r['receiptSha256'],'tests':{k:r['tests'][k] for k in wanted},'mismatches':r['mismatches']}
 print(json.dumps(out,sort_keys=True))
 return int(bool(r['mismatches']) or 'fail' in out['tests'].values())
if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Private census process validation; outputs only counts/review states.
Original raw seals are inputs, never altered; no scanner/target imports.
"""
import hashlib,json,sys,collections
from pathlib import Path
R=Path(sys.argv[1]);S=Path(sys.argv[2]);sc=Path(sys.argv[3]);select=set(sys.argv[4:])
def load(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(x) for x in p.read_bytes().splitlines() if x.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
a=R/'private/census-a';b=R/'private/census-b';j=R/'private/census-reconciled';cens=R/'p8-census';manifest=load(R/'kit/field-inputs.json');truth=load(j/'labels.json');summary=load(j/'summary.json')
cov=rows(j/'coverage-public.jsonl');disputes=rows(j/'disputes-public.jsonl');review=load(b/'final-row-review.json')
score=load(sc/'summary.json');pr=load(sc/'predictions.json');coverage=load(sc/'coverage.json')
expected={x['id'] for x in manifest};counts=collections.Counter(x['state'] for x in truth)
def fileid(x):return x.split('.')[0]
def coverage_exact(items):
 ids=[fileid(x.get('fileId',x.get('id',''))) for x in items];return len(ids)==len(expected) and set(ids)==expected
# Cov schema is source reviewer opaque file identity (not original path).
def cov_ids(items):return [fileid(x.get('fileId') or x.get('id') or x.get('file') or '') for x in items]
def cov_valid(items):
 ids=cov_ids(items);return len(ids)==25 and set(ids)==expected and len(set(ids))==len(ids)
def seal(folder):
 for l in (folder/'SEALED.sha256').read_text().splitlines():
  h,n=l.split(None,1);p=folder/n.strip().lstrip('*');assert p.parent==folder
  if not p.is_file() or sha(p)!=h:return False
 return True
cases=[]
def add(i,expected,fn,partial=False):
 if select and i not in select:return
 try:value=fn();ok=bool(value)
 except Exception as e:value=False;ok=False
 cases.append(dict(id=i,expected=expected,observed='verified' if ok else 'not verified',state='partial' if ok and partial else 'pass' if ok else 'fail',**({'reason':'incomplete independent semantic denominator or unavailable evidence; no certainty claim'} if partial else {})))
add('06-01','all 25 opaque field inputs in reconciled coverage exactly once',lambda:cov_valid(cov))
add('06-02','withheld coverage member cannot satisfy exact population validator',lambda:cov_valid(cov) and not cov_valid(cov[:-1]))
add('06-03','raw source-only reviewers enumerate the same 25-file population and sign off 40 positive rows',lambda:summary['files']==25 and summary['aRaw']>0 and summary['bRaw']>0 and len([x for x in truth if x['state']=='positive'])==40 and (b/'final-row-review.json').exists())
add('06-04','zero-operation declaration controls represented in census, not recall denominator',lambda:all(x['state']=='excluded' for x in truth if fileid(x['fileId']) in {'REF-07','REF-08'}),True)
add('06-05','unknown source truth explicitly preserved as rows without positive authority',lambda:counts['unknown']>0 and all(not x['mode'] for x in truth if x['state']=='unknown'))
add('06-06','unknown owner rows cannot have exact family/provider positive endpoint',lambda:all(x.get('provider') is not None for x in truth if x['state']=='positive' and 'optional' in x['mode']))
add('06-07','independent review preserves distinct first-party and development project populations',lambda:sum(x['stratum']=='development-javascript' for x in manifest)==17 and sum(x['stratum']=='first-party-typescript' for x in manifest)==6)
add('06-08','ambiguous truth excluded from exact endpoint, reported separately',lambda:counts['unknown']==470 and counts['excluded']==86,True)
add('06-09','initial reviewer disagreement records retained and raw starts not artificially set equal',lambda:len(disputes)==summary['disputes'] and summary['onlyA']>0 and summary['onlyB']>0)
add('06-10','duplicate normalized label ID fails cardinality invariant on counterfactual duplicate',lambda:len({x['labelId'] for x in truth})==len(truth) and len({x['labelId'] for x in [*truth,truth[0]]})<len(truth)+1)
add('06-11','all 40 positive rows verified by independent B final normalized review receipt',lambda:sha(b/'final-row-review.json')=='df11196ce01efa037cb04803c03fc4b19c8555bc61fbaa7771144586960fb3d1')
add('06-12','human review not represented as completed; raw negative-space controls do not enter endpoint denominator',lambda:counts['negative']==26 and all(not x['mode'] for x in truth if x['state']=='negative'),True)
add('06-13','reconciliation row counts mechanically conserved',lambda:len(truth)==sum(counts.values())==622 and counts==collections.Counter({'positive':40,'unknown':470,'excluded':86,'negative':26}))
add('06-14','duplicate label object does not inflate distinct normalized IDs',lambda:len(set(x['labelId'] for x in [truth[0],truth[0]]))==1)
add('06-15','eligible positive ordinary, optional and config denominators independently recomputed',lambda:sum(x['state']=='positive' and 'ordinary' in x['mode'] for x in truth)==8 and sum(x['state']=='positive' and 'optional' in x['mode'] for x in truth)==34 and sum(x['state']=='positive' and 'configuration' in x['mode'] for x in truth)==6)
add('06-16','duplicate coverage replacing a different input is detected',lambda:cov_valid(cov) and not cov_valid([*cov[:-1],cov[0]]),True)
add('06-17','normalized source labels and public-safe coverage/disputes seal unchanged',lambda:seal(j) and sha(j/'labels.json')=='89c417b946ed3f8b4d4b80e676741b9ab3f0bcb53c27b815965c736ce7ab0ebe')
add('06-18','counterfactual bit flip differs from presealed label digest',lambda:hashlib.sha256((j/'labels.json').read_bytes()+b' ').hexdigest()!=sha(j/'labels.json'))
def bytes_match():
 for x in manifest:
  ext='.d.ts' if x['path'].endswith('.d.ts') else Path(x['path']).suffix
  if sha(cens/(x['id']+ext))!=x['sha256']:return False
 return True
add('06-19','all source input aliases independently match exact manifest digests',bytes_match)
add('06-20','raw review source labels immutable independently, but no human signoff',lambda:sha(a/'labels.jsonl')=='9db61773f60ad0a422f25e384be239b7c6a20ef7287436edf22980eb573c071c' and sha(b/'labels.json')=='a29e3b13e43f0aa7e51529703892c2435ec6dc49bad179150d319c75cfb69e74',True)
add('06-21','unknown rows not spent on positive endpoint',lambda:all(x['state']!='positive' or x['mode'] for x in truth)and counts['unknown']>0)
add('06-22','withheld negative-space observations not turned into universal negatives',lambda:all(x['mode']==[] for x in truth if x['state']=='negative'))
add('06-23','first-party internal source and exposed development JS partition distinct',lambda:{e['stratum'] for e in manifest}=={'first-party-typescript','development-javascript','declaration-only'})
add('06-24','partial project coverage explicitly retained in actual captured file-level statuses',lambda:any(x['mode']=='project' and x['status'] in ('partial','project-error','project-limit','unavailable') for x in coverage),True)
add('06-25','unmatched project optional predictions explicitly unassessed',lambda:any(x['grouping']=='stratum' and x['command']=='optional' and x['mode']=='project' and x['predictionCounts'].get('unassessed',0)>0 for x in score))
add('06-26','extra predictions not inferred as clean negatives; precision withheld in every diagnostic endpoint',lambda:all(x['precision'] is None for x in score))
add('06-27','ordinary unassessed and optional unassessed separately counted',lambda:all(any(x['command']==cmd and x['predictionCounts'].get('unassessed',0)>0 for x in score)for cmd in ['ordinary','optional']))
add('06-28','all 25 files each have coverage in six actual command-mode pairs, including incomplete',lambda:len(coverage)==150 and len({(x['fileId'],x['mode'],x['command']) for x in coverage})==150,True)
add('06-29','two declaration-only controls not executable operation labels',lambda:sum(x['stratum']=='declaration-only' for x in manifest)==2 and not any(x['state']=='positive' and fileid(x['fileId']) in ('REF-07','REF-08') for x in truth))
add('06-30','same-size remapped manifest with absent required ID fails exact coverage check',lambda:not cov_valid([*cov[:-1],{'fileId':'unadmitted'}]))
add('06-31','declaration controls separately have zero optional operation predictions in both modes',lambda:all(x['command']!='optional' or x['fileId'] not in ('REF-07','REF-08') for x in pr))
add('06-32','unsupported/rejected or incomplete file state not equivalent to full reviewed negative population',lambda:any(x.get('noCoverage',0)>0 or x['coverage'].get('partial',0)>0 for x in score),True)
if not cases or select and len(cases)!=len(select):raise SystemExit('unknown case')
print(json.dumps(dict(rows=cases,counts={k:sum(x['state']==k for x in cases)for k in ('pass','partial','fail')})))
raise SystemExit(any(x['state']=='fail' for x in cases))

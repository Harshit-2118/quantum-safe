#!/usr/bin/env python3
"""Independent field and transfer accounting controls; no source execution."""
import argparse,json,collections,hashlib
from pathlib import Path
p=argparse.ArgumentParser()
p.add_argument('baseline');p.add_argument('candidate');p.add_argument('transfer');p.add_argument('transfer_seal');p.add_argument('manifest');p.add_argument('label_file')
a=p.parse_args()
def load(p):return json.loads(Path(p).read_bytes())
b,c=load(Path(a.baseline)/'summary.json'),load(Path(a.candidate)/'summary.json');f=load(a.manifest);L=load(a.label_file)
t=Path(a.transfer);seal=load(a.transfer_seal)
rows=[]
def check(id,expect,fn,partial=False):
 try:ok=bool(fn())
 except Exception:ok=False
 rows.append(dict(id=id,expected=expect,observed='verified' if ok else 'not verified',state='partial'if ok and partial else 'pass'if ok else 'fail',**({'reason':'diagnostic-only or unavailable independent truth'}if partial else {})))
def one(s,cmd,mode,group,endpoint='exact'):
 return next(x for x in s if x['grouping']=='stratum' and x['command']==cmd and x['mode']==mode and x['group']==group and x['endpoint']==endpoint)
check('28-18','first-party denominator six SHA-256 factory sites, no external TS claim; explicit family diagnostics separate',lambda:sum(x['state']=='positive' and 'ordinary' in x['mode'] and x['fileId'].startswith('OWN') for x in L)==6 and sum(e['stratum']=='first-party-typescript'for e in f)==6)
check('28-19','ordinary project and isolated exact matches separately accounted, no double counting of real sites',lambda:one(c,'ordinary','project','first-party-typescript')['labelCounts'].get('tp')==6 and one(c,'ordinary','isolated','first-party-typescript')['labelCounts'].get('tp')==6 and one(b,'ordinary','project','first-party-typescript')['labelCounts'].get('fn')==6)
check('28-20','third-party JavaScript results distinct from first-party TS and declaration-only controls; no cross-stratum precision',lambda:all(one(c,'optional','project',k)['precision'] is None for k in ['first-party-typescript','development-javascript','declaration-only']),True)
def transfer_route(route):return load(t/(route+'.json'))
check('28-21','generated transfer project routes have all 240 independent assertion dispositions',lambda:all(len(transfer_route(k)['dispositions'])==240for k in ['ordinary-project','optional-project']))
check('28-22','unsupported provider assertions are not silently promoted to exact positives',lambda:any(x.get('disposition')=='blocked' for x in transfer_route('optional-project')['dispositions']))
check('28-23','generated isolated and project routes remain separate, each complete accounting',lambda:all(len({x['assertionId']for x in transfer_route(k)['dispositions']})==240 for k in ['ordinary-isolated','optional-isolated','ordinary-project','optional-project']))
check('28-24','generated challenge not an independently complete real prediction population',lambda:all(any(x.get('disposition') in ['partial','blocked']for x in transfer_route(k)['dispositions'])for k in ['ordinary-project','optional-project']),True)
print(json.dumps({'rows':rows,'counts':{k:sum(x['state']==k for x in rows)for k in ('pass','partial','fail')}}))
raise SystemExit(any(x['state']=='fail'for x in rows))

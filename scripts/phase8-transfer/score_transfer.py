#!/usr/bin/env python3
"""Transfer-only adjudication wrapper, without source generation or detector imports.
Uses frozen truth + canonical scorer unchanged; output is source-free IDs and counts.
"""
import argparse,hashlib,json,runpy
from collections import Counter,defaultdict
from pathlib import Path
def read(p):return json.loads(Path(p).read_bytes())
def digest(p):return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def emit(p,v):Path(p).write_text(json.dumps(v,sort_keys=True,separators=(',',':'))+'\n')
def label_rows(root,manifest):
 seal=read(root/'SEALED.json')
 for f,h in seal['files'].items():
  if digest(root/f)!=h:raise ValueError('seal-mismatch '+f)
 lookup={(x['group'],x['relativePath']):x for x in manifest}
 labels={}
 for line in (root/'normalized-labels.jsonl').read_text().splitlines():
  src=json.loads(line); _,name=src['file'].split('/',1); file=lookup[(src['project'],name)]
  if file['sha256']!=src['source_sha256']:raise ValueError('source identity mismatch')
  e=src['endpoint']; state=src['state']; fields=src['expected_key'] if state=='positive' else src['forbidden_key']
  labels[src['assertion_id']]=dict(labelId=src['assertion_id'],fileId=file['id'],start=e['start_utf16'],end=e['end_utf16_exclusive'],state='unknown' if state=='uncertain' else state,semanticState=state,project=src['project'],**fields)
 if len(labels)!=240:raise ValueError('expected exactly 240 labels')
 return labels
def qualify(p,command):
 if command=='ordinary':return p.get('nativeBound') is True and p.get('publicMatch') is True and p.get('cliAccepted') is True
 return p.get('claimTier')=='source-only'
def adjudicate(labels,cap,command,mode,compare,policy):
 allp=[x for x in read(cap/'predictions.json') if x['command']==command and x['mode']==mode]
 cov={x['fileId']:x for x in read(cap/'coverage.json') if x['command']==command and x['mode']==mode}
 runs=[x for x in read(cap/'runs.json') if x['kind']==command and x['mode']==mode]
 exits={f:r for r in runs for f in r['files']}
 eligible=[x for x in allp if qualify(x,command)]
 canon=compare(list(labels.values()),eligible,'exact',command,mode,policy)
 outcomes={x['id']:x for x in canon['outcomes'] if x['kind']=='label'}
 pred_outcomes=[x for x in canon['outcomes'] if x['kind']=='prediction']
 for p in allp:
  if not qualify(p,command):pred_outcomes.append(dict(kind='prediction',id=p['predId'],state='unassessed',reason='ordinary-no-public-match-or-optional-not-source-only'))
 if len(pred_outcomes)!=len(allp):raise ValueError('prediction accounting loss')
 byfile=defaultdict(list)
 for row in allp:byfile[row['fileId']].append(row)
 dispositions=[]
 for lid,l in sorted(labels.items()):
  f=l['fileId']; c=cov.get(f,{}); run=exits.get(f,{}); state=l['semanticState']; exact=outcomes[lid]
  source_only=[p for p in byfile[f] if qualify(p,command)]
  start=[p for p in source_only if p.get('start')==l['start']]
  geom=[p for p in start if command=='ordinary' or p.get('end')==l['end']]
  mac=lambda p: isinstance(p.get('family'),str) and p['family'].startswith('HMAC-')
  macs=[p for p in geom if mac(p)]
  near=[p for p in start if mac(p) and p not in macs]
  role=[p for p in geom if all(p.get(k)==l.get(k) for k in ('origin','operation','role'))]
  rawgeom=[p for p in byfile[f] if p.get('start')==l['start'] and (command=='ordinary' or p.get('end')==l['end'])]
  rawmac=[p for p in rawgeom if mac(p)]
  unsupported=l['provider'] is None
  accepted=c.get('cliAccepted') is True and run.get('accepted') is True
  clean=accepted and c.get('status')=='parsed' and run.get('exit')==0
  # Preserve canonical exact state. Conservative additional evidence annotation:
  # broad same-geometry definite HMAC on explicit negative/uncertainty is contrary
  # even if role/provider differs, but is not reclassified a strict exact FP.
  if not accepted:
   disposition='blocked'; reason='actual-cli-unavailable-or-rejected'
  elif state=='positive':
   if unsupported:
    disposition='blocked';reason='closed-provider-unsupported'
   elif exact['state']=='tp':
    disposition='pass';reason='exact-one-to-one-qualified'
    if any(p.get('family')!=l['family'] or p.get('provider')!=l['provider'] for p in role):
     disposition='partial';reason='exact-plus-contradictory-reviewed-field'
   elif role or macs or near or rawmac:
    disposition='partial';reason='nonexact-or-unqualified-hmac-evidence'
   elif c.get('status')!='parsed':
    disposition='partial';reason='source-status-incomplete-no-exact'
   else:
    disposition='fail';reason='no-exact-native-claim'
  elif state=='negative':
   if exact['state']=='negative-violation' or macs:
    disposition='fail';reason='definite-hmac-on-negative-endpoint'
   elif near or rawmac:
    disposition='partial';reason='nonexact-or-unqualified-hmac-on-negative'
   elif unsupported:
    disposition='blocked';reason='closed-provider-unsupported'
   elif clean:
    disposition='pass';reason='forbidden-claim-withheld-clean-route'
   else:
    disposition='partial';reason='absence-on-incomplete-route-not-clean-negative'
  else:
   if macs:
    disposition='fail';reason='definite-hmac-at-unresolved-endpoint'
   elif near or rawmac:
    disposition='partial';reason='near-or-unqualified-hmac-at-unresolved-endpoint'
   elif unsupported:
    disposition='blocked';reason='closed-provider-unsupported'
   elif clean:
    disposition='pass';reason='no-definite-hmac-clean-route'
   else:
    disposition='partial';reason='no-definite-hmac-incomplete-route'
  dispositions.append(dict(assertionId=lid,project=l['project'],semanticState=state,disposition=disposition,reason=reason,canonical=exact['state'],paired=exact.get('pair'),status=c.get('status','unavailable'),cliExit=run.get('exit'),accepted=accepted,exactRoleClaims=[p['predId'] for p in role],sameGeomDefiniteHmac=[p['predId'] for p in macs],nearStartHmac=[p['predId'] for p in near],rawSameGeomHmac=[p['predId'] for p in rawmac]))
 assert len(dispositions)==240
 # receipts expose categories/IDs and status/exit, no source bytes, paths, snippets or identifiers
 return dict(command=command,mode=mode,labels=240,counts=dict(Counter(x['disposition'] for x in dispositions)),byState={s:dict(Counter(x['disposition'] for x in dispositions if x['semanticState']==s)) for s in ('positive','negative','uncertain')},canonicalLabelCounts=canon['labelCounts'],canonicalPredictionCounts=canon['predictionCounts'],allPredictionCounts=dict(Counter(x['state'] for x in pred_outcomes)),allPredictions=len(allp),precision=None,precisionReason='prediction adjudication incomplete',dispositions=dispositions,predictionDispositions=pred_outcomes,runs=runs,coverage=list(cov.values()))
def main():
 a=argparse.ArgumentParser();a.add_argument('--sealed',required=True,type=Path);a.add_argument('--manifest',required=True,type=Path);a.add_argument('--capture-ordinary',required=True,type=Path);a.add_argument('--capture-optional',required=True,type=Path);a.add_argument('--scorer',required=True,type=Path);a.add_argument('--out',required=True,type=Path);x=a.parse_args()
 if x.out.exists():raise SystemExit('output exists')
 x.out.mkdir()
 labels=label_rows(x.sealed,read(x.manifest));sc=runpy.run_path(str(x.scorer));policy=sc['read'](x.scorer.with_name('phase8-field-policy.json'))
 summary={}
 for command,cap in [('ordinary',x.capture_ordinary),('optional',x.capture_optional)]:
  for mode in ('project','isolated'):
   d=adjudicate(labels,cap,command,mode,sc['compare'],policy)
   key=command+'-'+mode;emit(x.out/(key+'.json'),d)
   summary[key]={k:d[k] for k in ('labels','counts','byState','canonicalLabelCounts','canonicalPredictionCounts','allPredictionCounts','allPredictions','precision','precisionReason')}
   summary[key]['runs']={'count':len(d['runs']),'accepted':sum(r['accepted'] for r in d['runs']),'exitCounts':dict(Counter(str(r['exit']) for r in d['runs']))}
 out={'schema':'phase8-transfer-adjudication-v1','truthSealSha256':digest(x.sealed/'SEALED.json'),'normalizedLabelsSha256':digest(x.sealed/'normalized-labels.jsonl'),'canonicalScorerSha256':digest(x.scorer),'canonicalPolicySha256':digest(x.scorer.with_name('phase8-field-policy.json')),'summary':summary,'sourceClaimOnly':True,'humanIndependence':'pending'}
 emit(x.out/'summary.json',out)
 hashes={f.name:digest(f) for f in sorted(x.out.iterdir()) if f.is_file()};emit(x.out/'RECEIPT-SEAL.json',hashes)
 print(json.dumps(summary,sort_keys=True))
if __name__=='__main__':main()

"""Source-first sealed internal scorer. Never imports or executes scanner or fixtures.
Private answer file stays local; sanitized pairing and scope rows may be delivered."""
import argparse,collections,hashlib,json,pathlib,math
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
LANGS=['python','javascript','typescript','java','go']
# Fixed explicit spelling aliases only. Evidence tier NEVER normalized.
MAPS={'provider':{'crypto':'node:crypto','node.crypto':'node:crypto','webcrypto':'webcrypto.subtle'},'family':{'SHA256':'SHA-256','SHA384':'SHA-384','SHA512':'SHA-512','SHA224':'SHA-224','SHA1':'SHA-1','HMAC-SHA-256':'HMAC-SHA256','HMAC-SHA-384':'HMAC-SHA384','HMAC-SHA-512':'HMAC-SHA512','HMAC-SHA-1':'HMAC-SHA1','HmacSHA256':'HMAC-SHA256','HmacSHA512':'HMAC-SHA512'},'role':{'hash':'digest','message-authentication':'mac'}}
def need(ok,msg):
 if not ok:raise ValueError(msg)
def read(p,digest=None):
 raw=Path(p).read_bytes();need(digest is None or H(raw)==digest,'digest mismatch')
 def uniq(pairs):
  o={}
  for k,v in pairs:need(k not in o,'duplicate JSON key');o[k]=v
  return o
 return json.loads(raw,object_pairs_hook=uniq,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
def sourcekey(case):
 return H(json.dumps([[i,f['sha256']] for i,f in enumerate(case['files'],1)],separators=(',',':')).encode())
def key(row,normalized):
 x=dict(row)
 if normalized:
  for k,mp in MAPS.items():x[k]=mp.get(x[k],x[k])
 return tuple(x[k] for k in ('case','unit','line','column','provider','family','role','evidence'))
def confusion(tp,fp,fn,unknown,unavailable):
 return {'tp':tp,'fp':fp,'fn':fn,'eligible':tp+fn,'unknown':unknown,'unavailable':unavailable,'precision':tp/(tp+fp) if tp+fp else None,'recall':tp/(tp+fn) if tp+fn else None,'f1':2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}
def pos_valid(line,col):return type(line)is int and type(col)is int and line>0 and col>0
def classify_case(c,l,r,mode,phase,exposed):
 cid=c['id'];lang=c['language'];normalized=mode=='normalized'
 need(r['id']==cid and r['language']==lang and r['sourceDigest']==sourcekey(c),'prediction binding')
 fs=r['files'];need(len(fs)==len(c['files']),'file roster mismatch')
 av={};predict={};unanchored=[];uncertain=[];text=0;pred_diag=[]
 for unit,(f,p) in enumerate(zip(c['files'],fs),1):
  need(f['sha256']==p['sha256'] and p['ordinal']==unit and type(p['parserParsed'])is bool,'prediction member identity')
  av[unit]=p['parserParsed'];text+=len(p['textObservations'])
  for j,x in enumerate(p['observations'],1):
   pid=f'{cid}:p:{unit}:{j}'
   need(x['certainty'] in ('definite','definite-static','possible','unknown','unsupported'),'invalid certainty')
   # Known family but unknown authority/role/algorithm cannot be credited.
   known=all(x.get(k) not in ('unknown',None,'') for k in ('family','provider','role'))
   usable=av[unit] and known and x['certainty'] in ('definite','definite-static','possible') and x['evidence'] in ('bound-static','source-only')
   if not usable:
    uncertain.append(pid);continue
   line,col=(x.get('line'),x.get('column')) if normalized or lang=='java' else (x.get('displayLine'),x.get('displayColumn'))
   if not pos_valid(line,col):
    unanchored.append(pid)
    pred_diag.append({'id':pid,'certainty':x['certainty'],'evidence':x['evidence'],'withheldAnchor':True})
    continue
   predict[pid]={'id':pid,'case':cid,'unit':unit,'line':line,'column':col,'family':x['family'],'provider':x['provider'],'role':x['role'],'evidence':x['evidence'],'certainty':x['certainty'],'endLine':x.get('endLine') if lang=='java' else None,'endColumn':x.get('endColumn') if lang=='java' else None}
 # One-to-one exact match by identity + start + provider/family/role/evidence. For Java, exact end required.
 expected={f'{cid}:e:{j}':{'id':f'{cid}:e:{j}','case':cid,'unit':x['sourceOrdinal'],**{k:x[k] for k in ('line','column','family','provider','role','evidence','endLine','endColumn')}} for j,x in enumerate(l['expectedFacts'],1)}
 expectedkeys=[key(x,normalized) for x in expected.values()]
 need(len(expectedkeys)==len(set(expectedkeys)),'duplicate expected key')
 used=set();pairs=[];miss=[];extras=[];unavailable=[]
 for eid,e in expected.items():
  if not av[e['unit']]:
   unavailable.append(eid);miss.append(eid);continue
  choices=[pid for pid,p in sorted(predict.items()) if pid not in used and key(e,normalized)==key(p,normalized)]
  if lang=='java':choices=[pid for pid in choices if (predict[pid]['endLine'],predict[pid]['endColumn'])==(e['endLine'],e['endColumn'])]
  if choices:
   pid=choices[0];used.add(pid);pairs.append([eid,pid])
  else:miss.append(eid)
 extras=[pid for pid in predict if pid not in used]+unanchored
 fc=[pid for pid in extras if pid in predict and predict[pid]['certainty'] in ('definite','definite-static') and l['disposition'] in ('negative','unknown')]
 fc.extend(x['id'] for x in pred_diag if x['certainty'] in ('definite','definite-static') and l['disposition'] in ('negative','unknown'))
 # Diagnostics may identify source-only vs bound differences but assign no credit.
 mismatches=[]
 for eid in miss:
  e=expected[eid]
  for pid in extras:
   if pid not in predict:continue
   p=predict[pid]
   if e['unit']==p['unit'] and e['line']==p['line']:
    differences=[k for k in ('column','family','provider','role','evidence') if e[k]!=p[k]]
    if lang=='java' and (e['endLine'],e['endColumn'])!=(p['endLine'],p['endColumn']):differences.append('end-span')
    mismatches.append({'label':eid,'prediction':pid,'differingFields':differences})
 return {'phase':phase,'mode':mode,'case':cid,'language':lang,'group':exposed,'sourceDigest':sourcekey(c),'disposition':l['disposition'],'status':r['status'],'files':len(av),'parsed':sum(av.values()),'eligibleFacts':len(expected),'matches':pairs,'missed':miss,'extras':extras,'unavailableLabels':unavailable,'unknownPredictions':uncertain,'textOnly':text,'falseCertainty':fc,'mismatchDiagnostics':mismatches}
def metrics(rows):
 out=[]
 for phase in dict.fromkeys(r['phase'] for r in rows):
  for mode in ('raw','normalized'):
   for lang in LANGS:
    rr=[r for r in rows if (r['phase'],r['mode'],r['language'])==(phase,mode,lang)]
    need(len(rr)==30,'missing case roster')
    base={'language':lang,'split':phase,'match':mode}
    if sum(r['parsed'] for r in rr)==0:out.append({**base,'unmeasured':'Native parser unavailable; full authored eligible denominator retained in scope rows.'})
    else:out.append({**base,**aggregate(rr)})
 return out
def aggregate(rows):
 return confusion(sum(len(r['matches']) for r in rows),sum(len(r['extras']) for r in rows),sum(len(r['missed']) for r in rows),sum(r['disposition']=='unknown' for r in rows),sum(len(r['unavailableLabels']) for r in rows))
def diagnostic(rows):
 result={}
 for phase in dict.fromkeys(r['phase'] for r in rows):
  for mode in ('raw','normalized'):
   rr=[r for r in rows if (r['phase'],r['mode'])==(phase,mode)]
   parsed=[r for r in rr if r['parsed']>0]
   neg=[r for r in parsed if r['disposition']=='negative'];unk=[r for r in parsed if r['disposition']=='unknown']
   result[phase+':'+mode]={'nativeOnly':aggregate(parsed),'coverageInclusive':aggregate(rr),'filesRequested':sum(r['files'] for r in rr),'filesParsedOrRetained':sum(r['parsed'] for r in rr),'filesParsed':sum(r['parsed'] for r in rr),'caseStatusCounts':dict(collections.Counter(r['status'] for r in rr)),'negativeParsedCases':len(neg),'negativeExtraCases':sum(bool(r['extras']) for r in neg),'negativeDefiniteCases':sum(bool(r['falseCertainty']) for r in neg),'unknownParsedCases':len(unk),'unknownExtraCases':sum(bool(r['extras']) for r in unk),'unknownDefiniteCases':sum(bool(r['falseCertainty']) for r in unk),'falseCertainty':sum(len(r['falseCertainty']) for r in rr),'unknownPredictions':sum(len(r['unknownPredictions']) for r in rr)}
 return result
def main():
 p=argparse.ArgumentParser();p.add_argument('--phase-prediction',action='append',nargs=3,metavar=('PHASE','PATH','SHA'),required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--exposed-groups',type=Path);p.add_argument('--public-plan',type=Path,required=True);p.add_argument('--seal',type=Path,required=True);p.add_argument('--private-labels',type=Path,required=True);p.add_argument('--private-groups',type=Path,required=True);a=p.parse_args()
 seal=read(a.seal);plan=read(a.public_plan,seal['planSha256'])
 preds={}
 # Verify both baseline and first predictions are pinned before opening any answer file.
 for phase,file,digest in a.phase_prediction:
  need(phase in ('baseline','first','post') and phase not in preds,'invalid phase')
  pp=read(file,digest)
  need(pp['publicPlanSha256']==seal['planSha256'] and pp['answersAccessed'] is False and pp['scoring']=='not-run','prediction provenance')
  preds[phase]=(pp,digest)
 need(set(('baseline','first'))<=preds.keys(),'baseline and first locks required')
 labels=read(a.private_labels,seal['labelSha256']);groups=read(a.private_groups,seal['groupSha256'])
 need(labels['planSha256']==seal['planSha256'],'label plan mismatch')
 cases=plan['cases'];need(len(cases)==len(labels['labels'])==150,'case roster')
 cb={c['id']:c for c in cases};lb={l['id']:l for l in labels['labels']};need(len(cb)==len(lb)==150 and set(cb)==set(lb),'case IDs')
 exposed=set(read(a.exposed_groups)) if a.exposed_groups else set()
 rows=[]
 for phase,(pp,digest) in preds.items():
  by={x['id']:x for x in pp['results']};need(len(by)==len(pp['results'])==150 and set(by)==set(cb),'predicted roster')
  for mode in ('raw','normalized'):
   for cid,c in cb.items():
    l=lb[cid];need(l['disposition'] in ('eligible','negative','unknown') and bool(l['expectedFacts'])==(l['disposition']=='eligible'),'label disposition')
    rows.append(classify_case(c,l,by[cid],mode,phase,'informed' if cid in exposed else 'uninformed'))
 m=metrics(rows);summary={'seal':seal,'predictionSha256':{k:v[1] for k,v in preds.items()},'privateAnswersExported':False,'humanReview':'pending','coverageConvention':'parserParsed denotes complete native parser receipt, or Java source-only partial receipt with retained observations. Partial and unavailable statuses remain separate. No absent/incomplete prediction is treated as a proven negative.','metricRows':m,'diagnostics':diagnostic(rows),'exposure': ['labels-sealed','baseline-predictions-sealed','first-predictions-sealed','answers-opened']+(['post-predictions-sealed'] if 'post' in preds else [])}
 a.output.mkdir(parents=True,exist_ok=False)
 (a.output/'scores.json').write_text(json.dumps(summary,sort_keys=True,separators=(',',':'))+'\n',encoding='utf8')
 with (a.output/'detail-challenge.jsonl').open('x',encoding='utf8') as f:
  for row in rows:f.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
 print(json.dumps({'scoresSha256':H((a.output/'scores.json').read_bytes()),'rows':len(rows),'diagnostics':summary['diagnostics']},separators=(',',':')))
if __name__=='__main__':main()

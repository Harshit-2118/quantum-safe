"""Additive exact identity analysis over sealed precision factorial receipts."""
import argparse,collections,hashlib,json,pathlib,runpy
P=pathlib.Path
R=runpy.run_path(str(P(__file__).with_name('benchmark-recovery-evaluate.py')))
def read(p):return json.loads(p.read_bytes())
def jl(p,rs):p.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'),allow_nan=False)+'\n' for r in rs))
def matched(score,mode):
 return {r['label']:r['prediction'] for r in score['rows'][mode] if r['label'] and r['prediction']}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for k in ('handoff','scans','evidence'):p.add_argument('--'+k,type=P,required=True)
 a=p.parse_args();h,s,e=[getattr(a,k).resolve() for k in ('handoff','scans','evidence')]
 R['evaluate'](h,s,e,False)
 transitions=[];products=[];factor=[];discrep=[]
 for split in ('repair','replication'):
  for mode in ('project','isolated'):
   cohort={k:read(s/f'{k}-{split}-{mode}.json') for k in ('base-old','base-new','final-old','final-new')}
   scores={k:read(s/f'score-{k}-{split}-{mode}.json') for k in cohort}
   for phase in ('base','final'):
    old=cohort[phase+'-old'];new=cohort[phase+'-new']
    assert old['files']==new['files'] and old['suppressed']==new['suppressed']
    assert new['recoveryReceiptSha256']==hashlib.sha256((s/f'{phase}-old-{split}-{mode}.json').read_bytes()).hexdigest()
    pp={r['id']:r for r in old['predictions']};pn={r['id']:r for r in new['predictions']}
    assert pp.keys()==pn.keys()
    for id,v in pp.items():
     w=pn[id]
     for k in ('id','file','start','end','anchorStart','anchorEnd','evidenceTier','inclusion','operation','recommendation'):assert v[k]==w[k]
     if v['provider']!=w['provider']:assert (v['provider'],w['provider'])==('OpenSSL.SSL','OpenSSL') and w['raw']['nativeProvider']==v['provider']
    factor.append(dict(phase=phase,split=split,mode=mode,productRows=len(pp),projectionRows=len(pn),exactProjectionTransforms=new['precisionTransforms'],unchangedMembership=True))
   withold={phase:{r['id']:r for r in cohort[phase+'-old']['predictions']} for phase in ('base','final')}
   for phase,other in [('base','final'),('final','base')]:
    for id,r in withold[phase].items():
     if id not in withold[other]:
      products.append(dict(phase=phase,split=split,mode=mode,change='missing-from-final' if phase=='base' else 'new-in-final',id=id,file=r['file'],start=r['start'],end=r['end'],anchorStart=r['anchorStart'],anchorEnd=r['anchorEnd'],provider=r['provider'],family=r['family'],operation=r['operation'],tier=r['evidenceTier'],productId=r.get('productId'),role=r['role']))
   for endpoint in ('strict','canonical'):
    mm={k:matched(v,endpoint) for k,v in scores.items()}
    base=mm['base-old'];end=mm['final-new'];native=mm['final-old'];adapter=mm['base-new']
    for id in sorted(base.keys()|end.keys()):
     if id in base and id in end:state='retained'
     elif id in base:state='lost'
     elif id in native and id not in adapter:state='extractor-only'
     elif id in adapter and id not in native:state='projection-only'
     elif id in native and id in adapter:state='either'
     else:state='joint'
     transitions.append(dict(split=split,mode=mode,endpoint=endpoint,label=id,state=state,before=base.get(id),after=end.get(id),baseNew=adapter.get(id),finalOld=native.get(id)))
    factor.append(dict(split=split,mode=mode,endpoint=endpoint,counts={k:v[endpoint] for k,v in scores.items()},changes=dict(collections.Counter(r['state'] for r in transitions if r['split']==split and r['mode']==mode and r['endpoint']==endpoint))))
 jl(e/'detail-precision-factorial.jsonl',factor);jl(e/'detail-precision-transitions.jsonl',transitions);jl(e/'detail-precision-product-changes.jsonl',products)
 print(json.dumps({'factors':len(factor),'transitions':len(transitions),'productChanges':len(products)},sort_keys=True))
if __name__=='__main__':main()

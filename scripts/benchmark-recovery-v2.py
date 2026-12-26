"""Replay the unchanged V2 endpoint and compare native controls."""
import argparse,collections,json,pathlib,runpy
P=pathlib.Path
S=P(__file__).resolve()
R=runpy.run_path(str(S.with_name('test-realaccuracy-replay.py')))
C=runpy.run_path(str(S.with_name('check-realaccuracy-evidence.py')))
def rows(p):return [json.loads(l) for l in p.read_text(encoding='utf8').splitlines() if l]
def jsonl(p,v):p.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n' for x in v),encoding='utf8')
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for x in ('reference','base','candidate','base-receipt','final-receipt','out','evidence'):p.add_argument('--'+x,type=P,required=True)
 a=p.parse_args()
 summary=R['assemble'](a.base_receipt,a.final_receipt,a.base,a.candidate,a.reference,a.out)
 controls=R['controls'](a.out,a.reference,a.base)
 pair=rows(a.out/'detail-v2.jsonl');pred=rows(a.out/'detail-v2-prediction-units.jsonl')
 labels=rows(a.out/'detail-v2-labels.jsonl')
 # Full raw V2 result does not get source-only facts: this is the original
 # unchanged command and matcher. No new scope or historical count credit.
 by=collections.Counter((p['phase'],p['sourceEvidence']) for p in pred)
 for f in a.out.glob('detail-*.jsonl'):
  (a.evidence/('detail-v2-cost.jsonl' if f.name=='detail-cost.jsonl' else f.name)).write_bytes(f.read_bytes())
 result=[]
 for language in ('python','javascript','typescript','java','go'):
  for mode in ('raw','normalized'):
   h={'language':language,'split':'development','match':mode}
   rr=[r for r in pair if r['phase']=='final' and r['mode']==mode and r['language']==language]
   if not any(l['language']==language for l in labels):
    result.append({**h,'unmeasured':'No eligible original V2 real-source denominator.'});continue
   m=C['counts'](rr);result.append({**h,**m,'unknown':0,'unavailable':0})
 # Preserve old exported unknown counts only when actually measured by
 # original evaluator; V2 eligible labels fixed, noneligible outside endpoint.
 jsonl(a.evidence/'detail-v2-development-metrics.jsonl',result)
 record={'summary':summary,'controls':controls,'sourceEvidence':{phase:{k:by[(phase,k)] for k in ('bound','text')} for phase in ('base','final')}}
 print(json.dumps(record,sort_keys=True,separators=(',',':')))
if __name__=='__main__':main()

"""Build required compact dossier aliases from actual sealed measurement rows.

These are evidence crosswalks, not a new scorer, labels or test execution.
V2 regression receipt is the actual benchmark-recovery-v2 output log.
"""
import argparse,collections as C,hashlib,json,pathlib
P=pathlib.Path
def read(p):return [json.loads(x) for x in p.read_text().splitlines() if x]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def enc(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)
def main():
  p=argparse.ArgumentParser(description=__doc__);p.add_argument('--evidence',required=True,type=P);p.add_argument('--v2-run',required=True,type=P)
  a=p.parse_args();e=a.evidence.resolve();v2=read(a.v2_run)[-1]
  f=lambda n:e/('detail-'+n+'.jsonl')
  rr=lambda n:read(f(n))
  sites=rr('extraction-sites');risk=rr('extraction-unmatched');delta=rr('extraction-raw-delta')
  assert len(sites)==315 and len({x['id'] for x in sites})==315
  discrepancies=[dict(population='V2',**r) for r in rr('v2-discrepancy-endpoints')]
  discrepancies.extend(dict(population='V3-unmatched-prediction',**r) for r in risk)
  for x in sites:
    for mode in ('project','isolated'):
      for phase in ('base','final'):
        s=x['modes'][mode]['stages'][phase+'-old']
        if not s['matched']:discrepancies.append(dict(population='V3-unmatched-label',phase=phase,mode=mode,id=x['id'],file=x['file'],split=x['split'],stage=s['stage'],reason=s['reason'],relatedPredictionIds=[r['id'] for r in s['related']],rawFactIds=[r['id'] for r in s['rawRelated']]))
  impact=[dict(population='V3-site',id=x['id'],file=x['file'],changes={m:x['modes'][m]['change'] for m in ('project','isolated')}) for x in sites]
  impact.extend(dict(population='native-file-mode',**r) for r in delta)
  impact.extend(dict(population='V2-semantic-impact',**r) for r in rr('v2-semantic-impact'))
  def receipt(lane,source,row,passed):
    return dict(lane=lane,receiptSha256=sha(source),test=row,observed='pass' if passed else 'fail')
  regressions=[]
  for r in rr('extraction-prior-preservation'):
    regressions.append(receipt('prior-raw-preservation',f('extraction-prior-preservation'),r['mode']+':'+r['id'],r['retainedExact']))
  for r in rr('extraction-controls'):
    regressions.append(receipt(r['kind'],f('extraction-controls'),r['mode']+':'+r['split'],r.get('exact',True) and not r.get('removed',[])))
  for r in rr('extraction-cli-witness'):
    regressions.append(receipt('ordinary-cli-witness',f('extraction-cli-witness'),r['kind']+':'+r['id'],r['witnessPassed']))
  for k,v in sorted(v2['controls'].items()):
    regressions.append(receipt('v2-replay-and-scorer-controls',a.v2_run,k,v=='pass'))
  for name,data in [('discrepancies',discrepancies),('impact',impact),('regressions',regressions)]:f(name).write_text(''.join(enc(x)+'\n' for x in data))
  print(enc({'discrepancyRows':len(discrepancies),'impactRows':len(impact),'regressionReceipts':len(regressions),'failedRegressionReceipts':sum(r['observed']!='pass' for r in regressions),'costRows':len(rr('cost')),'rawCrosswalkRows':len(rr('raw-crosswalk'))}))
if __name__=='__main__':main()

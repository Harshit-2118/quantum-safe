"""Audit actual pre-ConfigProof native/report observations at neutral sites.

Not an extractor and never used as an input to native prediction. Joins only
after prior native report seal; exact half-open CP coordinates, no proximity.
An overlap is diagnostic only, not a match. Configuration values not exported.
"""
from pathlib import Path
import argparse, collections, json, hashlib, runpy
L=runpy.run_path(str(Path(__file__).with_name('configproof-legacy.py')))
def audit(h,a,o):
    need=L['need'];rows=L['rows'];fsha=L['fsha'];jsonl=L['jsonl']
    need(fsha(h/'SHA256SUMS')==L['PIN'],'wrong handoff')
    tool=runpy.run_path(str(h/'tools/xxl.py'));tool['verify']()
    queue=rows(h/'configuration-queue.jsonl');ids={r['id'] for r in queue};need(len(queue)==len(ids)==26,'site denominator')
    raw={(r['mode'],r['file']):r for r in rows(a/'score/raw.jsonl')};need(len(raw)==62,'incomplete raw receipts')
    projected=collections.defaultdict(list)
    for p in rows(a/'score/projected.jsonl'):projected[p['mode'],p['file']].append(p)
    prior={(r['mode'],r['reference']['id']):r for r in rows(a/'dual/detail-jsbench-site-ledger.jsonl')};need(len(prior)==630,'raw legacy diagnostic reference count')
    ledger=collections.defaultdict(list)
    for p in rows(a/'dual/detail-jsbench-prediction-ledger.jsonl'):ledger[p['mode'],p['file']].append(p)
    result=[]
    ss=('start','end','anchorStart','anchorEnd')
    def exact(x,r):return all(x.get(k)==r[k] for k in ss)
    def overlap(x,r):return type(x.get('start')) is int and type(x.get('end')) is int and (x['start']==x['end'] and r['start']<=x['start']<r['end'] or x['start']<r['end'] and r['start']<x['end'])
    def selector(x,r):return x.get('anchorStart')==r['anchorStart'] and x.get('anchorEnd')==r['anchorEnd']
    for mode in L['MODES']:
        for r in queue:
            f=raw[mode,r['file']];need(f['sha256']==r['sourceSha256'],'stale raw source')
            old=prior[mode,r['id']];conf=old['reference']['fields']['configuration'];need(conf['state']=='supported','changed old config availability')
            rt=old['reference']['raw'];need(rt=={'unit':'cp','span':[r['start'],r['end']],'selector':[r['anchorStart'],r['anchorEnd']]},'changed old config location')
            facts=f['facts'];ex=[x for x in facts if exact(x,r)];ov=[x for x in facts if overlap(x,r)];sel=[x for x in facts if selector(x,r)]
            ps=projected[mode,r['file']];pe=[p for p in ps if exact(p,r)];po=[p for p in ps if overlap(p,r)]
            diag=[p for p in ledger[mode,r['file']] if p.get('native') is not None and exact(p['native'],r)]
            need(len(diag)==len(ex),'raw to ledger exact identity drift')
            # A raw fact can be present but its legacy adapter deliberately has
            # no configuration proof field. Suppressed companions stay separate.
            for p in diag:
                d=p.get('diagnostic')
                if d is not None:need(d['fields']['configuration']['state']!='supported','unexpected legacy configuration prediction')
            result.append({'mode':mode,**r,'oldReferenceConfiguration':conf['value'],'rawStatus':f['status'],'rawExact':[{'id':x['id'],'operation':x['operation'],'family':x['family'],'role':x['role'],'origin':x['origin'],'provider':x['provider'],'evidenceTier':x['evidenceTier']} for x in ex],
               'rawOverlapIds':[x['id'] for x in ov],'rawSameSelectorIds':[x['id'] for x in sel],
               'projectedExactIds':[p['id'] for p in pe],'projectedOverlapIds':[p['id'] for p in po],
               'legacyDiagnostic':[{'id':p['id'],'nativeId':p['native']['id'],'legacyDisposition':p['legacyDisposition'],'configuration':p['diagnostic']['fields']['configuration'] if p.get('diagnostic') else None} for p in diag],
               'oldMissClass':'legacy-adapter-withholds-configuration-field' if ex else 'no-native-exact-site-no-inference-from-nearby'})
    need(len(result)==52,'mode/case rows')
    jsonl(o,result)
    counts=collections.Counter((x['mode'],x['split'],x['oldMissClass']) for x in result)
    print(json.dumps({'rows':len(result),'exactRaw':sum(bool(x['rawExact']) for x in result),'sameSelector':sum(bool(x['rawSameSelectorIds']) for x in result),'overlapRaw':sum(bool(x['rawOverlapIds']) for x in result),'projectedExact':sum(bool(x['projectedExactIds']) for x in result),'summary':[{'mode':m,'split':s,'class':c,'count':n} for (m,s,c),n in sorted(counts.items())]},separators=(',',':')))
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--handoff',type=Path,required=True);p.add_argument('--assay',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    h,r,o=map(lambda p:p.resolve(),(a.handoff,a.assay,a.out));L['need'](not o.exists() and not o.is_relative_to(h) and not o.is_relative_to(r),'fresh external results required');audit(h,r,o)
if __name__=='__main__':main()

#!/usr/bin/env python3
"""Recount actual Phase 5 boundary/performance receipts, not stored pass flags.

This is a receipt-level check, not a new scan or authentication. It checks
bound scanner/test bytes, strict JSON fields, fixture identity, raw/semantic
hash and exit equality, expected graph/privacy invariants, raw medians and
threshold reruns. The original handoff tool verifies the scoped tree externally.
"""
from __future__ import annotations
import argparse, hashlib, json, pathlib, statistics, sys

ROOT=pathlib.Path(__file__).resolve().parents[1]
SUITE=ROOT/'scripts/test-phase5-scale-performance.py'
def sha(b):return hashlib.sha256(b).hexdigest()
def strict_pairs(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError('duplicate-key')
        d[k]=v
    return d
def fail_constant(_):raise ValueError('non-finite')
def load(path,baseline,tree,base_tree):
    rows={}
    for line in path.read_text(encoding='utf8').splitlines():
        obj=json.loads(line,object_pairs_hook=strict_pairs,parse_constant=fail_constant)
        assert type(obj) is dict and type(obj.get('id')) is str and obj['id'] not in rows
        rows[obj['id']]=obj
    header=rows['runtime']
    assert header['preflight'] is False and header['tree']==tree and header['baselineTree']==base_tree
    assert header['suiteSha256']==sha(SUITE.read_bytes())
    assert header['baselineWorkerSha256']==sha((baseline/'src/lib/python-flow.py').read_bytes())
    assert header['candidateWorkerSha256']==sha((ROOT/'src/lib/python-flow.py').read_bytes())
    for row in rows.values():
        if 'workerSha256' not in row:continue
        assert row['workerSha256']==header[row['lane']+'WorkerSha256']
        expected=header['fixtureManifest'][row['workload']]
        assert row['fixtureUnchanged'] is True and row['inputDigest']==expected['sha256'] and row['fileCount']==expected['files'] and row['inputBytes']==expected['bytes']
    return rows
def valid(r):
    m=r['measurement'];return m['stop'] is None and m['exit'] in (0,2) and all(
        type(x) is str and len(x)==64 and set(x)<=set('0123456789abcdef') for x in
        (m.get('stdoutSha256'),m.get('stderrSha256'),r.get('semanticSha256'),r.get('volatileSha256')))
def get_pair(rows,label,kind,rep=0):
    aa=rows[f'{label}-{kind}-{rep}-baseline'];bb=rows[f'{label}-{kind}-{rep}-candidate']
    assert valid(aa) and valid(bb)
    assert aa['inputDigest']==bb['inputDigest']
    assert aa['measurement']['exit']==bb['measurement']['exit']
    assert aa['measurement']['stderrSha256']==bb['measurement']['stderrSha256']
    assert aa['semanticSha256']==bb['semanticSha256'] and aa['observation']==bb['observation']
    if kind!='inventory':assert aa['measurement']['stdoutSha256']==bb['measurement']['stdoutSha256']
    return aa,bb
def boundary(rows,id):
    i=int(id.split('-')[1]);names=['python-127','python-128','python-129','javascript-63','javascript-64','javascript-65',
                                  'typescript-63','typescript-64','typescript-65','dense-python','disconnected','fanout']
    label=names[i-1];a,b=get_pair(rows,label,'aggregate');inv=get_pair(rows,label,'inventory')[1]
    o=b['observation'];t=o['totals'];m=b['measurement'];r=o['resources'];io=inv['observation'];n=b['fileCount']
    assert all(type(v) is int and v>=0 for v in t.values())
    assert sum(t[k] for k in ('graphAnalyzed','graphPartial','fileOnly','textOnly','skipped','unavailable'))==t['discovered']
    if i<=9:
        lang,requested=label.split('-');requested=int(requested)
        assert m['exit']==0 and t['graphAnalyzed']==t['read']==n and t['graphPartial']==0 and t['fileOnly']==0
        assert o['languages'][lang]['graphAnalyzed']==requested
        if lang!='python':assert n==requested+3 and o['languages']['python']['graphAnalyzed']==3
        assert o['privacyWithheld']==(requested>(128 if lang=='python' else 64))
        if not o['privacyWithheld']:assert io['namedScope'] and io['exactPositiveIfNamed']>=1 and io['exactWrongIfNamed']==0 and io['wrongAnyBoundIfNamed']==0
    elif i==10:
        assert n==129 and m['exit']==2 and t['graphAnalyzed']==t['graphPartial']==0 and t['read']==t['fileOnly']==n and o['reasons']['component-limit']==n
    elif i==11:
        assert n==201 and m['exit']==0 and t['graphAnalyzed']==t['read']==n and r['workFiles']==n and r['units']>=2
        ra,rb=get_pair(rows,label,'aggregate',1)
        assert ra['semanticSha256']==a['semanticSha256'] and rb['semanticSha256']==b['semanticSha256'] and ra['reverseCreation'] and rb['reverseCreation']
    elif i==12:
        assert n==514 and m['exit']==2 and t['read']==t['fileOnly']==n and t['graphAnalyzed']==t['graphPartial']==0 and o['reasons']['graph-budget']==n
        for lane in ('baseline','candidate'):
            probe=rows['fanout-direct-'+lane];assert probe['measurement']['exit']==0 and probe['measurement']['stop'] is None
            assert probe['observation']=={'globalUnavailable':True,'unitCount':0,'fallbackCount':514,'reasons':{'fan-out-budget':514}}
    if o['privacyWithheld']:
        assert t['withheld']==t['read'] and io['attributableSourceRows']==io['namedLocationCount']==0 and io['opaqueNoSourceContextOrFlow']
    return {'workload':label,'read':t['read'],'graph':t['graphAnalyzed'],'fileOnly':t['fileOnly'],'withheld':t['withheld'],'exit':m['exit'],
            'exactInventorySemanticSha256':inv['semanticSha256'],'exactAggregateSemanticSha256':b['semanticSha256']}
def profiles(rows):
    out={}
    for label,kind,n in [('small-worker','worker',1),('python-32','aggregate',32),('python-250','aggregate',250),('python-1000','aggregate',1000)]:
        count=1 if n==1000 else 5
        warm=get_pair(rows,label,kind,-1);assert all(r['warmup'] and r['repetition']==-1 for r in warm)
        main=[get_pair(rows,label,kind,i) for i in range(count)]
        repeat=[get_pair(rows,label,kind,i) for i in range(5,10) if f'{label}-{kind}-{i}-baseline' in rows]
        assert len(repeat) in (0,5)
        for i,pair in enumerate(main+repeat):
            assert all(not r['warmup'] and r['repetition']==i for r in pair)
            # File order of receipt rows records AB/BA actual launch sequence.
            ida,idb=[r['id'] for r in pair]
            order=list(rows)
            assert (order.index(ida)<order.index(idb))==(i%2==0)
        out[label]={'warm':warm,'main':main,'repeat':repeat,'kind':kind,'n':n}
    return out
def summarize(main):
    out={}
    for i,lane in enumerate(('baseline','candidate')):
        vals=[r[i]['measurement'] for r in main]
        times=[x['elapsedSeconds'] for x in vals];rss=[x['kernelWait4MaxRssKiB'] for x in vals]
        assert all(type(v) in (int,float) and v>0 for v in times)
        assert all(type(v) is int and v>0 for v in rss)
        out[lane]={'seconds':times,'medianSeconds':statistics.median(times),'rangeSeconds':[min(times),max(times)],
                   'rssKiB':rss,'medianRssKiB':statistics.median(rss),'maxRssKiB':max(rss)}
    out['latencyDeltaPercent']=100*(out['candidate']['medianSeconds']/out['baseline']['medianSeconds']-1)
    out['kernelMaxRssDeltaPercent']=100*(out['candidate']['medianRssKiB']/out['baseline']['medianRssKiB']-1)
    return out
def perf(rows,id):
    states=profiles(rows)
    flat=[r for v in states.values() for p in [v['warm'],*v['main'],*v['repeat']] for r in p]
    def graph(profile):
        for pair in profile['main']:
            for r in pair:
                o=r['observation'];m=r['measurement']
                if profile['kind']=='worker':
                    assert m['exit']==0 and o['calls']>0 and o['limitReached'] is False
                else:
                    t=o['totals'];n=profile['n']
                    assert t['read']==t['graphAnalyzed']==n and t['graphPartial']==0 and m['exit']==(2 if o['incomplete'] else 0)
                    if n==1000:assert m['exit']==0
        return profile['main'][0][1]['observation']
    i=int(id.split('-')[1])
    if i==1:
        w=states['small-worker']['warm'];assert all(r['measurement']['exit']==0 and r['observation']['calls']>0 for r in w);return {'warmupCalls':2}
    if i in (2,3,4,5):
        label=['small-worker','python-32','python-250','python-1000'][i-2];p=states[label];assert len(p['main'])==(1 if i==5 else 5)
        return {'samples':summarize(p['main']),'work':graph(p)}
    if i==6:
        assert all(r['measurement']['rssSamples']>0 and r['measurement']['peakSampledObservableRssKiB']>0 and r['measurement']['kernelWait4MaxRssKiB']>0 for r in flat)
        return {'calls':len(flat),'descendantTraversalVisibleCalls':sum(r['measurement']['childTraversalVisible'] for r in flat),'kernelMaxNotConcurrentTree':True}
    if i==7:
        assert len(flat)>=40 and len({r['id'] for r in flat})==len(flat)
        return {'warmupCalls':sum(r['warmup'] for r in flat),'measuredCalls':sum(not r['warmup'] for r in flat),'total':len(flat),'separateCountingProbeCalls':sum(r.get('repetition')==99 for r in rows.values())}
    if i==8:
        counts={'small-worker':{'baseline':1,'candidate':1,'directLaunch':True}}
        for label in ('python-32','python-250','python-1000'):
            p=get_pair(rows,label,'aggregate',99);raw=states[label]['main'][0]
            assert p[0]['measurement']['exactCountingShimBootstrapStarts']==p[1]['measurement']['exactCountingShimBootstrapStarts']>0
            assert p[0]['semanticSha256']==raw[0]['semanticSha256']
            counts[label]={r['lane']:r['measurement']['exactCountingShimBootstrapStarts'] for r in p}
        return {'exactSeparateBootstrapStarts':counts,'sampledDescendantCountsLowerBound':True}
    if i==9:
        return {k:graph(v) for k,v in states.items()}
    if i==10:
        return {k:{lane:summarize(v['main'])[lane]['rangeSeconds'] for lane in ('baseline','candidate')} for k,v in states.items()}
    if i==11:
        result={}
        for k,v in states.items():
            main=summarize(v['main'])
            crossing=main['latencyDeltaPercent']>10 or main['kernelMaxRssDeltaPercent']>10
            if crossing and v['n']!=1000:
                assert len(v['repeat'])==5,'missing threshold repeat'
                follow=summarize(v['repeat'])
                assert follow['latencyDeltaPercent']<=10 and follow['kernelMaxRssDeltaPercent']<=10,'repeatable threshold increase remains'
                result[k]={'initial':main,'repeat':follow}
            elif crossing:result[k]={'initial':main,'scope':'single 1000-file capacity pair only'}
        return {'crossings':result}
    if i==12:
        assert rows['runtime']['runtime']['system']=='Linux' and rows['runtime']['runtime']['method'].startswith('Linux wait4')
        assert all(type(r['measurement']['childTraversalVisible']) is bool for r in flat)
        return {'method':rows['runtime']['runtime']['method'],'timingScope':'shared host, no production extrapolation, no Windows or installed tsx'}
    raise ValueError('unknown id')
def main():
    p=argparse.ArgumentParser();p.add_argument('--boundaries',type=pathlib.Path);p.add_argument('--performance',type=pathlib.Path)
    p.add_argument('--tree',required=True);p.add_argument('--baseline-tree',required=True);p.add_argument('--baseline',type=pathlib.Path,required=True)
    p.add_argument('--case',action='append',required=True)
    a=p.parse_args();results={}
    for id in a.case:
        try:
            assert id not in results
            lane=a.boundaries if id.startswith('16-') else a.performance if id.startswith('20-') else None
            assert lane
            rows=load(lane,a.baseline,a.tree,a.baseline_tree)
            result=(boundary if id.startswith('16-') else perf)(rows,id)
            results[id]={'state':'pass','observed':result}
        except Exception as e:results[id]={'state':'fail','observed':{'exception':type(e).__name__,'reason':str(e)[:100] if isinstance(e,AssertionError) else 'invalid-or-incomplete-receipt'}}
    print(json.dumps({'results':results},sort_keys=True))
    return int(any(x['state']!='pass' for x in results.values()))
if __name__=='__main__':sys.exit(main())

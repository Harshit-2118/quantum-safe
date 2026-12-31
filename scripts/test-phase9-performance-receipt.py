"""Recount real Phase9 measurements without replacing the comparator or generating outcomes."""
import importlib.util,json, pathlib,sys
P=pathlib.Path
spec=importlib.util.spec_from_file_location('measure',P(__file__).with_name('test-phase9-performance.py'))
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p);m=p.m
path=P(sys.argv[1]);tree=sys.argv[2]
rows=[m.decode(line) for line in path.read_bytes().splitlines() if line]
assert rows[0]['tree']==tree and rows[0]['suiteSha256']==m.sha(P(p.__file__).read_bytes())
assert rows[0]['helperSha256']==m.sha((P(p.__file__).parent/'test-phase7-performance.py').read_bytes())
runs={r['id']:r for r in rows[1:] if 'measurement' in r};assert len(runs)==sum('measurement' in x for x in rows)
decisions=[r for r in rows if r['id'].endswith('-decision')];out=[]
for d in decisions:
    label=d['label'];groups=[]
    for g,n in [(1,5),(2,7)]:
        found=[r for r in rows if r['id']==f'{label}-summary-{g}']
        if not found:break
        assert len(found)==1
        pairs=[]
        for i in range(n):
            a,b=[runs[f'{side}-{label}-aggregate-{g}-{i}'] for side in ['baseline','candidate']]
            assert a['inputDigest']==b['inputDigest']==m.content_digest(p.fixture(label))
            assert a['inputUnchanged'] and b['inputUnchanged'] and not a['warmup'] and not b['warmup']
            pairs.append((a,b))
        val=p.p7.summary_pair(pairs)
        assert all(found[0][k]==v for k,v in val.items())
        groups.append(val)
    assert len(groups)==d['group'] and all(d[k]==v for k,v in groups[-1].items())
    q=groups[-1];assert d['equivalent']==(q['equivalentPairs']==q['pairs'])
    assert d['withinThreshold']==all(q[k] is not None and q[k]<=.10 for k in ('relativeElapsedMedian','relativeParentRssMedian'))
    x,y=[runs[f'{side}-{label}-inventory-3-9'] for side in ['baseline','candidate']]
    inv=next(r for r in rows if r['id']==f'{label}-inventory-transfer')
    assert inv['equal']==m.pair_equivalent(x,y)
    out.append({'label':label,'groups':len(groups),'eligibleFinalPairs':q['equivalentPairs'],'finalPairs':q['pairs'],'threshold':d['withinThreshold'],'inventoryEqual':inv['equal']})
assert {d['label'] for d in decisions}==set(p.LABELS)
checks=[r for r in rows if r.get('kind')=='assertion']
assert len(checks)==10 and len({r['id'] for r in checks})==10
print(json.dumps({'verified':len(out),'controls':len(checks),'decisions':out,'allControlsPass':all(r['state']=='pass' for r in checks)}))
sys.exit(0 if all(d['eligibleFinalPairs']==d['finalPairs'] and d['threshold'] and d['inventoryEqual'] for d in out) and all(r['state']=='pass' for r in checks) else 1)

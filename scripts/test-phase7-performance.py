#!/usr/bin/env python3
"""Synthetic-only Phase7 bounded scanner capacity, concurrent isolation and paired throughput.
The historical Phase6 measurement helper is unchanged. Report only counters/digests, not source.
Run direct CLI with supplied offline-kit loader, not installed tsx. All fixture code stays inert.
"""
from __future__ import annotations
import argparse, concurrent.futures as cf, copy, hashlib, importlib.util, json, os, pathlib as pl, platform, shutil, statistics as st, subprocess, sys, tempfile
HERE=pl.Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location("measure6",HERE/"test-phase6-scale-measure.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
LABELS=['small-module','large-module','wide-graph','deep-graph','barrel-hub','duplicate-subtree','js-ts-mix','mixed-python']
CAPACITY=[f'{l}-{n}' for l in ('javascript','typescript') for n in (65,129,256,512,1000)]
def workload(label):
    if label in CAPACITY:return m.workload(label)
    if label=='cold-launch':return {}
    if label=='small-module':return m.workload('small-js')
    if label=='large-module':
        return {'large.js':b'import {createHash} from "node:crypto";\n'+b''.join(f'export const v{i}={i};\n'.encode() for i in range(1200))+b'createHash("sha512");\n'}
    if label=='wide-graph':
        files={f'm{i}.js':b'export const v=1;\n' for i in range(40)}
        files['main.js']=b''.join(f'import "./m{i}.js";\n'.encode() for i in range(40))+b'import {createHash} from "node:crypto"; createHash("sha512");\n'
        return files
    if label=='deep-graph':
        files={'v0.ts':b'export {createHash as api} from "node:crypto";\n'}
        for i in range(1,18):files[f'v{i}.ts']=f'export {{api}} from "./v{i-1}.js";\n'.encode()
        files['last.ts']=b'import {api} from "./v17.js";\napi("sha512");'
        return files
    if label=='barrel-hub':
        files={'provider.ts':b'export {createHash as api} from "node:crypto";','barrel.ts':b'export {api} from "./provider.js";'}
        for i in range(24):files[f's{i}.ts']=b'import {api} from "./barrel.js"; api("sha512");'
        return files
    if label=='duplicate-subtree':return m.workload('large-disconnected')
    if label=='js-ts-mix':
        fs=m.scale4.make_files('javascript',48);other=m.scale4.make_files('typescript',48)
        fs.update({'typed/'+k:v for k,v in other.items()});return fs
    if label=='mixed-python':return m.workload('medium-mixed')
    raise ValueError('unknown workload')
def assert_valid(x):
    assert m.valid(x), f'invalid-invocation {x.get("id")}'
def scratch_endpoint(temp):
    """Post-run ephemeral scratch/home file counts and bytes, not high-water."""
    try:
        n=size=entries=0
        for d in (temp/'scratch',temp/'home'):
            if not d.exists():continue
            for x in d.rglob('*'):
                entries+=1
                if entries>4096 or x.is_symlink():return {'available':False,'reason':'scratch-endpoint-entry-or-link-boundary'}
                if x.is_file():n+=1;size+=x.stat().st_size
        return {'available':True,'files':n,'bytes':size,'notPeak':True}
    except OSError:return {'available':False,'reason':'scratch-endpoint-unreadable'}
def scratch_selftest(temp):
    # Test the measurement boundary on a separate non-target scratch fixture.
    d=temp/'selftest';d.mkdir();(d/'scratch').mkdir()
    f=d/'scratch'/'inert';f.write_bytes(b'12345')
    a=scratch_endpoint(d);assert a=={'available':True,'files':1,'bytes':5,'notPeak':True}
    f.unlink()
    empty=scratch_endpoint(d);assert empty=={'available':True,'files':0,'bytes':0,'notPeak':True}
    f.write_bytes(b'12345');link=d/'scratch'/'alias';link.symlink_to(f)
    linked=scratch_endpoint(d);assert linked=={'available':False,'reason':'scratch-endpoint-entry-or-link-boundary'}
    link.unlink();shutil.rmtree(d)
    return {'id':'scratch-endpoint-selftest','actualBytes':5,'emptyBytes':0,'linkRefused':True,'notPeak':True}
def measure(root,scope,fs,label,kind,rep,side,temp,**kw):
    before=scratch_endpoint(temp)
    r=m.invoke(root,scope,fs,label,kind,rep,side,temp,**kw)
    r['scratchEndpointBefore']=before;r['scratchEndpointAfter']=scratch_endpoint(temp)
    return r
def summary_pair(pairs):
    eligible=[(a,b) for a,b in pairs if m.pair_equivalent(a,b)]
    q=m.metrics(pairs)
    for side,k in [(0,'baseline'),(1,'candidate')]:
        vals=[p[side]['measurement']['elapsedSeconds'] for p in eligible]
        q[k+'RangeSeconds']=[min(vals),max(vals)] if vals else None
        n=eligible[0][side]['inputFiles'] if vals else None
        q[k+'MedianFilesPerSecond']=n/st.median(vals) if vals else None
        q[k+'AllChildTraversalVisible']=all(p[side]['measurement']['childTraversalVisible'] for p in eligible) if vals else None
        endpoints=[p[side][when] for p in eligible for when in ('scratchEndpointBefore','scratchEndpointAfter')]
        q[k+'ScratchEndpointSamplesAvailable']=sum(x.get('available') is True for x in endpoints)
        q[k+'ScratchEndpointSamplesExpected']=len(endpoints)
        q[k+'ScratchEndpointMaxBytes']=max((x['bytes'] for x in endpoints if x.get('available')),default=None)
        q[k+'ScratchEndpointMaxFiles']=max((x['files'] for x in endpoints if x.get('available')),default=None)
    return q
def write(h,row):m.emit(h,row)
def check(rows,case,description,fn):
    try: observed=fn();r={'id':case,'state':'pass','expected':description,'observed':observed}
    except Exception as e:r={'id':case,'state':'fail','expected':description,'observed':{'error':type(e).__name__}}
    rows.append(r)
def cnt(rec,key,val):
    assert_valid(rec);assert rec['reduced']['totals'][key]==val
def closed(rec):
    assert_valid(rec);assert rec['measurement']['exit']==2
    q=rec['reduced'];assert q['incomplete'];assert q['resources']['entriesRead']==4097
    assert q['resources']['filesRead']==0 and q['resources']['bytesRead']==0
    assert q['totals']['graphAnalyzed']==0 and q['totals']['withheld']==0
    return {'exit':2,'entries':4097,'reads':0,'graph':0,'incomplete':True}
def run_controls(root,side,temp,h,rows):
    data=m.workload('entry-refusal');scope=temp/'admit';scope.mkdir();m.stage(scope,data)
    a=m.invoke(root,scope,data,'admission-flat','aggregate',0,side,temp);write(h,a)
    check(rows,'37-26','5000 flat JS aggregate admission refused before any read',lambda:closed(a))
    nested={f'd{i//100:02}/m{i:05}.ts':b'export const z:number=1;\n' for i in range(5000)}
    other=temp/'transfer';other.mkdir();m.stage(other,nested)
    b=m.invoke(root,other,nested,'admission-nested','aggregate',0,side,temp);write(h,b)
    def nested_bound():
        assert_valid(b);q=b['reduced'];z=q['resources'];t=q['totals']
        assert b['measurement']['exit']==2 and q['incomplete'] and not q['discoveryComplete']
        # Entry cap may be reached incrementally after bounded nested-directory reads;
        # the flat pre-flight zero-read boundary is not expected at all directory shapes.
        assert z['entriesRead']==4097 and 0<z['filesRead']<5000 and z['bytesRead']<=16*1024*1024
        assert z['retainedFiles']<=1000 and t['graphAnalyzed']==0 and t['graphAdmitted']==0
        assert t['withheld']==t['read'] and t['fileOnly']+t['textOnly']==t['read'] and q['reportedFindings']==0
        return {'exit':2,'entries':4097,'read':z['filesRead'],'retained':z['retainedFiles'],'graph':0,'incomplete':True}
    check(rows,'37-27','5000 nested TS transfer bounded incremental reads; graph withheld and retention capped',nested_bound)
    def corrupt():
        assert_valid(a);bad=copy.deepcopy(a['reduced']);bad['resources']['filesRead']=1
        try:m.reduce_aggregate(bad)
        except ValueError:return {'malformedUnreadInventoryRejected':True}
        # The reducer only checks a maximum on reads; also require the actual zero-read refusal contract.
        altered=copy.deepcopy(a);altered['reduced']=bad
        try:closed(altered)
        except AssertionError:return {'malformedUnreadInventoryRejected':True}
        raise AssertionError('false refusal receipt accepted')
    check(rows,'37-28','malformed nonzero-read refusal receipt rejected by actual refusal contract',corrupt)
    inv=m.invoke(root,scope,data,'admission-flat','inventory',1,side,temp);write(h,inv)
    def withheld():
        assert_valid(inv);q=inv['reduced'];assert inv['measurement']['exit']==2 and q['incomplete'];assert q['files']==0 and q['bound']==0 and q['findings']==0
        return {'exit':2,'scanned':0,'bound':0,'incomplete':True}
    check(rows,'37-29','ordinary inventory mode same over-cap input marks incomplete, emits no findings',withheld)
    shutil.rmtree(scope);scope.mkdir();m.stage(scope,data,reverse=True)
    back=m.invoke(root,scope,data,'admission-flat','aggregate',2,side,temp);write(h,back)
    def invariant():
        closed(a);closed(back);assert a['normalizedSha256']==back['normalizedSha256'];return {'digestEqual':True,'exit':2,'entries':4097}
    check(rows,'37-30','reversed flat creation order refusal aggregate invariant',invariant)
    # Same basenames in separate staged projects; true subprocess concurrency with cap of two.
    projects={
      'good':m.workload('isolation'),'wrong':m.workload('decoy'),
      'typed':{'provider.ts':b'export {createHash as digest} from "node:crypto";','caller.ts':b'import {digest} from "./provider.js"; digest("sha512");'},
      'missing':{'caller.js':b'import {digest} from "./missing.js"; digest("sha512");'}}
    scopes={}
    for k,f in projects.items():
        d=temp/k;d.mkdir();m.stage(d,f);scopes[k]=d
    def call(k,n):
        return m.invoke(root,scopes[k],projects[k],'parallel-'+k,'inventory',n,side,temp)
    serial=call('good',0);write(h,serial)
    with cf.ThreadPoolExecutor(max_workers=2) as ex:
        first={k:ex.submit(call,k,1) for k in ('good','wrong')};r={k:v.result() for k,v in first.items()}
        for v in r.values():write(h,v)
        second={k:ex.submit(call,k,2) for k in ('typed','missing')};s={k:v.result() for k,v in second.items()}
        for v in s.values():write(h,v)
    def positive(rec,n):
        assert_valid(rec);q=rec['reduced'];assert q['files']==n and q['bound']==1;return {'files':n,'bound':1}
    def negative(rec):
        assert_valid(rec);q=rec['reduced'];assert q['files']==2 and q['bound']==0;return {'files':2,'bound':0}
    def unknown(rec):
        assert_valid(rec);q=rec['reduced'];assert q['files']==1 and q['bound']==0 and q['incomplete'];return {'files':1,'bound':0,'incomplete':True}
    def equal():
        positive(serial,2);positive(r['good'],2);assert serial['normalizedSha256']==r['good']['normalizedSha256'];return {'digestEqual':True,'concurrentSibling':True}
    check(rows,'38-36','concurrent valid JS project retains bound operation',lambda:positive(r['good'],2))
    check(rows,'38-37','concurrent TS project transfer retains bound operation',lambda:positive(s['typed'],2))
    check(rows,'38-38','concurrent wrong provider project never binds stale positive',lambda:negative(r['wrong']))
    check(rows,'38-39','concurrent missing provider project explicitly incomplete',lambda:unknown(s['missing']))
    check(rows,'38-40','serial and concurrent same-root semantic digest invariant',equal)

def run_pairs(roots,temp,h,rows,labels):
    for label in labels:
        fs=workload(label);scope=temp/'fixed';scope.mkdir();m.stage(scope,fs)
        kind='help' if label=='cold-launch' else 'aggregate'
        for side in roots:write(h,measure(roots[side],scope,fs,label,kind,-1,side,temp,warmup=True))
        summaries=[];last=None
        for group in (1,2):
            pairs=[]
            for i in range(5):
                p={}
                for side in list(roots) if (i+group)%2 else list(roots)[::-1]:
                    p[side]=measure(roots[side],scope,fs,label,kind,i,side,temp,group=group);write(h,p[side])
                pairs.append((p['baseline'],p['candidate']))
            q=summary_pair(pairs);write(h,{'id':label+'-summary-'+str(group),'label':label,'group':group,**q});summaries.append(q);last=pairs[-1]
            # Repeat suspected regressions and unavailable comparability, never erase first group.
            if group==1 and q['equivalentPairs']==5 and all(q[k] is not None and q[k]<=.10 for k in ('relativeElapsedMedian','relativeParentRssMedian')):break
        assert last is not None
        if label not in LABELS:shutil.rmtree(scope);continue
        t=LABELS.index(label)*5
        def cid(k):return f'39-{t+k:02}'
        def direct():
            q=summaries[-1];assert q['equivalentPairs']==5
            assert q['relativeElapsedMedian'] is not None and q['relativeElapsedMedian']<=.10
            assert q['relativeParentRssMedian'] is not None and q['relativeParentRssMedian']<=.10
            assert q['baselineMedianFilesPerSecond'] is not None and q['candidateMedianFilesPerSecond'] is not None
            return {'groups':len(summaries),'finalSummary':q}
        check(rows,cid(1),'five actual alternating equal-work/equal-output pairs, <=10% repeat wall and sampled parent RSS regression',direct)
        tr={}
        for side in roots:tr[side]=measure(roots[side],scope,fs,label,'inventory',6,side,temp);write(h,tr[side])
        def transfer():
            a,b=tr.values();assert m.pair_equivalent(a,b)
            assert_valid(last[1]);q=last[1]['reduced']['totals'];r=b['reduced'];assert r['files']==q['read']
            return {'eligibleFiles':r['files'],'equivalentInventory':True,'summaryReadEqualsInventory':True}
        check(rows,cid(2),'separate public inventory invocation agrees with paired aggregate read work and exact nonvolatile output',transfer)
        def negative():
            a,b=last;assert m.valid(a) and m.valid(b);bad=copy.deepcopy(b);bad['inputDigest']='0'*64;assert not m.pair_equivalent(a,bad)
            return {'mismatchedFixtureDigestRejected':True}
        check(rows,cid(3),'measurement comparator rejects deliberately mismatched input digest in harmless receipt copy',negative)
        # Explicit real censored invocation, not omitted or reclassified as a successful benchmark.
        command=[m.NODE,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(scope),'--format','json','--scale-project','--scale-summary']
        if any(k.endswith('.py') for k in fs):command+=['--python-syntax',str(m.PYTHON)]
        raw,censored=m.execute(command,roots['candidate'],m.environment(roots['candidate'],temp),0.0001)
        write(h,{'id':label+'-intentional-censor','label':label,'measurement':censored,'classification':'test-only bounded timeout; not a measured pair'})
        def unavailable():
            assert raw is None and censored['stop']=='wall-ceiling' and censored['exit']!=0
            return {'actualTimeoutExit':censored['exit'],'excludedFromMetrics':True,'stop':censored['stop']}
        check(rows,cid(4),'actual deliberately censored scanner process not credited as an equivalent measured pair',unavailable)
        shutil.rmtree(scope);scope.mkdir();m.stage(scope,fs,reverse=True)
        back=measure(roots['candidate'],scope,fs,label,'aggregate',7,'candidate',temp);write(h,back)
        def invariance():
            assert_valid(back);assert m.pair_equivalent(last[1],back)
            return {'inputUnchanged':True,'aggregateDigestEqual':True,'files':back['inputFiles']}
        check(rows,cid(5),'reversed staging creation with exact candidate aggregate semantic digest',invariance)
        shutil.rmtree(scope)

def verify_pairs(path,roots,tree,base_tree,rows,selected):
    # Recompute each case from recorded exact-tree invocations, not copied verdicts.
    data=[m.decode(line) for line in path.read_bytes().splitlines() if line]
    meta=data[0];assert meta['id']=='runtime' and meta['tree']==tree and meta['baselineTree']==base_tree
    assert meta['suiteSha256']==m.sha(pl.Path(__file__).read_bytes())
    assert meta['helperSha256']==m.sha((HERE/'test-phase6-scale-measure.py').read_bytes())
    assert meta['parserVersions']=={k:json.loads((r/'node_modules/typescript/package.json').read_bytes())['version'] for k,r in roots.items()}
    events=[x for x in data[1:] if x.get('kind')!='assertion'];by_id={x['id']:x for x in events};assert len(by_id)==len(events)
    for idx,label in enumerate(LABELS):
        ids={f'39-{idx*5+k:02}' for k in range(1,6)}
        if selected and not (selected&ids):continue
        groups=[];last=None
        for group in (1,2):
            key=label+'-summary-'+str(group)
            if key not in by_id:
                assert group==2 and groups;break
            pairs=[]
            for i in range(5):
                key0=f'baseline-{label}-aggregate-{group}-{i}';key1=f'candidate-{label}-aggregate-{group}-{i}'
                a,b=by_id[key0],by_id[key1]
                assert a['inputDigest']==m.content_digest(workload(label)) and b['inputDigest']==a['inputDigest']
                assert a['inputFiles']==b['inputFiles']==len(workload(label)) and a['inputUnchanged'] and b['inputUnchanged']
                assert not a['warmup'] and not b['warmup']
                pairs.append((a,b))
            q=summary_pair(pairs);saved=by_id[key]
            assert all(saved[k]==v for k,v in q.items());groups.append(q);last=pairs[-1]
        assert last is not None
        def register(k,desc,fn):
            case=f'39-{idx*5+k:02}'
            if not selected or case in selected:check(rows,case,desc,fn)
        def direct():
            q=groups[-1];assert q['equivalentPairs']==5
            assert q['relativeElapsedMedian'] is not None and q['relativeElapsedMedian']<=.10
            assert q['relativeParentRssMedian'] is not None and q['relativeParentRssMedian']<=.10
            return {'recountedPairs':5,'groups':len(groups),'finalSummary':q}
        register(1,'recount exact final-pair receipt metrics and threshold',direct)
        def transfer():
            a=by_id[f'baseline-{label}-inventory-1-6'];b=by_id[f'candidate-{label}-inventory-1-6']
            assert m.pair_equivalent(a,b);assert_valid(last[1]);assert b['reduced']['files']==last[1]['reduced']['totals']['read']
            return {'equivalentInventory':True,'summaryReadEqualsInventory':True}
        register(2,'independent recount inventory mode transfer and aggregate read counts',transfer)
        def negative():
            a,b=last;assert m.valid(a) and m.valid(b);bad=copy.deepcopy(b);bad['inputDigest']='0'*64;assert not m.pair_equivalent(a,bad)
            return {'mismatchedFixtureDigestRejected':True}
        register(3,'receipt verification rejects altered input digest',negative)
        def uncertainty():
            e=by_id[label+'-intentional-censor'];x=e['measurement'];assert x['stop']=='wall-ceiling' and x['exit']!=0
            assert e['classification']=='test-only bounded timeout; not a measured pair'
            return {'actualTimeoutExit':x['exit'],'excludedFromMetrics':True}
        register(4,'receipt records actual deliberately censored invocation; no measured credit',uncertainty)
        def invariant():
            b=by_id[f'candidate-{label}-aggregate-1-7'];assert_valid(b);assert m.pair_equivalent(last[1],b)
            return {'aggregateDigestEqual':True,'inputUnchanged':True}
        register(5,'recount candidate reversed stage semantic equality',invariant)

def main():
    p=argparse.ArgumentParser();p.add_argument('--baseline',type=pl.Path,required=True);p.add_argument('--candidate',type=pl.Path,required=True);p.add_argument('--tree',required=True);p.add_argument('--baseline-tree',required=True);p.add_argument('--mode',choices=['controls','pairs','verify'],required=True);p.add_argument('--side',choices=['baseline','candidate'],default='candidate');p.add_argument('--output',type=pl.Path,required=True);p.add_argument('--results',type=pl.Path,required=True);p.add_argument('--label',action='append');p.add_argument('--verify-receipt',type=pl.Path);p.add_argument('--selected',action='append');a=p.parse_args()
    roots={'baseline':a.baseline.resolve(),'candidate':a.candidate.resolve()}
    for r in roots.values():
        assert r not in a.output.resolve().parents and r not in a.results.resolve().parents
    rows=[]
    with a.output.open('x') as h,tempfile.TemporaryDirectory(prefix='p7-perf-') as td:
        temp=pl.Path(td);write(h,{'id':'runtime','tree':a.tree,'baselineTree':a.baseline_tree,'node':subprocess.check_output([m.NODE,'--version'],text=True).strip(),'python':sys.version.split()[0],'platform':platform.system(),'suiteSha256':m.sha(pl.Path(__file__).read_bytes()),'helperSha256':m.sha((HERE/'test-phase6-scale-measure.py').read_bytes()),'parserVersions':{k:json.loads((r/'node_modules/typescript/package.json').read_bytes())['version'] for k,r in roots.items()},'measurement':'Fresh bounded scanner process, warmup excluded, 50ms parent/observable child sample, wait4 peak not process-tree summation. Sequential pair scratch/home filesystem endpoints only, not transient disk peak. Same stage path and exact bytes each pair. No target source execution.'})
        write(h,scratch_selftest(temp))
        if a.mode=='controls':run_controls(roots[a.side],a.side,temp,h,rows)
        elif a.mode=='verify':
            assert a.verify_receipt is not None;verify_pairs(a.verify_receipt,roots,a.tree,a.baseline_tree,rows,set(a.selected or []));assert rows
        else:run_pairs(roots,temp,h,rows,a.label or ['cold-launch',*CAPACITY,*LABELS])
        for r in rows:write(h,{'kind':'assertion',**r})
    with a.results.open('x') as h:
        for r in rows:write(h,r)
    print(json.dumps({'mode':a.mode,'rows':len(rows),'pass':sum(r['state']=='pass' for r in rows),'fail':[r['id'] for r in rows if r['state']!='pass']}))
    return int(any(r['state']!='pass' for r in rows))
if __name__=='__main__':sys.exit(main())

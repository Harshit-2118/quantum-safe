"""Mutate independent temporary copies of a completed JSBench archive.

Use only when a complete valid artifact is available. First verify the original
archive; a rejection of the original aborts all corruption credit. Resign
member hashes for most mutations so validation tests semantic invariants, not
only outer digest mismatch. No target execution or input writes.
"""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import stat
import time
import zipfile

MOD_PATH=Path(__file__).with_name('jsbench-fast-verify.py')
SPEC=importlib.util.spec_from_file_location('jsbench_fast_verify',MOD_PATH)
V=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)

def mutate_rows(files,name,transform):
    r=V.rows(files[name])
    transform(r)
    files[name]=b''.join(V.canonical(x)+b'\n' for x in r)

def resign(files,manifest=None):
    if manifest is None:
        manifest=V.strict_json(files['manifest.json'])
    manifest['hashes']={n:V.sha(b) for n,b in files.items() if n!='manifest.json'}
    files['manifest.json']=V.canonical(manifest)

def rewrite(out,files,unsafe=None):
    with zipfile.ZipFile(out,'x',zipfile.ZIP_DEFLATED) as z:
        for n,b in files.items():
            z.writestr(n,b)
        if unsafe=='duplicate':
            z.writestr('manifest.json',files['manifest.json'])
        elif unsafe=='traversal':
            z.writestr('../escaped.txt',b'inert')
        elif unsafe=='symlink':
            i=zipfile.ZipInfo('detail-symlink.jsonl')
            i.create_system=3
            i.external_attr=(stat.S_IFLNK|0o777)<<16
            z.writestr(i,b'inert')

def first(rows,predicate):
    return next(x for x in rows if predicate(x))

def omit(rows,predicate):
    rows.remove(first(rows,predicate))

def duplicate(rows,predicate):
    rows.append(deepcopy(first(rows,predicate)))

def getcases():
    """Each tuple: case ID, mutation, intended checker rejection."""
    cases=[]
    def add(name,fn,reason,rehash=True,unsafe=None):
        cases.append((name,fn,reason,rehash,unsafe))
    def edit(n,fn):
        return lambda f:mutate_rows(f,n,fn)
    def mchange(fn):
        def run(f):
            m=V.strict_json(f['manifest.json'])
            fn(m)
            f['manifest.json']=V.canonical(m)
        return run
    add('outer-member-digest',lambda f:f.__setitem__('REVIEW.md',f['REVIEW.md']+b'\n'), 'archive-member-digest',False)
    add('wrong-baseline',mchange(lambda m:m.__setitem__('before','0'*64)),'wrong-base')
    add('unknown-manifest-field',mchange(lambda m:m.__setitem__('approval',True)),'manifest-schema')
    add('unexpected-member',lambda f:f.__setitem__('extra.txt',b'no'),'bad-evidence-members')
    add('archive-duplicate',lambda f:None,'archive-member',False,'duplicate')
    add('archive-traversal',lambda f:None,'unsafe-path',False,'traversal')
    add('archive-symlink',lambda f:None,'archive-member',False,'symlink')
    add('delta-old-path',mchange(lambda m:m['files'][0].__setitem__('path','scripts/benchmark-v3-score.py')),'non-benchmark-delta')
    add('delta-before-hash',mchange(lambda m:m['files'][0].__setitem__('before','0'*64)),'old-path-edit-or-duplicate')
    add('delta-duplicate',mchange(lambda m:m['files'].append(deepcopy(m['files'][0]))),'old-path-edit-or-duplicate')
    def duplicate_field(f):
        f['manifest.json']=f['manifest.json'].replace(b'{',b'{"before":"bluff",',1)
    add('duplicate-json-field',duplicate_field,'duplicate-json-key',False)
    add('reference-changed',edit('detail-v3-labels.jsonl',lambda r:r[0].__setitem__('family','altered')),'reference-bytes-changed')
    add('stale-tree-receipt',edit('batches.jsonl',lambda r:r[0].__setitem__('tree','0'*64)),'stale-suite-receipt')
    add('missing-task',edit('tasks.jsonl',lambda r:r.pop()),'task-population')
    def metric(r):
        a=first(r,lambda x:not x.get('unmeasured'))
        a['eligible']+=1
    add('contradictory-metric-denominator',edit('metrics.jsonl',metric),'metric-denominator')
    add('raw-upgrade',edit('detail-jsbench-replay-raw.jsonl',lambda r:first(r,lambda x:x['facts'])['facts'][0].__setitem__('evidenceTier','bound-static')),'raw-native-drift')
    add('stale-raw-source',edit('detail-jsbench-replay-raw.jsonl',lambda r:r[0].__setitem__('sha256','0'*64)),'raw-scope-drift')
    add('missing-unmatched-prediction',edit('detail-jsbench-replay-projected.jsonl',lambda r:omit(r,lambda x:x['inclusion']=='eligible')),'replay-population')
    add('omitted-excluded-prediction',edit('detail-jsbench-replay-projected.jsonl',lambda r:omit(r,lambda x:x['inclusion']=='excluded')),'replay-population')
    add('duplicate-projected-identity',edit('detail-jsbench-replay-projected.jsonl',lambda r:duplicate(r,lambda x:True)),'replay-population')
    def swap_split(r):
        a=first(r,lambda x:x['mode']=='project' and x['phase']=='base' and x['split']=='repair')
        a['split']='replication'
    add('cross-split-borrow',edit('detail-jsbench-replay-pairs.jsonl',swap_split),'legacy-pair-drift')
    add('forged-strict-pair',edit('detail-jsbench-replay-pairs.jsonl',lambda r:first(r,lambda x:x['endpoint']=='strict' and x['label'] and x['prediction']).__setitem__('prediction','unrelated-prediction')),'legacy-pair-drift')
    add('v2-label-change',edit('detail-v2.jsonl',lambda r:first(r,lambda x:bool(x['label'])).__setitem__('label','invented-label')),'v2-identity-drift')
    add('privacy-private-key-canary',lambda f:f.__setitem__('LIMITS.md',f['LIMITS.md']+b'\n'+b'-----BEGIN '+b'PRIVATE KEY-----'), 'privacy-canary')
    return cases+diagnostic_cases()

def diagnostic_cases():
    cases=[]
    def add(name,fn,why):
        cases.append((name,fn,why,True,None))
    def edit(name,operation):
        def run(files):
            key='detail-jsbench-'+name+'.jsonl'
            mutate_rows(files,key,operation)
            index='detail-jsbench-digest-index.jsonl'
            # Update the internal digest index as well as the outer manifest.
            # A successful rejection must reach semantic validation.
            mutate_rows(files,index,lambda r:r[0]['digests'].__setitem__(key,V.sha(files[key])))
        return run
    def change_ref(r,fn):
        row=first(r,lambda x:x['mode']=='project')
        fn(first(row['references'],lambda x:x['fields']['authority']['state']=='supported'))
    def change_pred(r,fn):
        row=first(r,lambda x:x['mode']=='project')
        fn(first(row['predictions'],lambda x:x['fields']['authority']['state']=='supported'))
    add('diagnostic-reference-coordinate', edit('contract-inputs',lambda r:change_ref(r,lambda x:x['raw']['selector'].__setitem__(0,x['raw']['selector'][0]+1))), 'diagnostic-coordinate-drift')
    add('diagnostic-reference-source-borrow',edit('contract-inputs',lambda r:change_ref(r,lambda x:x.__setitem__('split','replication'))),'diagnostic-source-borrow')
    def forged_auth(x):
        x['fields']['authority']={'state':'supported','basis':'authenticated-metadata','value':'installed-package','reason':'fabricated'}
    add('diagnostic-installed-identity',edit('contract-inputs',lambda r:change_pred(r,forged_auth)),'diagnostic-attribute-forgery')
    def duplicate_ref(r):
        target=first(r,lambda x:x['mode']=='project')['references']
        target.append(deepcopy(target[0]))
    add('diagnostic-reference-duplicate',edit('contract-inputs',duplicate_ref),'duplicate-identity')
    def forged_match(r):
        row=first(r,lambda x:x['mode']=='project' and x['split']=='combined')
        ep=first(row['endpoints'],lambda x:x['name']=='source-operation')
        ep['assignments'][0]['prediction']='forged-unrelated-observation'
    add('diagnostic-fabricated-match',edit('endpoints',forged_match),'diagnostic-report-arithmetic-or-assignment')
    def omitted_extra(r):
        row=first(r,lambda x:x['mode']=='project' and x['split']=='combined')
        ep=first(row['endpoints'],lambda x:x['name']=='source-operation')
        ep['unadjudicatedPredictions'].pop()
    add('diagnostic-omitted-unadjudicated',edit('endpoints',omitted_extra),'diagnostic-report-arithmetic-or-assignment')
    def false_zero_denominator(r):
        row=first(r,lambda x:x['split']=='combined')
        ep=first(row['endpoints'],lambda x:x['name']=='caller')
        ep['recall']=0
    add('diagnostic-zero-denominator-fabrication',edit('endpoints',false_zero_denominator),'diagnostic-report-arithmetic-or-assignment')
    def false_complete(r):
        row=first(r,lambda x:x['split']=='combined')
        row['endpoints'][0]['censusComplete']=True
    add('diagnostic-unearned-complete-census',edit('endpoints',false_complete),'diagnostic-report-arithmetic-or-assignment')
    add('diagnostic-canonical-schema-drift',edit('contract-reports',lambda r:r[0]['endpoints'][0].__setitem__('unregisteredField',True)),'canonical-report-schema-or-identity')
    add('diagnostic-summary-fabricated-gain',edit('summary',lambda r:r[0].__setitem__('detectorGain',1)),'diagnostic-summary-drift')
    # First-look seals are independently pinned, not mutable by re-signing.
    add('diagnostic-changed-first-look',lambda f:mutate_rows(f,'detail-jsbench-source-sites.jsonl',lambda r:r[0].__setitem__('family','forged')),'source-first-or-preregistration-seal-drift')
    def stale_authority(files):
        key='detail-jsbench-authority-proofs.jsonl'
        mutate_rows(files,key, lambda r:first(r,lambda x:x['proof']['qualification']!='unresolved')['proof'].__setitem__('runtimeAuthority','authenticated'))
        mutate_rows(files,'detail-jsbench-digest-index.jsonl',lambda r:r[0]['inputs'].__setitem__('authority',V.sha(files[key])))
    add('diagnostic-proof-origin-upgrade',stale_authority,'authority-replay-index-drift')
    def missing_receipt(files):
        del files['detail-jsbench-endpoints.jsonl']
    add('diagnostic-missing-receipt',missing_receipt,'missing-diagnostic-receipt')
    return cases

def run(handoff,original,out):
    # Explicitly verify the original exact artifact first. Failure here means
    # no individual corruption result counts toward the assigned outcomes.
    baseline=V.verify(handoff,original)
    files=V.archive(original)
    V.need(not out.exists() and not out.is_symlink(),'test-output-exists')
    out.mkdir(parents=True)
    records=[{'id':'original-valid','state':'pass','archiveSha256':baseline['archiveSha256'],'candidateTree':baseline['candidateTree']}]
    for name,op,reason,rehash,unsafe in getcases():
        t=time.perf_counter()
        f=dict(files)
        try:
            op(f)
            if rehash:resign(f)
            target=out/(name+'.zip')
            rewrite(target,f,unsafe)
        except Exception as ex:
            records.append({'id':name,'state':'fail','expectedRejection':reason,'reason':'mutation-construction:'+type(ex).__name__})
            continue
        observed=None
        try:
            V.verify(handoff,target)
        except (ValueError,KeyError,TypeError,IndexError,OSError,zipfile.BadZipFile,RecursionError,RuntimeError,OverflowError) as ex:
            observed=str(ex)
        state='pass' if observed==reason else 'fail'
        records.append({'id':name,'state':state,'expectedRejection':reason,'actualRejection':observed if state=='pass' or observed is None else 'different-rejection','resigned':rehash,'wallMs':round((time.perf_counter()-t)*1000,2)})
        # Mutation archives are local, disposable duplicates, not deliverables.
        target.unlink()
    (out/'results.jsonl').write_bytes(b''.join(V.canonical(r)+b'\n' for r in records))
    failed=[r['id'] for r in records if r['state']!='pass']
    print(json.dumps({'originalValid':True,'mutations':len(records)-1,'rejectedAsExpected':len(records)-1-len(failed),'failed':failed},sort_keys=True))
    return int(bool(failed))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--handoff',type=Path,required=True)
    p.add_argument('--archive',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    return run(a.handoff,a.archive,a.out)

if __name__=='__main__':
    raise SystemExit(main())

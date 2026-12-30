#!/usr/bin/env python3
"""Review an actual Phase 8 archive with the original verifier; no submitted
script or submitted command is executed. Temporary reconstructions only.
Usage: python3 -I -B scripts/test-phase8-archive-review.py ORIGINAL_KIT ARCHIVE EXPECTED_TREE
"""
import hashlib, json, pathlib, secrets, shutil, stat, subprocess, sys, tempfile, warnings, zipfile

def sha(x):
    return hashlib.sha256(x).hexdigest()

def load(x):
    return json.loads(x)

def dumped(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()

def independent_tree(files):
    return sha(dumped(files))

def file_hashes(root):
    return {p.relative_to(root).as_posix(): sha(p.read_bytes())
            for p in root.rglob('*') if p.is_file()}

def run(kit,*args):
    return subprocess.run([sys.executable,'-I','-B',str(kit/'tools/accuracy.py'),*map(str,args)],
                          capture_output=True,text=True,timeout=90)

def check(ok,message):
    if not ok:
        raise AssertionError(message)

def write_zip(path,members,extras=()):
    with warnings.catch_warnings():
        warnings.simplefilter('ignore',UserWarning)
        with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as z:
            for key,b in members.items(): z.writestr(key,b)
            for key,b in extras: z.writestr(key,b)

def rehash(members):
    m=load(members['manifest.json'])
    m['hashes']={k:sha(v) for k,v in members.items() if k!='manifest.json'}
    members['manifest.json']=dumped(m)

def change_manifest(members,key,value):
    m=load(members['manifest.json'])
    m[key]=value
    members['manifest.json']=dumped(m)

def rollback(root,baseline,manifest,expected):
    # All preconditions must hold before first write/removal.
    if file_hashes(root)!=expected:
        return False
    for row in manifest['files']:
        name=row['path']; p=root/name
        if row['before'] is None:
            p.unlink()
        else:
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(baseline[name])
    return True

def main():
    kit=pathlib.Path(sys.argv[1]).resolve()
    archive=pathlib.Path(sys.argv[2]).resolve()
    tree=sys.argv[3]
    receipt={'tree':tree,'tests':{},'tamper':{},'runtime':sys.version.split()[0]}
    original_digest=sha(archive.read_bytes())
    result=run(kit,'verify')
    check(result.returncode==0,'original verifier failed')
    base=load((kit/'base.json').read_bytes())
    with zipfile.ZipFile(kit/'source.zip') as z:
        baseline={n:z.read(n) for n in z.namelist()}
    check({k:sha(v) for k,v in baseline.items()}==base['files'],'independent baseline hash mismatch')
    with zipfile.ZipFile(archive) as z:
        members={n:z.read(n) for n in z.namelist()}
    manifest=load(members['manifest.json'])
    expected=base['files'].copy()
    for row in manifest['files']:
        check(expected.get(row['path'])==row['before'],'before hash differs')
        if row['after'] is None: del expected[row['path']]
        else: expected[row['path']]=row['after']
    check(manifest['after']==tree==independent_tree(expected),'independent tree mismatch')
    test=receipt['tests']
    with tempfile.TemporaryDirectory(prefix='qs-p8-cold-') as tmp:
        area=pathlib.Path(tmp); seeds=[secrets.token_hex(16),secrets.token_hex(16)]
        for i,seed in enumerate(seeds):
            destination=area/f'clean-{i}'
            result=run(kit,'review',archive,destination,seed)
            check(result.returncode==0,'original review failed: '+result.stderr[:180])
            actual=file_hashes(destination/'candidate')
            check(actual==expected,f'candidate {i} files differ')
            plan=load((destination/'review-plan.json').read_bytes())
            check(plan['tree']==tree and plan['seed']==seed,'fresh review plan mismatch')
            check(plan['paths']==[r['path'] for r in manifest['files']],'changed path list mismatch')
            check(len(plan['sample'])==len({x.split('-')[0] for x in plan['sample']}),'duplicate sample track')
            receipt[f'review-{i}']={'seed':seed,'sample':plan['sample'],'candidate-files':len(actual),
              'review-all':len(plan['reviewAll']),'nonpassing-gates':plan['nonpassingGates']}
        test['clean-exact-hashes']='pass'
        check(file_hashes(area/'clean-0'/'evidence')==file_hashes(area/'clean-1'/'evidence'),
              'second cold review evidence bytes differ')
        check(seeds[0]!=seeds[1],'seed collision')
        test['independent-second-reconstruction']='pass'

        def reject(label,mutate,expect,extras=()):
            modified=members.copy()
            mutate(modified)
            dest=area/('bad-'+label)
            bad=area/(label+'.zip')
            write_zip(bad,modified,extras)
            result=run(kit,'review',bad,dest,secrets.token_hex(16))
            check(result.returncode!=0 and not dest.exists() and expect in result.stderr,
                  'missing precise rejection: '+label+' '+result.stderr[:180])
            receipt['tamper'][label]={'exit':result.returncode,'boundary':expect,'no-output':True}

        noop=lambda m:None
        reject('dot-dot-member',noop,'unsafe component',extras=[('docs/../inert.txt',b'control')])
        reject('device-member',noop,'unsafe component',extras=[('docs/CON.txt',b'control')])
        reject('case-collision',noop,'collision or non-file',extras=[('review.md',b'control')])
        reject('duplicate-member',noop,'collision or non-file',extras=[('REVIEW.md',b'control')])
        reject('backslash-member',noop,'unsafe member',extras=[('docs\\inert.txt',b'control')])
        sym=zipfile.ZipInfo('docs/inert-link.txt'); sym.create_system=3
        sym.external_attr=(stat.S_IFLNK|0o777)<<16
        reject('symlink-member',noop,'collision or non-file',extras=[(sym,b'inert-target')])
        reject('unhashed-extra',lambda m:m.update({'unlisted.txt':b'control'}),'member hash mismatch')
        reject('changed-member-bytes',lambda m:m.update({'REVIEW.md':b'changed bytes'}),'member hash mismatch')
        reject('wrong-base',lambda m:change_manifest(m,'base','inert-wrong-base'),'wrong baseline')
        reject('wrong-tree',lambda m:change_manifest(m,'after','0'*64),'inconsistent reconstruction')
        reject('duplicate-manifest-field',lambda m:m.update({'manifest.json':b'{"base":"inert",'+m['manifest.json'][1:]}),
               'duplicate JSON field')
        def missing_evidence(m):
            del m['metrics.jsonl']
            rehash(m)
        reject('missing-required-evidence',missing_evidence,'unexpected members')
        def unknown_evidence(m):
            m['unknown.txt']=b'inert'; rehash(m)
        reject('unknown-rehashed-evidence',unknown_evidence,'unexpected members')
        def stale_receipt(m):
            rows=[load(x) for x in m['batches.jsonl'].splitlines() if x.strip()]
            rows[0]['tree']='0'*64
            m['batches.jsonl']=b'\n'.join(dumped(x) for x in rows)+b'\n'
            rehash(m)
        reject('stale-batch-rehashed',stale_receipt,'duplicate or stale batch')
        def duplicate_task(m):
            m['tasks.jsonl']+=b'\n'+m['tasks.jsonl'].splitlines()[0]+b'\n'; rehash(m)
        reject('duplicate-task-rehashed',duplicate_task,'unknown/duplicate')
        test['archive-rejects-malformed']='pass'
        test['missing-required-evidence-refused']='pass'

        root0=area/'clean-0'/'candidate'; root1=area/'clean-1'/'candidate'
        badpath=next(row['path'] for row in manifest['files'] if row['after'] is not None)
        target=root0/badpath; old=target.read_bytes(); target.write_bytes(old+b'inert rollback mismatch')
        before=file_hashes(root0)
        check(not rollback(root0,baseline,manifest,expected),'mismatched rollback admitted')
        check(file_hashes(root0)==before,'failed rollback wrote data')
        target.write_bytes(old)
        test['rollback-rejects-tampered-tree']='pass'
        check(rollback(root0,baseline,manifest,expected),'rollback failed expected preflight')
        check(file_hashes(root0)==base['files'],'rollback exact baseline mismatch')
        test['rollback-exact-baseline']='pass'
        withheld=root1/badpath; content=withheld.read_bytes(); withheld.unlink()
        before=file_hashes(root1)
        check(not rollback(root1,baseline,manifest,expected),'missing precondition rollback admitted')
        check(file_hashes(root1)==before,'missing-precondition rollback wrote data')
        test['rollback-rejects-missing-input']='pass'
        withheld.write_bytes(content)
        check(rollback(root1,baseline,manifest,expected),'second rollback failed')
        check(file_hashes(root1)==base['files']==file_hashes(root0),'second rollback differs')
        test['independent-second-rollback']='pass'
    check(original_digest==sha(archive.read_bytes()),'archive changed during review')
    receipt.update({'archiveSha256':original_digest,'baseline-files':len(baseline),'candidate-files':len(expected),
        'changed-files':len(manifest['files']),'no-archive-script-executed':True})
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':
    main()

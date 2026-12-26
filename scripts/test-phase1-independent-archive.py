#!/usr/bin/env python3
"""Benign structural controls against original trusted handoff tool.

No candidate modules, source programs or fixture programs are executed.
Every mutation is an isolated temporary copy of the supplied result archive.
The only rollback target is the fresh reconstructed disposable directory
created by the original phase.py under this test's private temporary root.
"""
from pathlib import Path
import argparse, collections, hashlib, json, os, subprocess, sys, tempfile, time, zipfile

def canonical(x):
    return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def H(b):return hashlib.sha256(b).hexdigest()
def loadrows(b):return [json.loads(x) for x in b.splitlines() if x.strip()]
def writerows(rows):return b''.join(canonical(x)+b'\n' for x in rows)
def ensure(x,msg):
    if not x:raise ValueError(msg)
def paths(folder):
    out={}
    for current,dirs,files in os.walk(folder,followlinks=False):
        for name in dirs:
            ensure(not (Path(current)/name).is_symlink(),'unexpected reconstructed link')
        for name in files:
            p=Path(current)/name
            ensure(p.is_file() and not p.is_symlink(),'unexpected reconstructed nonfile')
            out[p.relative_to(folder).as_posix()]=H(p.read_bytes())
    return out
def readzip(p):
    with zipfile.ZipFile(p) as z:
        return {i.filename:z.read(i) for i in z.infolist()}
def zipwrite(dst,members):
    with zipfile.ZipFile(dst,'x',compression=zipfile.ZIP_DEFLATED) as z:
        for k,v in sorted(members.items()):z.writestr(k,v)
def resign(members):
    m=json.loads(members['manifest.json'])
    m['hashes']={k:H(v) for k,v in members.items() if k!='manifest.json'}
    members['manifest.json']=canonical(m)
def alter_rows(members,name,fn):
    rows=loadrows(members[name]);fn(rows);members[name]=writerows(rows)
def vary_manifest(members,fn):
    m=json.loads(members['manifest.json']);fn(m);members['manifest.json']=canonical(m)
def mutate_duplicate_field(members):
    data=members['tasks.jsonl'].splitlines()
    first=json.loads(data[0]);ensure(data[0].startswith(b'{'),'compact object expected')
    data[0]=b'{"id":'+canonical(first['id'])+b','+data[0][1:]
    members['tasks.jsonl']=b'\n'.join(data)+b'\n'
def mutate_false_green(members):
    def fn(rows):
        chosen=next((r for r in rows if r.get('tests')),None);ensure(chosen,'no batch')
        chosen['exit']=0;chosen['tests'][next(iter(chosen['tests']))]='fail'
    alter_rows(members,'batches.jsonl',fn)
def mutate_reused_proof(members):
    def fn(rows):
        good=[r for r in rows if r['state']=='pass']
        ensure(len(good)>=2,'insufficient passing outcomes')
        good[1]['batch'],good[1]['test']=good[0]['batch'],good[0]['test']
    alter_rows(members,'tasks.jsonl',fn)
def mutate_patch_bytes(members):
    key=next(k for k in sorted(members) if k.startswith('changes/'))
    members[key]+=b'\nPHASE1_INERT_MUTATION\n'
def main():
    ap=argparse.ArgumentParser()
    for arg in ('handoff','archive','out'):ap.add_argument('--'+arg,required=True,type=Path)
    a=ap.parse_args();kit=a.handoff.resolve();archive=a.archive.resolve();out=a.out.resolve()
    ensure(not out.exists() and not out.is_symlink(),'fresh result file required')
    ensure(out.parent.is_dir(),'output parent missing')
    trusted=kit/'tools/phase.py';ensure(trusted.is_file(),'original handoff verifier missing')
    ensure(archive.is_file(),'archive missing')
    expected_tool=H(trusted.read_bytes())
    recs=[]
    def run(id,cmd,expected_exit,**more):
        start=time.monotonic()
        try:
            p=subprocess.run([sys.executable,'-I','-B',str(trusted),*map(str,cmd)],
                cwd=kit,capture_output=True,timeout=60)
            rc=p.returncode; stdout=p.stdout; stderr=p.stderr
        except subprocess.TimeoutExpired as ex:
            rc=124;stdout=ex.stdout or b'';stderr=ex.stderr or b''
        matched=(rc==0 if expected_exit=='zero' else rc!=0 and rc!=124)
        rec={'id':id,'status':'pass' if matched else 'fail','exit':rc,'expectedExit':expected_exit,
             'durationMs':round((time.monotonic()-start)*1000,3),
             'stdoutSha256':H(stdout),'stderrSha256':H(stderr),**more}
        recs.append(rec);return rec
    arc_hash=H(archive.read_bytes())
    with tempfile.TemporaryDirectory(prefix='phase1-independent-archive-',dir=out.parent) as scratch0:
        scratch=Path(scratch0);clean=scratch/'clean'
        ensure(run('archive-original-verify',['verify'],'zero')['status']=='pass','trusted input not verified')
        ensure(H(trusted.read_bytes())==expected_tool,'original tool changed')
        ensure(run('archive-original-review',['review',archive,clean],'zero')['status']=='pass','archive initial review failed')
        envelope=readzip(archive);manifest=json.loads(envelope['manifest.json'])
        base=json.loads((kit/'base.json').read_bytes())['files']
        ensure(len(base)==1030,'unexpected baseline path count')
        candidate=clean/'candidate'
        expected=dict(base)
        for r in manifest['files']:
            ensure(base.get(r['path'])==r['before'],'wrong before path identity')
            if r['after'] is None:expected.pop(r['path'])
            else:expected[r['path']]=r['after']
        actual=paths(candidate)
        ensure(actual==expected and H(canonical(actual))==manifest['after'],'reconstructed file identities mismatch')
        recs.append({'id':'archive-clean-candidate-map','status':'pass','exit':0,'checks':len(actual),'tree':manifest['after'],'changed':len(manifest['files']),'sourceDigestExact':True})
        with zipfile.ZipFile(kit/'source.zip') as orig:
            for r in manifest['files']:
                dest=candidate/r['path']
                if r['before'] is None:
                    ensure(dest.is_file() and not dest.is_symlink(),'unexpected added rollback path')
                    dest.unlink()
                else:
                    data=orig.read(r['path'])
                    ensure(H(data)==r['before'],'baseline content mismatch')
                    dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(data)
        restored=paths(candidate)
        exact=restored==base and H(canonical(restored))==manifest['before']
        recs.append({'id':'archive-byte-rollback','status':'pass' if exact else 'fail','exit':0 if exact else 1,
                     'checks':len(base),'actualFiles':len(restored),'missing':len(set(base)-set(restored)),'extra':len(set(restored)-set(base)),
                     'tree':H(canonical(restored)),'exact':exact})
        ensure(exact,'disposable rollback failed')
        CASES=[
          ('changed-member-bytes',False,lambda d:d.__setitem__('REVIEW.md',d['REVIEW.md']+b'\ninert changed byte\n')),
          ('missing-task-id',True,lambda d:alter_rows(d,'tasks.jsonl',lambda r:r.pop(0))),
          ('stale-batch-tree',True,lambda d:alter_rows(d,'batches.jsonl',lambda r:r[0].__setitem__('tree','0'*64))),
          ('duplicate-task-row',True,lambda d:alter_rows(d,'tasks.jsonl',lambda r:r.append(dict(r[0])))),
          ('duplicate-json-field',True,mutate_duplicate_field),
          ('false-green-batch',True,mutate_false_green),
          ('wrong-baseline-identity',False,lambda d:vary_manifest(d,lambda m:m.__setitem__('base','0'*40))),
          ('wrong-baseline-tree',False,lambda d:vary_manifest(d,lambda m:m.__setitem__('before','0'*64))),
          ('resigned-stale-suite-hash',True,lambda d:alter_rows(d,'batches.jsonl',lambda r:r[0].__setitem__('suiteSha256','0'*64))),
          ('missing-required-gate',True,lambda d:alter_rows(d,'gates.jsonl',lambda r:r.pop(0))),
          ('duplicate-pass-proof',True,mutate_reused_proof),
          ('unknown-extra-member',True,lambda d:d.__setitem__('unrecognized.jsonl',b'{}\n')),
          ('changed-patch-resigned',True,mutate_patch_bytes),
          ('metric-empty-units',True,lambda d:alter_rows(d,'metrics.jsonl',lambda r:r[0].__setitem__('unit',''))),
        ]
        for name,rehash,fn in CASES:
            testid='archive-tamper-'+name
            case=dict(envelope)
            try:
                fn(case)
                if rehash:resign(case)
                z=scratch/(name+'.zip');zipwrite(z,case)
                run(testid,['review',z],'nonzero',resigned=rehash)
                z.unlink()
            except (ValueError,KeyError,StopIteration) as ex:
                recs.append({'id':testid,'status':'skip','reason':'required mutation target unavailable in this archive'})
    ensure(H(trusted.read_bytes())==expected_tool,'trusted tool changed')
    with out.open('xb') as f:f.write(writerows(recs))
    states=dict(collections.Counter(r['status'] for r in recs))
    summary={'archiveSha256':arc_hash,'trustedToolSha256':expected_tool,'tree':manifest['after'],'baseline':manifest['before'],
             'steps':len(recs),'states':states,'changed':len(manifest['files']),
             'tamperAttempts':sum(r['id'].startswith('archive-tamper-') for r in recs),
             'tamperRejections':sum(r['id'].startswith('archive-tamper-') and r['status']=='pass' for r in recs),
             'rollback':exact,'receiptSha256':H(out.read_bytes())}
    print(json.dumps(summary,sort_keys=True))
    return 0 if all(r['status']=='pass' for r in recs) else 1
if __name__=='__main__':sys.exit(main())

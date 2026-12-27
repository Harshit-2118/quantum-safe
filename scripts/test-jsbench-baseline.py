"""Disconfirming controls for benchmark-only baseline admission and replay.
All mutations are in fresh disposable copies; no source execution. Inputs are
explicitly allowlisted by the supplied handoff, not recursively searched.
"""
import argparse, collections as C, hashlib, importlib.util, json, os, pathlib, shutil, subprocess, sys, tempfile, time
P=pathlib.Path
S=importlib.util.spec_from_file_location('jsbench_baseline',P(__file__).with_name('jsbench-baseline.py'))
B=importlib.util.module_from_spec(S);S.loader.exec_module(B)

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('handoff','baseline','replay','out'):p.add_argument('--'+n,required=True,type=P)
 p.add_argument('--phase',choices=('base','final'),default='base');p.add_argument('--node',default=shutil.which('node'));a=p.parse_args()
 h,b,r,o=[getattr(a,k).resolve() for k in ('handoff','baseline','replay','out')];B.disjoint(o,h,b,r);o.mkdir();reports=[]
 def case(name,fn,expected=None):
  t=time.monotonic();caught=None
  try:
   fn()
   passed=expected is None
  except Exception as e:
   caught=type(e).__name__;passed=expected is not None and isinstance(e,expected)
  reports.append(dict(id=name,status='pass' if passed else 'fail',expected='accepted' if expected is None else expected.__name__,observed='accepted' if caught is None else caught,elapsedMs=round((time.monotonic()-t)*1000,3)))
 def checked():
  files,sp,scope,base=B.verify_baseline(h,b)
  B.need(len(base)==1025 and len(scope)==31 and len({x['repo'] for x in scope})==6,'scope count')
 case('exact-1025-baseline-and-license-scope',checked)
 def changed_scope(name,mutator):
  def fn():
   with tempfile.TemporaryDirectory(dir=o) as tmp:
    t=P(tmp)
    for name in ('base.json','expansion.json','split.json'): shutil.copyfile(h/name,t/name)
    for f in B.read(h/'expansion.json'):
     for k in ('path','license'):
      dest=t/f[k];dest.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(h/f[k],dest)
    mutator(t);B.verify_baseline(t,b)
  case(name,fn,ValueError)
 def update(t,n,fn):
  p=t/n;d=B.read(p);fn(d);p.write_text(B.canon(d))
 def bytechange(t):
  f=B.read(t/'expansion.json')[0];p=t/f['path'];p.write_bytes(p.read_bytes()+b'\n')
 def droplicense(t): (t/B.read(t/'expansion.json')[0]['license']).unlink()
 def symlink(t):
  p=t/B.read(t/'expansion.json')[0]['path'];dst=p.with_suffix('.copy');p.rename(dst);p.symlink_to(dst.name)
 changed_scope('source-byte-mutation-rejected',bytechange)
 changed_scope('missing-license-rejected',droplicense)
 changed_scope('symlink-rejected',symlink)
 changed_scope('duplicate-source-id-rejected',lambda t:update(t,'expansion.json',lambda d:d.append(d[0])))
 changed_scope('cross-cohort-group-split-rejected',lambda t:update(t,'split.json',lambda d:d[0].update(split='replication')))
 changed_scope('split-hash-conflict-rejected',lambda t:update(t,'split.json',lambda d:d[0].update(sha256='0'*64)))
 changed_scope('claimed-source-blob-conflict-rejected',lambda t:update(t,'expansion.json',lambda d:d[0].update(blob='0'*40)))
 changed_scope('unrecognized-lane-rejected',lambda t:update(t,'split.json',lambda d:d[0].update(split='unrecognized')))
 changed_scope('root-alias-path-escape-rejected',lambda t:update(t,'expansion.json',lambda d:d[0].update(path='expansion/other/../../base.json')))
 changed_scope('license-from-another-group-rejected',lambda t:update(t,'expansion.json',lambda d:d[0].update(license=d[-1]['license'])))
 def exact_receipt(): B.verify_replay(h,b,r,a.phase)
 case('actual-complete-receipt-seal',exact_receipt)
 def mutate_receipt(name,mutator,rescore=False):
  def fn():
   # Copy only replay's top-level sealed outputs, not admitted source bytes.
   with tempfile.TemporaryDirectory(dir=o) as tmp:
    dest=P(tmp)
    for n in B.read(r/'seal.json')['outputs']:shutil.copyfile(r/n,dest/n)
    shutil.copyfile(r/'seal.json',dest/'seal.json');mutator(dest)
    if rescore:B.score_replay(h,b,dest,a.phase)
    else:B.verify_replay(h,b,dest,a.phase)
  case(name,fn,ValueError)
 n=f'raw-{a.phase}-project.jsonl';pred=f'{a.phase}-repair-project.json'
 mutate_receipt('missing-raw-receipt-rejected',lambda t:(t/n).unlink())
 mutate_receipt('stale-native-receipt-rejected',lambda t:(t/n).write_bytes((t/n).read_bytes()+b'\n'))
 mutate_receipt('stale-seal-phase-rejected',lambda t:update(t,'seal.json',lambda d:d.update(phase='final' if a.phase=='base' else 'base')))
 mutate_receipt('stale-manifest-seal-rejected',lambda t:update(t,'seal.json',lambda d:d.update(manifestSha256='0'*64)))
 mutate_receipt('omitted-receipt-name-rejected',lambda t:update(t,'seal.json',lambda d:d['outputs'].pop(n)))
 mutate_receipt('omitted-protected-script-rejected',lambda t:update(t,'seal.json',lambda d:d['protected'].pop('benchmark-v3-scan.mjs')))
 def frozen_label_edit():
  with tempfile.TemporaryDirectory(dir=o) as tmp:
   t=P(tmp)
   for name in ('base.json',*B.IMMUTABLE):
    dest=t/name;dest.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(h/name,dest)
   for f in B.read(h/'expansion.json'):
    for k in ('path','license'):
     dest=t/f[k];dest.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(h/f[k],dest)
   target=t/'history/detail-v3-labels.jsonl';data=B.rows(target);data[0]['role']='unknown';target.unlink();B.jl(target,data)
   B.score_replay(t,b,r,a.phase)
 case('immutable-label-edit-rejected',frozen_label_edit,ValueError)
 def forge_raw(t):
  p=t/n;rows=B.rows(p);rows[0]['facts'][0]['family']='invented';p.unlink();B.jl(p,rows);update(t,'seal.json',lambda d:d['outputs'].update({n:B.digest(p)}))
 mutate_receipt('rehash-forged-native-family-rejected',forge_raw,True)
 def forge_pred(t):
  p=t/pred;d=B.read(p);d['predictions'][0]['inclusion']='eligible';p.write_text(B.canon(d));update(t,'seal.json',lambda d:d['outputs'].update({pred:B.digest(p)}))
 mutate_receipt('rehash-forged-projection-rejected',forge_pred,True)
 def bad_json(t):
  p=t/'seal.json';s=p.read_text();p.write_text(s.replace('{','{"phase":"base",',1))
 mutate_receipt('duplicate-json-key-rejected',bad_json)
 def firstlook():
  d=B.score_replay(h,b,r,a.phase)
  B.need(all(v=='pass' for v in d['tests'].values()),'prior exact identity or independent count missing')
 case('frozen-replay-prior-identities-exact',firstlook)
 # Separate actual native CLI synthetic no-target-execution case. The source
 # contains code that would create a marker if imported. It is never executed.
 def cli_noexec(mode):
  with tempfile.TemporaryDirectory(dir=o) as tmp:
   root=P(tmp);js=root/'fixture.mjs';py=root/'fixture.py';marker=root/'do-not-create'
   js.write_text("import {writeFileSync} from 'node:fs';\nimport {createHash} from 'node:crypto';\nwriteFileSync(new URL('./do-not-create',import.meta.url),'marker');\ncreateHash('sha256');\n")
   py.write_text("from pathlib import Path\nimport hashlib\nPath(__file__).with_name('do-not-create').write_text('marker')\nhashlib.sha256(b'x')\n")
   cmd=[a.node,str(b/'scripts/recovery-inventory.mjs'),'--root',str(root),'--file',js.name,'--file',py.name,'--python',sys.executable,'--precision','--mode',mode]
   data,res=B.run(cmd,90,(0,2));doc=B.decode(data)
   B.need(not marker.exists() and len(doc['files'])==2 and all(x['facts'] for x in doc['files']),'target execution or native parser coverage gap')
   # Do not return source, marker names or machine paths in evidence.
 case('native-isolated-no-target-execution',lambda:cli_noexec('isolated'))
 case('native-project-no-target-execution',lambda:cli_noexec('project'))
 def file_url():
  # On POSIX verify true URL percent-encoding and dynamic import of a TRUSTED
  # additive inert benchmark test module only, not target source. Node's
  # Windows implementation is unmeasured on Linux, not inferred executed.
  with tempfile.TemporaryDirectory(dir=o) as tmp:
   t=P(tmp)/'trusted test # %.mjs';t.write_text('export const marker=27;\n')
   snippet="import {pathToFileURL} from 'node:url';const u=pathToFileURL(process.argv[1]);const m=await import(u.href);console.log(JSON.stringify({marker:m.marker,encoded:u.href.includes('%23')&&u.href.includes('%25')&&u.href.includes('%20')}))"
   data,_=B.run([a.node,'--input-type=module','-e',snippet,str(t)],30);B.need(B.decode(data)=={'marker':27,'encoded':True},'module URL misencoded')
 case('portable-file-url-posix-special-characters',file_url)
 B.jl(o/'results.jsonl',reports); print(B.canon(dict(tests={r['id']:r['status'] for r in reports},checks=len(reports),passed=sum(r['status']=='pass' for r in reports),windowsRuntime='unmeasured-on-linux')))
 return int(any(r['status']=='fail' for r in reports))
if __name__=='__main__':sys.exit(main())

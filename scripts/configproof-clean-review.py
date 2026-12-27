#!/usr/bin/env python3
"""Isolated reconstruction + selected actual risk tests + exact rollback."""
import argparse,collections,hashlib,json,os,shutil,subprocess,time,zipfile
from pathlib import Path
H=lambda b:hashlib.sha256(b).hexdigest()
def js(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode()
def rows(p):return [json.loads(s) for s in p.read_text().splitlines() if s.strip()]
def run(command,cwd,out,id,timeout=90):
 t=time.monotonic();env={**os.environ,'npm_config_offline':'true','GOPROXY':'off','GOSUMDB':'off'}
 try:
  p=subprocess.run(command,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,timeout=timeout)
  stdout,stderr=p.stdout,p.stderr;exit=p.returncode
 except subprocess.TimeoutExpired as p:
  stdout,stderr=p.stdout or b'',p.stderr or b'';exit=124
 (out/(id+'.stdout.local')).write_bytes(stdout);(out/(id+'.stderr.local')).write_bytes(stderr)
 result={'id':id,'exit':exit,'status':'pass' if exit==0 else 'fail','durationMs':round((time.monotonic()-t)*1000,2),'stdoutSha256':H(stdout),'stderrSha256':H(stderr),'stdoutBytes':len(stdout),'stderrBytes':len(stderr)}
 try:
  obj=json.loads(stdout)
  # Cases are actual tests array/map or records from selected runners.
  v=obj.get('tests',obj.get('records'))
  if isinstance(v,dict):result['caseCount']=len(v);result['casePass']=sum(x=='pass' for x in v.values())
  elif isinstance(v,list):
   result['caseCount']=len(v);result['casePass']=sum(x.get('state',x.get('status'))=='pass' for x in v)
 except (ValueError,TypeError,AttributeError):pass
 return result
def full_tree(folder):
 out={}
 for p in sorted(folder.rglob('*')):
  if p.is_symlink():raise ValueError('symlink in clean source')
  if p.is_file():out[p.relative_to(folder).as_posix()]=H(p.read_bytes())
 return out
def main():
 p=argparse.ArgumentParser()
 for n in ('handoff','archive','out'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--python',required=True);p.add_argument('--node',required=True);a=p.parse_args()
 h=a.handoff.resolve();o=a.out.resolve();arc=a.archive.resolve()
 assert not o.exists();o.mkdir();rr=o/'receipts';rr.mkdir()
 env={'py':a.python,'node':a.node};steps=[]
 def rec(id,cmd,cwd=h,timeout=90):
  r=run(cmd,cwd,rr,id,timeout);steps.append(r);return r
 py=[a.python,'-I','-B']
 review=o/'review'
 assert rec('original-review',py+[str(h/'tools/xxl.py'),'review',str(arc),str(review)])['exit']==0
 for n in ['compare.py','recount.py','trace.py']:
  if (h/'tools'/n).exists():rec('original-'+n.split('.')[0],py+[str(h/'tools'/n),str(review)])
 c=review/'candidate';e=review/'evidence'
 assert rec('fast-review',py+[str(c/'scripts/configproof-verify.py'),'--handoff',str(h),'--archive',str(arc)])['exit']==0
 with zipfile.ZipFile(arc) as z:m=json.loads(z.read('manifest.json'))
 with zipfile.ZipFile(h/'source.zip') as z:base={n:z.read(n) for n in z.namelist()}
 base_d={p:H(b) for p,b in base.items()};expect=dict(base_d)
 for r in m['files']:
  assert r['before']==base_d.get(r['path'])
  if r['after'] is None:expect.pop(r['path'])
  else:expect[r['path']]=r['after']
 observed=full_tree(c);assert observed==expect and H(js(expect))==m['after'] and H(js(base_d))==m['before']
 # Kit supplied and already checked by original review. Separate fresh baseline CLI for default compatibility.
 b=o/'baseline'; assert rec('baseline-init',py+[str(h/'tools/xxl.py'),'init',str(b)])['exit']==0
 with zipfile.ZipFile(h/'parser-kit.zip') as kit:
  for dest in [c,b]:assert not (dest/'node_modules').exists();kit.extractall(dest)
 # Tests run from distinct working directory; absolute scripts as entry points.
 cwd=o/'other cwd % # ü';cwd.mkdir()
 def cli(id,args,timeout=90):return rec(id,args,cwd,timeout)
 cli('source-a', [a.node,str(c/'scripts/test-configproof-source-a.mjs'),str(h),str(e/'detail-configproof-source-a-sealed.jsonl')])
 bseal=o/'reviewer-b-seal';bseal.mkdir()
 shutil.copyfile(e/'detail-configproof-skeptic-source.jsonl',bseal/'detail-configproof-skeptic-source.jsonl')
 (bseal/'configproof-skeptic-seal.json').write_bytes(js(rows(e/'detail-configproof-skeptic-seal.jsonl')[0])+b'\n')
 cli('source-b',[*py,str(c/'scripts/test-configproof-skeptic.py'),str(h),str(bseal)],120)
 cli('ordinary-cli-schema',[a.node,str(c/'scripts/test-configproof-cli.mjs'),str(b)],150)
 cli('skeptic-native',[a.node,str(c/'scripts/configproof-skeptic-probes.mjs')],90)
 cli('skeptic-cli',[a.node,str(c/'scripts/configproof-skeptic-cli.mjs')],120)
 cli('challenge-geometry',[a.node,str(c/'scripts/test-configproof-challenge-geometry.mjs')],90)
 cli('policy-context',[a.node,str(c/'scripts/test-configproof-policy-context.mjs')],90)
 cli('verifier-adversary',[*py,str(c/'scripts/test-configproof-verifier.py'),'--handoff',str(h),'--evidence',str(e)],90)
 # Additional analyzer tests selected by matching exact known names. No wildcard test execution.
 for s in ['test-configproof-analyzer.mjs','test-configproof-policy.mjs','test-configproof-analyzer-controls.mjs']:
  if (c/'scripts'/s).is_file(): cli(s.removesuffix('.mjs'),[a.node,str(c/'scripts'/s)],90)
 # Replay product acquisition independently using real ordinary CLI and distinct output roots.
 fresh=o/'acquisition'
 cli('clean-native-acquisition',[*py,str(c/'scripts/configproof-measure.py'),'acquire','--handoff',str(h),'--candidate',str(c),'--out',str(fresh),'--node',a.node],120)
 if fresh.joinpath('facts.jsonl').exists():
  same=(fresh/'facts.jsonl').read_bytes()==(e/'detail-configproof-raw.jsonl').read_bytes()
  steps.append({'id':'clean-native-facts-byte-identical','status':'pass' if same else 'fail','exit':0 if same else 1,'checks':len(rows(fresh/'facts.jsonl')),'digest':H((fresh/'facts.jsonl').read_bytes())})
 # Remove only generated parser kit from our clean copy. Verify no scoped source was altered by tests.
 shutil.rmtree(c/'node_modules')
 # Parser kit contains package root only, or detect unsupported residue honestly.
 tested=full_tree(c);same=tested==expect
 steps.append({'id':'source-after-clean-tests','status':'pass' if same else 'fail','exit':0 if same else 1,'checks':len(expect),'actualTree':H(js(tested))})
 assert same
 # This is a private disposable reconstruction, not the owner's tree.
 for r in m['files']:
  path=c/r['path']
  if r['before'] is None:
   path.unlink()
  else:
   path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(base[r['path']])
 actual=full_tree(c);rollback=actual==base_d and len(actual)==1063
 steps.append({'id':'rollback-exact-full-file-set','status':'pass' if rollback else 'fail','exit':0 if rollback else 1,'checks':len(base_d),'actualFiles':len(actual),'extra':len(set(actual)-set(base_d)),'missing':len(set(base_d)-set(actual)),'tree':H(js(actual))})
 (o/'detail-configproof-independent-clean.jsonl').write_bytes(b''.join(js(x)+b'\n' for x in steps))
 result={'archiveSha256':H(arc.read_bytes()),'base':m['before'],'tree':m['after'],'changed':len(m['files']),'rollback':rollback,'steps':len(steps),'states':dict(collections.Counter(x['status'] for x in steps)),'failed':[x['id'] for x in steps if x['status']!='pass'],'casePass':sum(x.get('casePass',0) for x in steps),'caseCount':sum(x.get('caseCount',0) for x in steps)}
 (o/'summary.json').write_bytes(js(result)+b'\n');print(json.dumps(result))
 if not rollback or result['failed']:raise SystemExit(1)
if __name__=='__main__':main()

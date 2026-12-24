"""Independent offline package cross-check, invoking original trusted xxl.py.

The handoff utility remains the authoritative intake. This helper is not a
replacement, executes no command from receipts, and never accesses a checkout.
"""
import argparse,copy,hashlib,json,os,pathlib,re,shutil,stat,subprocess,sys,tempfile,zipfile
P=pathlib.Path
def need(ok,why):
 if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
def digest(d):return sha(canon(d))
def read_json(b):
 def unique(xs):
  d={}
  for k,v in xs:need(k not in d,'duplicate JSON key');d[k]=v
  return d
 return json.loads(b,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('non-finite')))
def safe_name(n):
 p=pathlib.PurePosixPath(n)
 return type(n)is str and not p.is_absolute() and str(p)==n and '\\' not in n and ':' not in n and all(x not in ('.','..','') for x in p.parts)
def members(p):
 with zipfile.ZipFile(p) as z:
  infos=z.infolist();need(len(infos)<=5000 and sum(i.file_size for i in infos)<=128*1024**2,'archive budget')
  seen=set();out={}
  for i in infos:
   n=i.filename;need(safe_name(n) and n.casefold() not in seen and not i.is_dir() and not stat.S_ISLNK(i.external_attr>>16),'unsafe archive member')
   seen.add(n.casefold());out[n]=z.read(i)
  need(z.testzip() is None,'archive crc')
  return out
def trusted(handoff,*args,expected=0):
 q=subprocess.run([sys.executable,'-I','-B',str(handoff/'tools/xxl.py'),*map(str,args)],cwd=handoff,capture_output=True,timeout=120)
 if expected==0:need(q.returncode==0,'original xxl command failed: '+str(args[0]))
 else:need(q.returncode!=0,'original xxl failed to reject tamper')
 return {'exit':q.returncode,'stdoutSha256':sha(q.stdout),'stderrSha256':sha(q.stderr),'stdout':q.stdout.decode('utf8','replace')}
def tree_files(root):
 # Only the newly created, disposable review/reverse tree. No dependency kit.
 need(root.is_dir() and not root.is_symlink(),'invalid clean tree')
 out={}
 for dirpath,dirs,files in os.walk(root,followlinks=False):
  for n in dirs:need(not (P(dirpath)/n).is_symlink(),'linked clean directory')
  for n in files:
   p=P(dirpath)/n;need(p.is_file() and not p.is_symlink(),'nonregular clean member');name=p.relative_to(root).as_posix();need(safe_name(name),'unsafe reconstructed name');out[name]=sha(p.read_bytes())
 return out
def verify_package(handoff,archive,out):
 need(not out.exists(),'choose fresh proof output')
 out.mkdir(parents=True)
 v=trusted(handoff,'verify')
 base=read_json((handoff/'base.json').read_bytes());source=members(handoff/'source.zip');original={n:sha(b) for n,b in source.items()}
 need(original==base['files'],'independent source mismatch')
 e=members(archive);m=read_json(e.pop('manifest.json'))
 need(m['base']==base['commit'] and m['before']==digest(original),'independent base identity mismatch')
 need({n:sha(b) for n,b in e.items()}==m['hashes'],'independent member mismatch')
 review=trusted(handoff,'review',archive,out/'review')
 clean=out/'review/candidate'
 expected=dict(original);seen=set()
 for row in m['files']:
  n=row['path'];need(safe_name(n) and n not in seen and row['before']==original.get(n),'independent diff before mismatch')
  seen.add(n)
  if row['after'] is None:need(n in expected,'bad deletion');del expected[n]
  else:
   b=e['changes/'+n];need(sha(b)==row['after'],'independent diff after mismatch');expected[n]=row['after']
 need(expected!=original and digest(expected)==m['after'],'independent final tree mismatch')
 actual=tree_files(clean);need(actual==expected,'reconstructed path/hash mismatch')
 t=trusted(handoff,'tree',clean);need(t['stdout'].strip()==m['after'],'trusted final tree disagreement')
 # Explicit reverse restoration, only changed paths from manifest. Original
 # source bytes are supplied by the trusted handout, not guessed from candidate.
 rev=out/'reverse';shutil.copytree(clean,rev)
 for row in reversed(m['files']):
  n=row['path'];dest=rev/n
  if row['before'] is None:need(dest.is_file(),'new file missing on reverse');dest.unlink()
  else:
   dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(source[n])
 restored=tree_files(rev);need(restored==original,'reverse restoration mismatch')
 rt=trusted(handoff,'tree',rev);need(rt['stdout'].strip()==m['before'],'trusted reverse tree disagreement')
 rebuilt=out/'original';rebuild=trusted(handoff,'init',rebuilt)
 need(tree_files(rebuilt)==original,'clean original reconstruction mismatch')
 return {'version':1,'mode':'native stdlib independent reconstruction and original trusted xxl verify/review/tree/init','archiveSha256':sha(archive.read_bytes()),'originalToolSha256':sha((handoff/'tools/xxl.py').read_bytes()),'baseCommit':base['commit'],'originalCount':len(original),'candidateCount':len(actual),'changedCount':len(seen),'baseDigest':m['before'],'finalDigest':m['after'],'reconstructedExact':True,'reverseExact':True,'originalRebuildExact':True,'fileDiffExact':True,'commands':{k:{f:x[f] for f in ('exit','stdoutSha256','stderrSha256')} for k,x in [('verify',v),('review',review),('tree',t),('reverseTree',rt),('init',rebuild)]}}
def lines(b):return [read_json(x) for x in b.splitlines() if x.strip()]
def jsonl(x):return b''.join(canon(v)+b'\n' for v in x)
def tamper_controls(handoff,archive):
 # Starting archive must be valid under original trusted intake before mutation.
 trusted(handoff,'review',archive)
 base=members(archive);tests=[]
 def control(id,mut,rebuild_hash=True):
  e=dict(base);m=read_json(e.pop('manifest.json'));mut(e,m)
  if rebuild_hash:m['hashes']={n:sha(b) for n,b in e.items()}
  e['manifest.json']=canon(m)
  with tempfile.TemporaryDirectory(prefix='xxl-intake-control-') as td:
   p=P(td)/'mutated.zip'
   with zipfile.ZipFile(p,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
    for n,b in sorted(e.items()):z.writestr(n,b)
   q=subprocess.run([sys.executable,'-I','-B',str(handoff/'tools/xxl.py'),'review',str(p)],cwd=handoff,capture_output=True,timeout=120)
   tests.append({'id':id,'state':'pass' if q.returncode!=0 else 'fail','exit':q.returncode,'archiveSha256':sha(p.read_bytes()),'outcomeSha256':sha(q.stdout+q.stderr)})
 control('TAMPER-member',lambda e,m:e.__setitem__('REVIEW.md',e['REVIEW.md']+b'\nx'),False)
 control('TAMPER-path',lambda e,m:e.__setitem__('../unsafe.txt',b'x'))
 control('TAMPER-casefold',lambda e,m:e.__setitem__('review.md',b'x'))
 def drop_task(e,m):
  t=lines(e['tasks.jsonl']);e['tasks.jsonl']=jsonl(t[:-1])
 control('TAMPER-missing-task',drop_task)
 def stale_batch(e,m):
  b=lines(e['batches.jsonl']);need(bool(b),'no batches for tamper');b[0]['tree']='0'*64;e['batches.jsonl']=jsonl(b)
 control('TAMPER-stale-batch',stale_batch)
 def reuse(e,m):
  t=lines(e['tasks.jsonl']);p=[x for x in t if x['state']=='pass'];need(len(p)>=2,'need two passing tasks for tamper')
  p[1]['batch']=p[0]['batch'];p[1]['test']=p[0]['test'];e['tasks.jsonl']=jsonl(t)
 control('TAMPER-reused-proof',reuse)
 def false_green(e,m):
  b=lines(e['batches.jsonl']);v=b[0];k=next(iter(v['tests']));v['exit']=0;v['tests'][k]='fail';e['batches.jsonl']=jsonl(b)
 control('TAMPER-false-green',false_green)
 def drop_gate(e,m):
  g=lines(e['gates.jsonl']);e['gates.jsonl']=jsonl([x for x in g if x['id']!='strict'])
 control('TAMPER-missing-strict-gate',drop_gate)
 def denominator(e,m):
  a=lines(e['metrics.jsonl']);v=next((x for x in a if 'tp' in x),None)
  if v is None:a[0]['tp']=1
  else:v['eligible']+=1
  e['metrics.jsonl']=jsonl(a)
 control('TAMPER-metric-denominator',denominator)
 control('TAMPER-base',lambda e,m:m.__setitem__('before','0'*64))
 control('TAMPER-after',lambda e,m:m.__setitem__('after','0'*64))
 def before(e,m):m['files'][0]['before']='0'*64
 control('TAMPER-diff-before',before)
 control('TAMPER-unexpected-member',lambda e,m:e.__setitem__('unapproved.txt',b'x'))
 return {'version':1,'mode':'original trusted review against individually tampered archive copies','positiveIntake':True,'tests':tests,'counts':{'pass':sum(t['state']=='pass' for t in tests),'fail':sum(t['state']=='fail' for t in tests)}}
def main():
 p=argparse.ArgumentParser();p.add_argument('--handoff',required=True,type=P);p.add_argument('--archive',required=True,type=P);p.add_argument('--out',required=True,type=P);p.add_argument('--tamper',action='store_true');a=p.parse_args()
 h=a.handoff.resolve();archive=a.archive.resolve();out=a.out.resolve();r=verify_package(h,archive,out)
 if a.tamper:r['tamper']=tamper_controls(h,archive)
 receipt=out/'proof.json';receipt.write_bytes(canon(r)+b'\n');print(json.dumps({'sha256':sha(receipt.read_bytes()),'original':r['originalCount'],'candidate':r['candidateCount'],'changed':r['changedCount'],'reverseExact':r['reverseExact'],'tamper':r.get('tamper',{}).get('counts')},sort_keys=True))
 return 1 if r.get('tamper',{}).get('counts',{}).get('fail') else 0
if __name__=='__main__':sys.exit(main())

import argparse,difflib,hashlib,json,subprocess,shutil
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--base',required=True,type=Path);p.add_argument('--work',required=True,type=Path);p.add_argument('--patch',required=True,type=Path);p.add_argument('--meta',required=True,type=Path);p.add_argument('--verify',required=True,type=Path);a=p.parse_args()
base,work,verify=a.base.resolve(),a.work.resolve(),a.verify.resolve()
for r in [base,work]:assert r.is_dir()
assert not verify.exists()
ignore={'node_modules','__pycache__','.git','.next','evaluation','holdout'}
def sources(root):return {str(p.relative_to(root)):p for p in root.rglob('*') if p.is_file() and not (set(p.relative_to(root).parts)&ignore)}
old,new=sources(base),sources(work);assert old.keys()<=new.keys();sha=lambda data:hashlib.sha256(data).hexdigest()
def lines(data):return [x+'\n' for x in data.decode().split('\n')[:-1]]
def digest(files):return sha(json.dumps([[p,sha(f.read_bytes())] for p,f in sorted(files.items())],separators=(',',':')).encode())
delta=[];manifest=[]
for p in sorted(new):
 before=old[p].read_bytes() if p in old else b'';after=new[p].read_bytes()
 if before==after:continue
 assert after.endswith(b'\n') and (not before or before.endswith(b'\n')),p
 assert not any(s in p for s in ('holdout','tls-inventory','migrate-staging','experimental','recipe')),p
 delta.append('diff --git a/'+p+' b/'+p+'\n')
 if p not in old:delta.append('new file mode 100644\n')
 delta.extend(difflib.unified_diff(lines(before),lines(after),fromfile='a/'+p if p in old else '/dev/null',tofile='b/'+p,n=3))
 manifest.append({'path':p,'beforeSha256':sha(before) if p in old else None,'afterSha256':sha(after)})
a.patch.parent.mkdir(exist_ok=True,parents=True);a.patch.write_text(''.join(delta));verify.mkdir(mode=0o700)
for name,src in old.items():q=verify/name;q.parent.mkdir(exist_ok=True,parents=True);shutil.copyfile(src,q)
for flag in (['--check'],[]):subprocess.run(['git','apply','--whitespace=error',*flag,str(a.patch.resolve())],cwd=verify,check=True)
second=sources(verify);assert new.keys()==second.keys();assert digest(new)==digest(second)
meta={'deltaSha256':sha(a.patch.read_bytes()),'files':manifest,'startTreeSha256':digest(old),'endTreeSha256':digest(new),'strictWhitespace':True,'wholeTreeFilesCompared':len(new)};a.meta.write_text(json.dumps(meta,indent=2)+'\n');print(json.dumps({k:v for k,v in meta.items() if k!='files'}),len(manifest))

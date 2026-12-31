"""Independent actual CLI parity on deterministic selected synthetic controls."""
import sys,pathlib,json,hashlib,tempfile,subprocess,collections
root=pathlib.Path(sys.argv[1]).resolve(); fixture=pathlib.Path(sys.argv[2]); seal=pathlib.Path(sys.argv[3]); out=pathlib.Path(sys.argv[4])
s=fixture.read_bytes(); assert hashlib.sha256(s).hexdigest()==json.loads(seal.read_bytes())['sha256']
cases=json.loads(s);selected=[]
# Each role/language cell uses one exact positive and one invalidation. Select fixed synthetic IDs, never based on candidate.
for track in range(21,37,2):
  selected.extend([f'{track:02}-01',f'{track:02}-06'])
cases=[x for x in cases if x['id'] in selected];assert len(cases)==16
def sha(x):return hashlib.sha256(x).hexdigest()
rows=[]
with tempfile.TemporaryDirectory(prefix='phase9-cli-challenge-') as td:
 for c in cases:
  stage=pathlib.Path(td)/c['id'];stage.mkdir()
  for name,source in c['files'].items():
   p=stage/name;p.parent.mkdir(parents=True,exist_ok=True);b=source.encode();assert sha(b)==c['hashes'][name];p.write_bytes(b)
  for mode in ['project','isolated']:
   names=list(c['files']) if mode=='project' else [c['target']]
   p=subprocess.run(['node','scripts/recovery-inventory.mjs','--root',str(stage),'--mode',mode,*sum((['--file',n] for n in names),[])],cwd=root,timeout=60,capture_output=True)
   accepted=p.returncode in (0,2) and not p.stderr
   try:r=json.loads(p.stdout);f=next(f for f in r['files'] if f['path']==c['target'])
   except (ValueError,KeyError,StopIteration):accepted=False;f={}
   facts=f.get('facts',[])
   exact=lambda label:sum(all(x.get(k)==v for k,v in label.items()) for x in facts)
   rows.append(dict(id=c['id'],mode=mode,exit=p.returncode,accepted=accepted,stdoutSha256=sha(p.stdout),stderrSha256=sha(p.stderr),status=f.get('status'),exact=exact(c['expected']),sentinel=exact(c['sentinel']),wrong=sum(x.get('start')==c['expected']['start'] and x.get('origin')=='call' for x in facts) if c['state']!='positive' else 0))
out.write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in rows))
good=lambda x:x['accepted'] and x['sentinel']==1 and x['wrong']==0
print(json.dumps({'commands':len(rows),'accepted':sum(x['accepted'] for x in rows),'passes':sum(good(x) for x in rows),'exit':dict(collections.Counter(x['exit'] for x in rows))}))
sys.exit(0 if all(good(x) for x in rows) else 1)

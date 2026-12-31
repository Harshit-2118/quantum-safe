"""Additional harmless receipt-link tamper rejection, using original kit verifier only."""
import hashlib,json,pathlib,subprocess,sys,tempfile,zipfile
P=pathlib.Path
kit,archive=map(lambda p:P(p).resolve(),sys.argv[1:3])
def sha(b):return hashlib.sha256(b).hexdigest()
def enc(o):return json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def rows(b):return [json.loads(l) for l in b.splitlines() if l.strip()]
def write_rows(rs):return b'\n'.join(enc(r) for r in rs)+b'\n'
with zipfile.ZipFile(archive) as z: members={n:z.read(n) for n in z.namelist()}
original=sha(archive.read_bytes())
def mutate_case(blob,kind):
    tasks=rows(blob['tasks.jsonl']);batches=rows(blob['batches.jsonl'])
    first=next(r for r in tasks if r['state']=='pass')
    batch=next(r for r in batches if r['id']==first['batch'])
    if kind=='dangling-batch':first['batch']='absent-proof-batch'
    elif kind=='dangling-test':first['test']='absent-proof-test'
    elif kind=='incorrect-suite-hash':batch['suiteSha256']='0'*64
    elif kind=='nonzero-pass-batch':batch['exit']=1
    elif kind=='duplicate-pass-proof':
        second=next(r for r in tasks if r['state']=='pass' and r['id']!=first['id']);second['batch']=first['batch'];second['test']=first['test']
    elif kind=='false-green':
        batch['tests'][first['test']]='fail'
    else:raise AssertionError(kind)
    blob['tasks.jsonl']=write_rows(tasks);blob['batches.jsonl']=write_rows(batches)
    manifest=json.loads(blob['manifest.json']);manifest['hashes']={k:sha(v) for k,v in blob.items() if k!='manifest.json'};blob['manifest.json']=enc(manifest)
checks={}
with tempfile.TemporaryDirectory(prefix='p9-proof-tamper-') as td:
    root=P(td)
    for kind,reason in [('dangling-batch','absent-proof-batch'),('dangling-test','missing case'),('incorrect-suite-hash','bad suite'),('nonzero-pass-batch','missing or reused proof'),('duplicate-pass-proof','missing or reused proof'),('false-green','false green batch')]:
        b=members.copy();mutate_case(b,kind);path=root/(kind+'.zip');dest=root/(kind+'-candidate')
        with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for k,v in sorted(b.items()):z.writestr(k,v)
        r=subprocess.run([sys.executable,'-I','-B',str(kit/'tools/accuracy.py'),'review',str(path),str(dest)],capture_output=True,text=True,timeout=90)
        ok=r.returncode!=0 and not dest.exists() and reason in r.stderr
        checks[kind]={'exit':r.returncode,'rejectedBeforeOutput':not dest.exists(),'expectedBoundary':reason,'pass':ok}
assert sha(archive.read_bytes())==original
print(json.dumps({'checks':checks,'archiveUnchanged':True},sort_keys=True));sys.exit(0 if all(r['pass'] for r in checks.values()) else 1)

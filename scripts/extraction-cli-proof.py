"""Reconstruct all credited project-mode native gains and six prior raw facts
through the ordinary public source inventory CLI on approved files only."""
import argparse, collections as C, hashlib, json, pathlib as P, subprocess,sys, time
K=('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier')
def read(p):return [json.loads(x) for x in p.read_text().splitlines() if x]
def enc(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False)
def sha(x):return hashlib.sha256(x).hexdigest()
def key(x):return tuple(x.get(k) for k in K)
def clean(x):return {k:x.get(k) for k in ('id',*K,'origin','uncertainty')}
def main():
  p=argparse.ArgumentParser(description=__doc__)
  for n in ('handoff','base','candidate','evidence'):p.add_argument('--'+n,required=True,type=P.Path)
  a=p.parse_args();h,b,c,e=[getattr(a,n).resolve() for n in ('handoff','base','candidate','evidence')]
  files=json.loads((h/'expansion.json').read_bytes());by={r['id']:r for r in files}
  groups=C.defaultdict(list)
  for r in files:
    path=P.PurePosixPath(r['path']);assert path.parts[0]=='expansion' and '..' not in path.parts and not path.is_absolute()
    binary=(h/r['path']).read_bytes();assert sha(binary)==r['sha256']
    groups[path.parts[1]].append(r)
  gains=[r for r in read(e/'detail-extraction-gain-witness.jsonl') if r['mode']=='project' and r['nativeId']]
  prior=[r for r in read(e/'detail-extraction-prior-preservation.jsonl') if r['mode']=='project']
  # One actual uncredited native gain per split/language demonstrates product
  # behavior even when frozen scorer taxonomy cannot award a strict match.
  reps={}
  for r in read(e/'detail-extraction-raw-gain-diagnostics.jsonl'):
    if r['mode']=='project' and not r['assignedLabels'] and r['semanticChange']=='new-operation-site':
      reps.setdefault((r['split'],r['language']),r)
  uncredited=[dict(id=r['nativeFact']['id'],file=r['file'],language=r['language'],split=r['split'],gain='new-native-operation',newFact=r['nativeFact'],disposition=r['strictDisposition']) for r in reps.values()]
  neededGroups={P.PurePosixPath(by[r['file']]['path']).parts[1] for r in gains+prior+uncredited}
  cli={};cmd_receipts=[]
  for group in sorted(neededGroups):
    rs=sorted(groups[group],key=lambda f:f['id']);root=h/'expansion'/group
    opts=['--root',str(root),'--mode','project','--precision','--python',sys.executable]
    for f in rs:opts+=['--file','/'.join(P.PurePosixPath(f['path']).parts[2:])]
    for phase,tree in [('base',b),('final',c)]:
      cmd=['node',str(tree/'scripts/recovery-inventory.mjs'),*opts]
      start=time.monotonic();r=subprocess.run(cmd,capture_output=True,timeout=150)
      assert r.returncode in (0,2),f'CLI process failed ({phase})'
      data=json.loads(r.stdout);assert data['scope']=='local-source-precision' and len(data['files'])==len(rs)
      idx={v['id']:v for v in data['files']};assert len(idx)==len(rs)
      for n,f in enumerate(rs,1):
        x=idx['file-'+str(n)];assert x['sha256']==f['sha256'];cli[phase,f['id']]=x
      cmd_receipts.append(dict(group=group,phase=phase,exit=r.returncode,sha256=sha(r.stdout),stderrSha256=sha(r.stderr),elapsedMs=round((time.monotonic()-start)*1000,2),files=len(rs),facts=sum(len(x['facts']) for x in data['files'])))
  proofs=[]
  for g in gains+uncredited:
    bf=cli['base',g['file']];ff=cli['final',g['file']];target=g['newFact']
    final=[x for x in ff['facts'] if key(x)==key(target)];base=[x for x in bf['facts'] if key(x)==key(target)]
    sameSiteBase=[x for x in bf['facts'] if key(x)[:4]==key(target)[:4]]
    proofs.append(dict(kind='new-uncredited-native-site' if 'disposition' in g else 'new-scored-site',strictDisposition=g.get('disposition','matched'),id=g['id'],file=g['file'],language=g['language'],split=g['split'],sourceSha256=by[g['file']]['sha256'],gain=g['gain'],baseStatus=bf['status'],finalStatus=ff['status'],baseExact=[clean(x) for x in base],baseSameSite=[clean(x) for x in sameSiteBase],finalExact=[clean(x) for x in final],witnessPassed=len(final)==1 and (not base if g['gain'] in ('new-native-operation','changed-native-semantics','native-coordinate-or-role-correction','native-coordinate-or-lifecycle-disagreement') else len(base)==1)))
  for g in prior:
    bf=cli['base',g['file']];ff=cli['final',g['file']];tar=g['base']
    base=[x for x in bf['facts'] if key(x)==key(tar)];final=[x for x in ff['facts'] if key(x)==key(tar)]
    proofs.append(dict(kind='historical-six-raw-preservation',id=g['id'],file=g['file'],sourceSha256=by[g['file']]['sha256'],baseStatus=bf['status'],finalStatus=ff['status'],baseExact=[clean(x) for x in base],finalExact=[clean(x) for x in final],witnessPassed=len(base)==len(final)==1 and base[0]==final[0]))
  for name,data in [('cli-witness',proofs),('cli-runs',cmd_receipts)]:
    (e/f'detail-extraction-{name}.jsonl').write_text(''.join(enc(r)+'\n' for r in data))
  print(enc(dict(gainWitnesses=len(gains),uncreditedWitnesses=len(uncredited),priorWitnesses=len(prior),passed=sum(r['witnessPassed'] for r in proofs),failed=[r['id'] for r in proofs if not r['witnessPassed']],cliRuns=len(cmd_receipts))))
  if not all(r['witnessPassed'] for r in proofs):sys.exit(1)
if __name__=='__main__':main()

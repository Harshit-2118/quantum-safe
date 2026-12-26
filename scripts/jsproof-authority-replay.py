"""Independent actual ordinary CLI replay of optional v3 authority and v2 precision.

Use only the six explicitly admitted groups and original source hashes. A
bindingProof is descriptive observed evidence, not a replacement evidence tier.
The four public bound reference examples are diagnostic only; no projections,
labels, predictions or matching statuses are written by this program.
"""
import argparse,collections as C,hashlib,json,pathlib,re,subprocess,sys,time
P=pathlib.Path
MATCH=('provider','family','operation','evidenceTier')
SAME=('start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin')
PUBLIC=('V3-R11-0120','V3-R11-0121','V3-R11-0122','V3-R12-0127')
def sha(v):return hashlib.sha256(v).hexdigest()
def enc(v):return json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False)
def read(p):return [json.loads(l) for l in p.read_text().splitlines() if l]
def key(f):return tuple(f.get(k) for k in SAME)
def clean(f):return {k:f.get(k) for k in ('id',*SAME)}
def unique(rs,k):
 d={r[k]:r for r in rs};assert len(d)==len(rs),'duplicate receipt identity';return d
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('handoff','candidate','evidence','base-replay','final-replay'):p.add_argument('--'+n,type=P,required=True)
 a=p.parse_args();h,c,e,b,z=[getattr(a,k).resolve() for k in ('handoff','candidate','evidence','base_replay','final_replay')]
 files=json.loads((h/'expansion.json').read_bytes());assert len(files)==31;by=unique(files,'id');groups=C.defaultdict(list);sourceById={}
 for f in files:
  path=P(f['path']);assert path.parts[0]=='expansion' and len(path.parts)>=3 and not path.is_absolute() and '..' not in path.parts
  walk=h
  for part in path.parts:
   walk=walk/part;assert not walk.is_symlink()
  assert walk.resolve()==walk and sha(walk.read_bytes())==f['sha256']
  sourceById[f['id']]=walk.read_bytes().decode('utf8')
  groups[path.parts[1]].append(f)
 assert len(groups)==6
 labels=unique(read(h/'history/detail-v3-labels.jsonl'),'id')
 assert all(labels[k]['evidenceTier']=='bound-static' and labels[k]['provider']=='node:crypto' for k in PUBLIC)
 groupReceipts=[];publicRows=[];rawProofRows=[];tests={};qualCounts=C.Counter();factTotals=C.Counter()
 for mode in ('project','isolated'):
  rawBase=unique(read(b/f'raw-base-{mode}.jsonl'),'file')
  rawFinal=unique(read(z/f'raw-final-{mode}.jsonl'),'file')
  projected=unique([r for split in ('repair','replication') for r in json.loads((z/f'final-{split}-{mode}.json').read_bytes())['predictions']],'id')
  for g,rs in sorted(groups.items()):
   rs=sorted(rs,key=lambda x:x['id']);root=h/'expansion'/g;opts=['--root',str(root),'--mode',mode,'--python',sys.executable]
   for r in rs:opts+=['--file','/'.join(P(r['path']).parts[2:])]
   docs={};runs={}
   for view,flag in [('precision','--precision'),('authority','--authority')]:
    started=time.monotonic();r=subprocess.run(['node',str(c/'scripts/recovery-inventory.mjs'),*opts,flag],capture_output=True,timeout=150)
    assert r.returncode in (0,2),(g,mode,view,r.returncode)
    d=json.loads(r.stdout);assert len(d['files'])==len(rs) and d['version']==(2 if view=='precision' else 3),(g,mode,view)
    docs[view]=d;runs[view]=dict(exit=r.returncode,stdoutSha256=sha(r.stdout),stderrSha256=sha(r.stderr),elapsedMs=round((time.monotonic()-started)*1000,2))
   assert runs['precision']['exit']==runs['authority']['exit'],('coverage exit differs',g,mode)
   # v3 wraps the exact v2 document and adds a separate proof relation.
   # A qualified proof never changes the precision fact or evidence tier.
   assert docs['authority']['precision']==docs['precision'],('nested v2 report changed',g,mode)
   assert docs['authority']['authenticatedAuthority']=='not-established'
   prec=unique(docs['precision']['files'],'id');auth=unique(docs['authority']['files'],'id')
   groupFacts=0;quals=C.Counter()
   for i,r in enumerate(rs,1):
    file=r['id'];fid='file-'+str(i);u=prec[fid];v=auth[fid];src=sourceById[file]
    assert u['sha256']==v['sourceSha256']==r['sha256'] and v['enrollment']=='not-supplied'
    assert len(u['facts'])==len(v['facts'])
    af=unique(v['facts'],'id');pf=unique(u['facts'],'id')
    assert af.keys()==pf.keys()
    # Crosscheck v2 ordinary CLI semantic records against independently sealed
    # product replay; group-local IDs can differ, facts/coordinates must not.
    assert C.Counter(key(f) for f in u['facts'])==C.Counter(key(f) for f in rawFinal[file]['facts']),('sealed product vs CLI mismatch',file,mode)
    for id,f in pf.items():
     bp=af[id].get('proof')
     assert isinstance(bp,dict),('missing proof object',file,mode)
     assert f['evidenceTier']=='source-only',('unsupported promotion',file,id)
     qual=bp.get('qualification')
     assert qual in ('public-lexical','public-const-receiver','unresolved'),('unknown proof qualification',file,id,qual)
     assert bp.get('authenticatedAuthority')=='not-established',('unexpected authority promotion',file,id)
     # Validate proof source intervals against approved source bytes independently
     # of scanner coordinates. Never copy the lexical source excerpt.
     if qual!='unresolved':
      assert f['provider']=='node:crypto' and bp['canonicalModuleSpecifier']=='node:crypto'
      d=bp['definition'];assert 0<=d['start']<d['end']<=len(src)
      origin=src[d['start']:d['end']]
      assert re.search(r"(?:'|\")(?:node:)?crypto(?:'|\")",origin),('public module literal missing from proof interval',file,id)
      assert isinstance(bp['lexicalBinding'],str) and bp['lexicalBinding'] in origin,('binding missing from proof definition interval',file,id)
      if qual=='public-const-receiver':
       assert bp.get('receiver') is not None
       rd=bp['receiver']['definition'];assert 0<=rd['start']<rd['end']<=f['start']
       assert any(f0['start']==rd['start'] and f0['end']==rd['end'] and f0['provider']=='node:crypto' for f0 in pf.values()),('receiver constructor fact absent',file,id)
      else:assert bp.get('receiver') is None
     else:
      assert bp.get('definition') is None and bp.get('receiver') is None and bp.get('canonicalModuleSpecifier') is None
     quals[qual]+=1;qualCounts[mode,qual]+=1;groupFacts+=1
     rawProofRows.append(dict(mode=mode,group=g,file=file,sourceSha256=r['sha256'],fact=clean(f),bindingProof=bp))
    for label in [labels[x] for x in PUBLIC if labels[x]['file']==file]:
     base=[f for f in rawBase[file]['facts'] if (f['start'],f['end'])==(label['start'],label['end']) and f['provider']==label['provider']]
     candidate=[f for f in u['facts'] if (f['start'],f['end'])==(label['start'],label['end']) and f['provider']==label['provider']]
     assert len(base)==len(candidate)==1 and key(base[0])==key(candidate[0]),('public fact already present changed or ambiguous',file,label['id'])
     projectedCandidates=[p for p in projected.values() if p['file']==file and p['start']==label['start'] and p['end']==label['end'] and p.get('productId')==base[0]['id']]
     assert len(projectedCandidates)==1,('missing frozen projection',label['id'])
     row=projectedCandidates[0];diff=[k for k in MATCH if label[k]!=row[k]]
     assert diff==['evidenceTier'],('unexpected taxonomy mismatch',label['id'],diff)
     publicRows.append(dict(mode=mode,id=label['id'],file=file,sourceSha256=r['sha256'],baseRawFact=clean(base[0]),currentAuthorityFact=clean(candidate[0]),rawAlreadyPresent=True,bindingProof=af[candidate[0]['id']]['proof'],frozenPredictionId=row['id'],frozenProvider=row['provider'],frozenFamily=row['family'],frozenOperation=row['operation'],frozenTier=row['evidenceTier'],expectedTier=label['evidenceTier'],strictDifferences=diff,strictEligibleMatch=False,newExtractionCredit=False,strictProjectionCredit=False,interpretation='Optional observed static evidence, unchanged source-only tier. No authenticated provider ownership or runtime execution established.'))
   factTotals[mode]+=groupFacts
   groupReceipts.append(dict(group=g,mode=mode,files=len(rs),facts=groupFacts,qualifications=dict(quals),runs=runs,nestedPrecisionReportExact=True,admissionEqual=True,defaultSemanticsUnchanged=True))
   tests[g+':'+mode+':v2-authority-parity']='pass'
 assert len(publicRows)==8 and {r['id'] for r in publicRows}==set(PUBLIC)
 for name,data in [('authority-cli-parity',groupReceipts),('authority-public-examples',publicRows),('authority-native-proof',rawProofRows)]:
  (e/f'detail-jsproof-{name}.jsonl').write_text(''.join(enc(x)+'\n' for x in data))
 print(enc(dict(tests=tests,groupModePairs=len(groupReceipts),actualCliRuns=2*len(groupReceipts),factCounts=dict(factTotals),qualificationCounts=[dict(mode=m,qualification=q,count=n) for (m,q),n in sorted(qualCounts.items())],publicExamples=len(publicRows),strictCredits=0,allFourAlreadyPresentInBaseline=True)))
if __name__=='__main__':main()

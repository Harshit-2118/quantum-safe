"""Assemble measured task and batch files without altering outcomes.
All passed assertions must already have real zero-exit receipts. Use the
original kit to validate the assembled evidence and package the final tree.
"""
import argparse,collections as C,json,pathlib as P,runpy
p=argparse.ArgumentParser()
for k in ('kit','candidate','out','gates','metrics','documents'):p.add_argument(k,type=P.Path)
p.add_argument('--tasks',nargs='+',required=True,type=P.Path);p.add_argument('--batches',nargs='+',required=True,type=P.Path);p.add_argument('--detail',action='append',nargs=2,default=[],metavar=('NAME','SOURCE'));a=p.parse_args();a.out.mkdir()
K=runpy.run_path(str((a.kit/'tools/accuracy.py').resolve()));K['verify']();d=K['collect'](a.candidate);tree=K['digest'](d)
rows=lambda path:K['lines'](path.read_bytes());canon=K['canon'];
def write(name,values):
 p=a.out/name;assert not p.exists();p.write_bytes(b''.join(canon(x)+b'\n'for x in values))
T=[r for f in a.tasks for r in rows(f)];B=[r for f in a.batches for r in rows(f)];G=rows(a.gates);M=rows(a.metrics);assert len(T)==3470 and len({r['id']for r in T})==3470 and set(r['id']for r in T)==set(K['tasks'])
assert len(G)==31 and len({r['id']for r in G})==31
assert len({r['id']for r in B})==len(B) and all(r['tree']==tree for r in B+G+M)
state={r['id']:r['state']for r in T};statemap={'pass':'pass','fail':'fail','disputed':'partial','skip':'blocked'};g={r['id']:r['status']for r in G}
assert all(state[k]==statemap[g[t['subject']]]for k,t in K['tasks'].items()if k.startswith('72-'))
write('tasks.jsonl',sorted(T,key=lambda r:r['id']));write('batches.jsonl',sorted(B,key=lambda r:r['id']));write('gates.jsonl',sorted(G,key=lambda r:r['id']));write('metrics.jsonl',sorted(M,key=lambda r:r['area']))
for n in ('REVIEW.md','REPLAY.md','LIMITS.md'):(a.out/n).write_bytes((a.documents/n).read_bytes())
for name,f in a.detail:
 assert name.startswith('detail-')and name.endswith('.jsonl')and name.replace('-','').replace('.','').isalnum()
 write(name,rows(P.Path(f)))
e={n:K['local'](a.out/n)for n in K['required']}
for f in a.out.glob('detail-*.jsonl'):e[f.name]=K['local'](f)
K['inspect'](d,e,'prepack-independent-proof-validation')
print(json.dumps({'tree':tree,'rows':len(T),'states':dict(C.Counter(r['state']for r in T)),'batches':len(B),'gates':dict(C.Counter(r['status']for r in G)),'proofs':sum(r['state']=='pass'for r in T)},sort_keys=True))

"""Source-first graph integrity controls on the production Python and TypeScript readers.
Only synthetic metadata. IDs are defined before predictions; no target execution.
"""
import argparse,copy,json,runpy,subprocess,sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args();R=a.root.resolve()
M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'))
def f(i=1,line=1,**kw):
 return dict(ordinal=i,line=line,column=1,language='python',family='RSA',parameter=None,provider='python-cryptography',operation='key-generation',evidence='bound-call',reason=None)|kw
def key(i=1,line=1,role='private',origin='generated'):return dict(ordinal=i,line=line,column=1,role=role,origin=origin)
C=[dict(ordinal=i,language='python',status='parsed',reason=None) for i in (1,2)]
def graph(fs=None,cov=None):return M['build'](fs if fs is not None else [f(key=key()),f(2,key=key(2),configuration='source')],C if cov is None else cov)
def by(g,k):return [r for r in g['components'] if r['kind']==k]
def mutate(g,fn):g=copy.deepcopy(g);fn(g);return g
def reindex(g):
 rows=g['components'];rows.sort(key=lambda r:M['component_key'](r['kind'],{k:v for k,v in r.items() if k not in ('id','kind')}))
 ids={r['id']:f'c{i:05d}' for i,r in enumerate(rows,1)}
 for r in rows:r['id']=ids[r['id']]
 for e in g['relationships']:e['from']=ids[e['from']];e['to']=ids[e['to']]
 g['relationships'].sort(key=lambda e:(e['from'],e['type'],e['to']))
 return g
def added(g,a,r,b):
 g=copy.deepcopy(g);g['relationships'].append(dict(from_=a,type=r,to=b));g['relationships'][-1]['from']=g['relationships'][-1].pop('from_')
 g['relationships'].sort(key=lambda e:(e['from'],e['type'],e['to']))
 return g
def remove_edge(g,typ,fr=None):
 g=copy.deepcopy(g);g['relationships']=[e for e in g['relationships'] if not (e['type']==typ and (fr is None or e['from']==fr))];return g
def orphan(g,r):
 g=copy.deepcopy(g);g['components'].append(dict(id='unused',**r));return reindex(g)
def reject_cases():
 g=graph();src=by(g,'source')[0]['id'];op=by(g,'operation')[0]['id'];keys=by(g,'key');cfg=by(g,'configuration')[0]['id']
 yield '67-01','source and operation closure accepts complete generated graph',g,True
 yield '67-02','dangling edge is rejected',mutate(g,lambda x:x['relationships'][0].update(to='c99999')),False
 yield '67-03','detached source component fails even with valid operation closures',orphan(g,dict(kind='source',language='python',position=dict(ordinal=1,line=9,column=1))),False
 yield '67-04','same source site with distinct algorithm/role observations remains legal',graph([f(),f(operation='sign')]),True
 yield '67-05','duplicate component id is rejected',mutate(g,lambda x:x['components'][1].update(id=x['components'][0]['id'])),False
 yield '67-06','reordered nested source position still identifies an exact duplicate',orphan(g,dict(kind='source',language='python',position=dict(column=1,line=1,ordinal=1))),False
 yield '67-07','configuration associated with its exact admitted operation site',g,True
 yield '67-08','cross-site configured-by edge does not borrow unrelated service input',added(g,op,'configured-by',cfg),False
 yield '67-09','configuration from a different source line cannot masquerade as same-site binding',reindex(mutate(g,lambda x:by(x,'configuration')[0]['position'].update(line=8))),False
 lp=graph([f(library='python-cryptography'),f(2,provider='python-stdlib',family='SHA-256',operation='digest',library='python-stdlib')]);o=next(r for r in by(lp,'operation') if r['provider']=='python-cryptography');lib=next(r for r in by(lp,'library') if r['library']=='python-stdlib')
 yield '67-10','provider-library authority and algorithm edges agree in generated graph',lp,True
 yield '67-11','contradictory library provider cannot be attached to bound invocation',added(lp,o['id'],'uses-library',lib['id']),False
 yield '67-12','unknown source authority cannot produce a library-use relationship',added(graph([f(evidence='unknown',reason='unresolved-owner',library='python-cryptography')]),by(graph([f(evidence='unknown',reason='unresolved-owner',library='python-cryptography')]),'operation')[0]['id'],'uses-library',by(graph([f(evidence='unknown',reason='unresolved-owner',library='python-cryptography')]),'library')[0]['id']),False
 yield '67-13','source site owns exactly one invoke or record edge per operation',g,True
 yield '67-14','source and operation across file ordinals cannot be linked',added(g,by(g,'source')[1]['id'],'invokes',op),False
 yield '67-15','misleading extra source edge with incompatible evidence is rejected',added(g,src,'records',op),False
 yield '67-16','same public key description remains distinct across source sites',g,True
 yield '67-17','creation at another key site is an invalid output-handle relation',added(g,op,'creates',keys[1]['id']),False
 yield '67-18','detached generated key cannot survive missing creator/reference',remove_edge(g,'creates',op),False
 chain=added(g,keys[0]['id'],'supersedes',keys[1]['id'])
 yield '67-19','explicit imported acyclic key lineage remains valid',chain,True
 yield '67-20','reciprocal lineage cycle fails',added(chain,keys[1]['id'],'supersedes',keys[0]['id']),False
 yield '67-21','self-supersession cannot establish a lineage edge',added(g,keys[0]['id'],'supersedes',keys[0]['id']),False
 part=graph([f()],C[:1]+[dict(ordinal=2,language='python',status='unavailable',reason='missing-parser')])
 yield '67-22','partial graph retains unrelated source fact',part,True
 yield '67-23','complete status forged over unavailable input rejected',mutate(part,lambda x:x.update(status='complete')),False
 yield '67-24','key moved to unavailable file cannot be admitted',orphan(part,dict(kind='key',position=dict(ordinal=2,line=1,column=1),role='private',origin='generated')),False
 yield '67-25','version one native graph accepted',g,True
 yield '67-26','new unsupported graph version not read as v1',mutate(g,lambda x:x.update(version=2)),False
 yield '67-27','malformed nonfinite or unsupported typed field rejected',mutate(g,lambda x:x.update(humanReview='complete')),False
 # additional tests distinguish reader edge invariants from synthetic historical claims
 yield 'EXTRA-01','isolated algorithm not accepted as operation inventory',orphan(g,dict(kind='algorithm',family='ML-KEM',parameter='ML-KEM-768')),False
 yield 'EXTRA-02','detached provider rejected despite valid enums',orphan(g,dict(kind='provider',provider='webcrypto')),False
 both=orphan(g,dict(kind='configuration',position=dict(ordinal=2,line=1,column=1),source='framework'))
 op2=next(x['id'] for x in by(both,'operation') if x['position']['ordinal']==2);cfg2=next(x['id'] for x in by(both,'configuration') if x['source']=='framework')
 yield 'EXTRA-03','same-site operation can reference only one configuration declaration',added(both,op2,'configured-by',cfg2),False
cases=list(reject_cases())
# Restricted output may repeat position-redacted source sites, but cannot
# introduce duplicate global providers/algorithms or libraries.
def split_global(kind,edge_types):
 g=M['restrict'](graph([f(library='python-cryptography'),f(2,library='python-cryptography')]))
 existing=by(g,kind)[0];other=dict(existing,id='unused')
 # Restricted ordering need only keep consecutive IDs; reassign IDs
 # without re-sorting equal positional components.
 g['components'].append(other);other['id']=f'c{len(g["components"]):05d}'
 e=next(x for x in g['relationships'] if x['to']==existing['id'] and x['type'] in edge_types);e['to']=other['id']
 g['relationships'].sort(key=lambda e:(e['from'],e['type'],e['to']))
 return g
cases.extend([
 ('GLOB-01','otherwise equal restricted positional components retain opaque identity',M['restrict'](graph()),True),
 ('GLOB-02','restricted provider duplicated between operation edges is malformed',split_global('provider',('uses-provider',)),False),
 ('GLOB-03','restricted algorithm duplicated between operation edges is malformed',split_global('algorithm',('uses-algorithm',)),False),
 ('GLOB-04','restricted library duplicated between operation edges is malformed',split_global('library',('uses-library',)),False)
])
# Cases with repeated accepted graph envelopes are regression checks only; credited IDs
# need independent observations. Assert their intended graph properties outside readers.
checks={
 '67-01':lambda g:len([e for e in g['relationships'] if e['type']=='invokes'])==2,
 '67-04':lambda g:len(by(g,'operation'))==2 and len(by(g,'source'))==1,
 '67-07':lambda g:all(next(r for r in g['components'] if r['id']==e['from'])['position']==next(r for r in g['components'] if r['id']==e['to'])['position'] for e in g['relationships'] if e['type']=='configured-by'),
 '67-10':lambda g:len([e for e in g['relationships'] if e['type']=='uses-library'])==2 and len(by(g,'provider'))==2,
 '67-13':lambda g:all(sum(e['to']==r['id'] and e['type'] in ('invokes','records') for e in g['relationships'])==1 for r in by(g,'operation')),
 '67-16':lambda g:len(by(g,'key'))==2 and by(g,'key')[0]['position']!=by(g,'key')[1]['position'],
 '67-19':lambda g:sum(e['type']=='supersedes' for e in g['relationships'])==1,
 '67-22':lambda g:len(by(g,'operation'))==1 and g['status']=='partial',
 '67-25':lambda g:M['read_cbom'](M['cbom'](g))['inventory']==g}
cmd=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').as_uri(),str(Path(__file__).with_suffix('.mjs')),str(R)]
r=subprocess.run(cmd,input=json.dumps([c[2] for c in cases]),text=True,capture_output=True,timeout=30)
if r.returncode:raise SystemExit(r.stderr[:300])
typed=json.loads(r.stdout)
out=[]
for (id,desc,g,expected),ts in zip(cases,typed):
 try:M['validate'](g);py=True
 except (ValueError,TypeError,KeyError):py=False
 passed=expected==py==ts and checks.get(id,lambda _:True)(g)
 out.append(dict(id=id,state='pass' if passed else 'fail',expected=desc,observed=f'Python accepted={py}; typed Ajv accepted={ts}; expected accepted={expected}'))
print(json.dumps({'rows':out,'counts':dict(pass_=sum(x['state']=='pass' for x in out),fail=sum(x['state']=='fail' for x in out))}))
sys.exit(any(x['state']=='fail' for x in out))

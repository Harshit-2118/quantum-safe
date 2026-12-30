#!/usr/bin/env python3
"""Independent high-risk twelve actual cold command replays; scoped subset only."""
import argparse,runpy,pathlib as P,json,collections
p=argparse.ArgumentParser()
for n in ('source','reference','outer','capture','output'):p.add_argument('--'+n,type=P.Path,required=True)
a=p.parse_args();m=runpy.run_path(str(a.source/'scripts/test-phase7-real-replay.py'));r=m['Replay'](a.source,a.reference,a.outer)
A,B,normal,scaled=r.validate_command_lanes(a.capture/'ordinary',a.capture/'scale')
manifest=r.manifest;by={x['id']:x for x in manifest};groups=collections.defaultdict(list)
for x in manifest:groups[x['repo']].append(x)
# Named selection frozen before final candidate replay. No omitted attribution
# is recovered: privacy-withheld project rows remain anonymous.
jobs=[(False,c,'isolated',by[i]['id'],[by[i]]) for c in ('default-scan','source-inventory') for i in ('R11','R12','R28')]
jobs += [(False,'source-inventory','project',k,groups[k]) for k in ('panva/jose','nodejs/node')]
jobs += [(True,'default-scan','project',k,groups[k]) for k in ('panva/jose','nodejs/node')]
jobs += [(False,'source-inventory','project','auth0/node-jsonwebtoken',groups['auth0/node-jsonwebtoken']), (False,'default-python-syntax','isolated','R28',[by['R28']])]
assert len(jobs)==12 and len({(s,c,mode,k) for s,c,mode,k,_ in jobs})==12
previous={(bool(x.get('scaleEnabled')),x['command'],x['mode'],x['group']):x for x in normal+scaled}
fields=('exit','failure','files','summary','sourceDigestBefore','sourceDigestAfter','runtime','argv','stderrBytes','stderrSha256')
manifest_sha=r.runner.sha(r.runner.canonical(manifest));out=[]
for i,(scale,cmd,mode,k,group) in enumerate(jobs,1):
 kw=dict(source_root=r.source,node=r.node,python=r.python,identity=r.identity,tree=r.tree,manifest_sha=manifest_sha,timeout=120)
 actual=r.scale['run_scaled'](r.reference,group,cmd,mode,**kw) if scale else r.runner.run_one(r.reference,group,cmd,mode,runtime_root=r.source,**kw)
 expected=previous[(scale,cmd,mode,k)];delta=[f for f in fields if actual[f]!=expected[f]]
 out.append({'id':f'cold-real-{i:02d}','tree':r.tree,'command':cmd,'mode':mode,'scale':scale,'exit':actual['exit'],'failure':actual['failure'],'equivalentValidatedProjection':not delta,'changedFields':delta})
assert r.digest()==r.tree
m['write_rows'](r.external(a.output),out)
print(json.dumps({'actualInvocations':len(out),'equal':sum(x['equivalentValidatedProjection'] for x in out),'tree':r.tree}))
raise SystemExit(int(any(not x['equivalentValidatedProjection'] for x in out)))

"""Development-only supplemental context probes; no original command credit.
The original validated manifest supplies every staged byte and repository relation.
"""
import argparse,collections,hashlib,json,runpy,sys,tempfile
from pathlib import Path
P=argparse.ArgumentParser()
for k in ('scanner','reference','outer','out'):P.add_argument(k,type=Path)
a=P.parse_args();root,ref,outer,out=[getattr(a,k).resolve()for k in ('scanner','reference','outer','out')]
assert not any(out.is_relative_to(x)for x in (root,ref,outer)) and not out.exists()
kit=runpy.run_path(str(outer/'tools/accuracy.py'));kit['verify']();tree=kit['digest'](kit['collect'](root))
sys.path.insert(0,str(root/'scripts'))
import parity_runner as runner,parity_provenance as provenance
M=provenance.validate_manifest(ref);D={r['id']:r for r in M};assert len(D)==31
with tempfile.TemporaryDirectory() as t:node,python,identity=runner.local_tools(root,root,Path(t))
pinned=runner.kit_identity(ref,root);assert all(identity[k]==pinned[k]for k in ('typescript','ajv'));identity.update(pinned)
manifest_sha=runner.sha(runner.canonical(M));rows=[]
# These are evidence controls, not scanner branches. Positive local siblings and
# a separately missing sibling are proved by the independent request census.
groups=[('jose-sign','R07',['R11','R10']),('jose-verify','R08',['R12','R11','R10']),('jwt-validation','R17',['R16']),('jwt-sign','R18',['R17','R16']),('jwt-decode','R19',['R15','R17','R16'])]
for name,target,other in groups:
    a0=D[target];deps=[D[x]for x in other];assert all((x['repo'],x['commit'])==(a0['repo'],a0['commit'])for x in deps)
    for cmd in ('default-scan','source-inventory'):
        obs=[]
        for label,files in [('preserved-path-minimal',[a0]),('verified-local-context',[a0,*deps])]:
            r=runner.run_one(ref,files,cmd,'project',source_root=root,runtime_root=root,node=node,python=python,identity=identity,manifest_sha=manifest_sha,tree=tree,timeout=120)
            target_row=next(f for f in r['files']if f['fileId']==target);assert target_row['sha256']==a0['sha256']
            obs.append(dict(variant=label,files=[f['fileId']for f in r['files']],stageDigest=r['sourceDigestBefore'],targetSha256=target_row['sha256'],exit=r['exit'],failure=r['failure'],targetStatus=target_row['status'],targetReasons=target_row['reasons'],targetSeen=target_row['seenBytes'],targetFacts=len(target_row['predictions']),targetFactDigest=runner.sha(runner.canonical(target_row['predictions'])),coverage=target_row['coverage'],reportedFiles=r['summary']['reportedFiles'],incomplete=r['summary']['incomplete']))
        rows.append(dict(id=name+':'+cmd,tree=tree,endpoint='supplemental-context-only',target=target,contextFiles=other,sourceCommit=a0['commit'],before=obs[0],after=obs[1],accepted=all(r['failure']is None and r['exit']in (0,2)for r in obs),scope='preserved source paths and byte-exact actual sibling inputs; no credit toward 185 original completions or new operations based on lexical context alone'))
assert kit['digest'](kit['collect'](root))==tree
out.write_bytes(b''.join(runner.canonical(r)+b'\n'for r in rows));print(json.dumps({'commandPairs':len(rows),'acceptedPairs':sum(x['accepted']for x in rows),'beforeExit0':sum(x['before']['exit']==0 for x in rows),'afterExit0':sum(x['after']['exit']==0 for x in rows)}))
raise SystemExit(int(not all(x['accepted']for x in rows)))

"""New outer-kit adapter: exact admitted development-only run, no historical execution."""
import json, sys, tempfile, runpy
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict,Counter
if len(sys.argv)!=5: raise SystemExit("usage: SCANNER REFERENCE OUTER NEW_OUTPUT")
root,h,outer,dest=map(lambda p:Path(p).resolve(),sys.argv[1:])
kit=runpy.run_path(str(outer/'tools/accuracy.py'))
kit['verify']()
digest=lambda:kit['digest'](kit['collect'](root))
tree=digest()
assert all(not dest.is_relative_to(p) for p in (root,h,outer))
dest.mkdir(mode=0o700)
sys.path.insert(0,str(root/'scripts'))
scale=runpy.run_path(str(root/'scripts/scale-real-replay.py'))
runner=scale['runner'];provenance=scale['provenance']
manifest=provenance.validate_manifest(h)
assert len(manifest)==31 and len({r['repo'] for r in manifest})==6
with tempfile.TemporaryDirectory(prefix="qs-scale-runtime-") as t:
    node,python,identity=runner.local_tools(root,root,Path(t))
parser=runner.kit_identity(h,root)
assert all(identity[k]==parser[k] for k in ('typescript','ajv'))
identity.update(parser)
manifest_sha=runner.sha(runner.canonical(manifest))
grouped=defaultdict(list)
for r in manifest:grouped[r['repo']].append(r)
jobs=[(cmd,'isolated',[r]) for cmd in scale['SCALE_COMMANDS'] for r in manifest]
jobs.extend((cmd,'project',v) for cmd in scale['SCALE_COMMANDS'] for _,v in sorted(grouped.items()))
def run(j):
    c,m,r=j
    return scale['run_scaled'](h,r,c,m,source_root=root,node=node,python=python,identity=identity,tree=tree,manifest_sha=manifest_sha,timeout=120)
with ThreadPoolExecutor(max_workers=2) as pool: rows=list(pool.map(run,jobs))
scale['validate_scaled'](rows,manifest,tree=tree,identity=identity)
scale['write_rows'](dest/'receipts.jsonl',rows)
(dest/'analysis.json').write_bytes(kit['canon'](scale['summarize_scale'](h,rows)))
assert digest()==tree
print(json.dumps({'tree':tree,'rows':len(rows),'exit':Counter(r['exit'] for r in rows),'failure':Counter(r['failure'] for r in rows)},sort_keys=True))
assert len(rows)==74 and all(r['failure'] is None for r in rows)

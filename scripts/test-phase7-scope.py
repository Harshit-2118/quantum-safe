"""Scope/ownership verifier against original handoff, test-only. Does not inspect any other repository."""
import argparse, hashlib, importlib.util, json, pathlib, sys
P=pathlib.Path
a=argparse.ArgumentParser();a.add_argument('handoff',type=P);a.add_argument('candidate',type=P);a.add_argument('--report',type=P);x=a.parse_args()
spec=importlib.util.spec_from_file_location('phase7_original_validator',x.handoff/'tools/accuracy.py')
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);m.verify()
orig=m.source();data=m.collect(x.candidate);diff=m.delta(data)
allowed={'src/lib/'+n for n in ('javascript-project-graph.ts','javascript-flow.ts','javascript-project.ts','recovery-javascript.mjs','javascript-aes-web.ts','advanced-jose.mjs','configproof-analyzer.mjs','recovery-authority.mjs','js-framework-inventory.mjs')}
modified={r['path'] for r in diff if r['before']};added={r['path'] for r in diff if not r['before']};removed={r['path'] for r in diff if not r['after']};rows=[]
def check(id,ok,observed):rows.append({'id':id,'state':'pass' if ok else 'fail','observed':observed})
def reject(path):
 try:m.safe_new(path)
 except ValueError:return True
 return False
check('only-owned-production',modified<=allowed and bool(modified),{'modified':sorted(modified),'allowedCount':len(allowed)})
check('new-test-doc-only',all(n.startswith(('scripts/','docs/','tests/xxl/')) for n in added),{'addedCount':len(added)})
check('no-removals',not removed,{'removed':len(removed)})
check('all-original-bytes-outside-owners',all(orig[n]==data.get(n) for n in orig if n not in allowed),{'unchanged':len(orig)-len(modified)})
check('immutable-schemas',all(orig[n]==data.get(n) for n in orig if n.startswith('schemas/')),{'schemas':sum(n.startswith('schemas/') for n in orig)})
check('frozen-syntax-and-cli',all(orig[n]==data[n] for n in ('src/lib/javascript-syntax.ts','scripts/cli.ts','src/lib/private-site-lookup.ts','src/lib/javascript-scale-project.ts','src/lib/source-context.ts','src/lib/javascript-tls.ts','src/lib/pq-node.ts')),{'files':7})
check('protected-existing-gates',all(orig[n]==data[n] for n in ('scripts/run-release-gates.py','scripts/run-unified-gates.py','scripts/run-depth-gates.py','scripts/configproof-gates.py','package.json','tsconfig.json')),{'files':6})
check('label-test-immutability',all(data[n]==b for n,b in orig.items() if n.startswith('tests/') or ('benchmark' in n and n.startswith('scripts/'))),{'files':sum(n.startswith('tests/') or ('benchmark' in n and n.startswith('scripts/')) for n in orig)})
check('unauthorized-mutations-rejected',all(reject(n) for n in ('scripts/cli.ts','src/lib/javascript-syntax.ts','src/lib/private-site-lookup.ts','src/lib/python-flow.py','schemas/inventory-1.13.schema.json','package.json')),{'cases':6})
rollback=dict(data)
for r in diff:
 n=r['path']
 if r['before'] is None:rollback.pop(n)
 else:rollback[n]=orig[n]
check('exact-rollback',rollback==orig and m.digest(rollback)==m.base['tree'],{'rollbackFiles':len(rollback),'digest':m.digest(rollback)})
check('exact-manifest-tree',m.digest(orig)==m.base['tree'],{'baselineFiles':len(orig),'digest':m.digest(orig)})
check('source-only-base-private',not any(n.startswith(('node_modules/','evaluation/')) for n in data),{'candidateFiles':len(data)})
out={'rows':rows,'tree':m.digest(data),'delta':diff,'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)}
if x.report:x.report.write_text(json.dumps(out,sort_keys=True,separators=(',',':'))+'\n')
print(json.dumps({k:out[k] for k in ('tree','pass','fail')}))
sys.exit(bool(out['fail']))

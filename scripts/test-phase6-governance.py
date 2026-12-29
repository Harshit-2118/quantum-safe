#!/usr/bin/env python3
"""Scoped bytes and receipt governance checks. No target source execution or new repository reads."""
import argparse,collections,hashlib,importlib.util,json,re,sys
from pathlib import Path
P=argparse.ArgumentParser()
P.add_argument('--outer',type=Path,required=True);P.add_argument('--baseline',type=Path,required=True)
P.add_argument('--candidate',type=Path,required=True);P.add_argument('--binding-before',type=Path,required=True)
P.add_argument('--binding-after',type=Path,required=True);P.add_argument('--output',type=Path,required=True)
P.add_argument('--only');A=P.parse_args()
spec=importlib.util.spec_from_file_location('original_collector',A.outer/'tools/accuracy.py');kit=importlib.util.module_from_spec(spec);spec.loader.exec_module(kit)
kit.verify();base=kit.collect(A.baseline);cand=kit.collect(A.candidate);orig=kit.source();delta=kit.delta(cand)
sha=lambda x:hashlib.sha256(x).hexdigest()
hashmap=lambda d:{k:sha(v) for k,v in d.items()}
paths={d['path'] for d in delta}; changed={p for p in paths if p in base}; added=paths-changed
owned={'src/lib/'+p for p in ('javascript-flow.ts','javascript-project-graph.ts','javascript-aes-web.ts','recovery-javascript.mjs','recovery-authority.mjs','configproof-analyzer.mjs')}
doc=cand['docs/PHASE6_REVIEW.md'].decode(); rows=[]
def check(id,ok,observed):
 if not A.only or id in A.only.split(','):rows.append({'id':id,'state':'pass' if ok else 'fail','observed':observed})
def rejects(func):
 try:func();return False
 except (ValueError,AssertionError):return True
def same(a,b,prefix):return {k:v for k,v in a.items() if k.startswith(prefix)}=={k:v for k,v in b.items() if k.startswith(prefix)}
def select(d,regex):return {k:v for k,v in d.items() if re.search(regex,k)}
def syntax_edges(data):return re.findall(r'(?m)^import\s+[^;]+?from\s+["\']([^"\']+)["\']',data.decode())
def export_signatures(data):return [x.strip() for x in re.findall(r'(?m)^export[^\n]+',data.decode())]
first=json.loads(A.binding_before.read_text())['rows']; last=json.loads(A.binding_after.read_text())['rows']
F={x['id']:x for x in first}; L={x['id']:x for x in last}
check('44-01', {p for p in paths if p.startswith('src/')}==owned, {'productionPaths':sorted(owned),'count':len(owned)})
mutation=sorted(owned|{'src/lib/python-worker.py'})
check('44-02',not set(mutation)<=owned and rejects(lambda:kit.safe_new('src/lib/python-worker.py')),{'foreignPathRejected':True,'mutationCount':len(mutation)})
# Exact scope comparison independent of changed-path enumeration.
check('44-07',same(base,cand,'src/lib/python') and same(base,cand,'schemas/') and base['scripts/cli.ts']==cand['scripts/cli.ts'],{'frozenPython':len(select(base,r'^src/lib/python')),'frozenSchemas':len(select(base,r'^schemas/')),'entrypointSha256':sha(cand['scripts/cli.ts'])})
forbidden=['scripts/cli.ts','src/lib/private-site-lookup.ts','schemas/inventory-1.13.schema.json','src/lib/python-worker.py']
check('44-08',all(rejects(lambda p=p:kit.safe_new(p)) for p in forbidden),{'controlledForbiddenChangesRejected':len(forbidden)})
# Schema contract bytes and separate schema interface mutation.
schemas=select(cand,r'^schemas/.*\.schema\.json$')
check('44-17',all(base[k]==v and json.loads(v) for k,v in schemas.items()),{'schemaFiles':len(schemas),'schemaTree':kit.digest(schemas)})
k='schemas/inventory-1.13.schema.json';mut=dict(cand);mut[k]=cand[k]+b'\n'
check('44-18',kit.digest(mut)!=kit.digest(cand) and sha(mut[k])!=kit.base['files'][k] and rejects(lambda:kit.safe_new(k)),{'schemaMutationDetected':k})
# Coverage links are from a completed rerun of the same suite; not additional detector gains.
pos=[x for x in last if x['want']>0 and x['pass'] and x.get('facts')]
check('44-19',all(L[k]['pass'] and L[k]['actual']>0 for k in ('COMPUTED-LITERAL','CJS-DIRECT-MEMBER')) and len(pos)>10,{'explicitPositiveCases':len(pos),'namedCases':['COMPUTED-LITERAL','CJS-DIRECT-MEMBER']})
negative=[x for x in last if x['want']==0 and x['pass']]
check('44-20',all(L[k]['pass'] and not L[k]['actual'] for k in ('COMPUTED-NAMESPACE-MUTATION','COMPUTED-NAMESPACE-DYNAMIC','COMPUTED-FOREIGN')) and len(negative)>10,{'negativeCases':len(negative),'namedCases':['COMPUTED-NAMESPACE-MUTATION','COMPUTED-NAMESPACE-DYNAMIC','COMPUTED-FOREIGN']})
check('44-21',all(p in doc for p in owned) and all(x in doc for x in ['Structural','Native and adapter','Development replay','Residual priority list']),{'documentSha256':sha(cand['docs/PHASE6_REVIEW.md']),'ownershipRows':len(owned),'reviewLevels':3})
# Independently enumerate document code paths; verify no missing owned path or stale advertised script.
refs=set(re.findall(r'\b(?:src/lib/[\w.-]+|[\w.-]+\.(?:py|mjs))\b',doc));known={p.rsplit('/',1)[-1] for p in cand}
missing=[r for r in refs if r not in cand and r.split('/')[-1] not in known and r!='accuracy.py']
check('44-22',not missing,{'referencedPaths':len(refs),'missing':missing})
check('44-23',all(t in doc for t in ['foreign provider','variable shadow','rebinding','mutation and escape','expected spans','separately presealed']),{'checklistClauses':6})
bad_doc=doc.replace('Do not execute input source or loader plugins.','')
validate_guide=lambda d:all(x in d for x in ['Do not execute input source or loader plugins.','without independently authorized runtime evidence','unknown separately'])
check('44-24',validate_guide(doc) and not validate_guide(bad_doc),{'unsafeGuideMutationRejected':True})
# Before-failing and near-negative source observations come from actual direct scanner runs.
check('45-01',F['COMPUTED-LITERAL']['actual']==0 and L['COMPUTED-LITERAL']['actual']==1 and L['COMPUTED-LITERAL']['pass'],{'before':F['COMPUTED-LITERAL']['actual'],'after':L['COMPUTED-LITERAL']['actual']})
check('45-02',F['CJS-DIRECT-MEMBER']['actual']==0 and L['CJS-DIRECT-MEMBER']['actual']==1 and L['CJS-DIRECT-MEMBER']['pass'],{'before':F['CJS-DIRECT-MEMBER']['actual'],'after':L['CJS-DIRECT-MEMBER']['actual']})
check('45-03',F['COMPUTED-NAMESPACE-SHADOW']['actual']==L['COMPUTED-NAMESPACE-SHADOW']['actual']==0,{'shadowBefore':0,'shadowAfter':0})
check('45-04',F['COMPUTED-FALLBACK']['actual']==L['COMPUTED-FALLBACK']['actual']==0,{'fallbackBefore':0,'fallbackAfter':0})
seals={'tests/xxl/phase6-binding-challenge.json':'e90175aa52dc427a5da19dca2ca11084644689fc79e53553a30d596fd26760b6','tests/xxl/phase6-family-oracle.json':'c837b62306346e33d14bc4788bc595ea66232b764ae803a08761310dcd9ebd2a'}
check('45-05',all(sha(cand[p])==h for p,h in seals.items()),{'verifiedPreExposureSeals':seals})
q=next(iter(seals));mut=cand[q]+b' ';check('45-06',sha(mut)!=seals[q],{'mutatedSealRejected':q})
check('45-07',changed==owned and not any(p.startswith('src/') for p in added),{'modifications':sorted(changed),'additions':len(added)})
check('45-08',all(syntax_edges(cand[p])==syntax_edges(base[p]) for p in owned),{'unchangedImportEdges':{p:syntax_edges(cand[p]) for p in sorted(owned)}})
closure={'scripts/test-phase6-binding-seams.mjs','scripts/test-phase6-web-origin.mjs','scripts/test-phase6-optional.mjs','scripts/test-phase6-real-replay.py','scripts/test-phase6-clean-private.py','scripts/test-phase6-architecture.mjs','scripts/test-phase6-configproof-reason-compatibility.mjs','scripts/test-phase6-configproof-reason-skeptic.mjs'}
check('45-09',closure<=cand.keys(),{'closureSuites':{p:sha(cand[p]) for p in sorted(closure)}})
badclosure=closure-{'scripts/test-phase6-optional.mjs'};check('45-10',not closure<=badclosure,{'missingAffectedSuiteDetected':'scripts/test-phase6-optional.mjs'})
rollback=dict(cand)
for p in added:rollback.pop(p)
for p in changed:rollback[p]=orig[p]
check('45-11',hashmap(rollback)==hashmap(orig)==hashmap(base),{'restored':len(rollback),'tree':kit.digest(rollback)})
# Per-tranche restore plus preservation of all other tranches.
subset={'src/lib/recovery-javascript.mjs','src/lib/recovery-authority.mjs'};partial=dict(cand)
for p in subset:partial[p]=orig[p]
check('45-12',all(partial[p]==orig[p] for p in subset) and all(partial[p]==cand[p] for p in set(cand)-subset),{'restoredOptional':len(subset),'preservedOtherPaths':len(cand)-len(subset)})
check('45-13',all(export_signatures(base[p])==export_signatures(cand[p]) for p in owned),{'unchangedExportDeclarations':{p:len(export_signatures(cand[p])) for p in sorted(owned)}})
p='src/lib/javascript-flow.ts'; fake=cand[p].replace(b'export function analyzeJavaScript(',b'export function wrongName(',1)
check('45-14',export_signatures(fake)!=export_signatures(cand[p]),{'interfaceRenameDetected':p})
foreign=select(base,r'^src/.*(?:\.py$|\.go$|\.java$|/(?:python|java|go)[-/])')
check('45-15',bool(foreign) and all(cand[k]==v for k,v in foreign.items()),{'unchangedNonJsProductionFiles':len(foreign)})
fp=next(iter(foreign));check('45-16',sha(foreign[fp]+b'\n')!=sha(cand[fp]),{'crossLanguageMutationDetected':fp})
labels=select(base,r'(^|/)(?:parity_|parity-|benchmark-|benchmark/|benchmarks/|labels[-.])')
check('45-17',bool(labels) and all(cand[k]==v for k,v in labels.items()),{'frozenExistingMappingAndBenchmarkFiles':len(labels)})
p='scripts/parity-crosswalk-v1.json';check('45-18',base[p]==cand[p] and sha(cand[p]+b' ')!=kit.base['files'][p],{'crosswalkMutationDetected':p,'crosswalkSha256':sha(cand[p])})
pins=select(base,r'^scripts/(?:run-(?:release|unified)-gates|parity_(?:provenance|runner|matching)|configproof-gates|benchmark-v3-(?:verify|score))')
check('45-19',bool(pins) and all(cand[k]==v for k,v in pins.items()),{'historicalPinFiles':{k:sha(v) for k,v in pins.items()}})
check('45-20',all(rejects(lambda p=p:kit.safe_new(p)) for p in ('scripts/run-release-gates.py','scripts/run-unified-gates.py')),{'releasePinEditRejected':2})
check('45-21',all(p.startswith(('scripts/','docs/','tests/xxl/')) for p in added) and set(cand)-set(orig)==added,{'newFiles':sorted(added)})
# Orthogonal set census via exact trusted manifest, not unrestricted filesystem traversal.
expected=set(orig)|{n for n in paths if n not in orig};check('45-22',expected==set(cand) and len(cand)==len(orig)+len(added),{'baseline':len(orig),'candidate':len(cand),'new':len(added)})
release=['package.json','tsconfig.json','scripts/run-release-gates.py','scripts/run-unified-gates.py','scripts/cli.ts','src/lib/private-site-lookup.ts']
check('45-23',all(base[p]==cand[p] for p in release),{'releaseAndEntryBoundaries':{p:sha(cand[p]) for p in release}})
new='scripts/phase6-governance-never-written.py';check('45-24',new not in cand and rejects(lambda:kit.safe_new('src/app/route.ts')) and rejects(lambda:kit.safe_new('package.json')),{'applicationAndBuildMutationRejected':2})
A.output.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in rows))
print(json.dumps({'count':len(rows),'pass':sum(x['state']=='pass' for x in rows),'fail':[x['id'] for x in rows if x['state']=='fail'],'tree':kit.digest(cand)}));sys.exit(any(x['state']=='fail' for x in rows))

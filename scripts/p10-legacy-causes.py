"""Compact first-decisive-layer ledger for actual incomplete legacy commands.
Graph and CLI diagnostic receipts are independent supplementary native evidence,
not new score endpoints. No original source or private geometry exported.
"""
import argparse,collections,json,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('details',type=Path);p.add_argument('output',type=Path)
p.add_argument('--side',choices=('before','after'),default='before');p.add_argument('--graph',type=Path);p.add_argument('--probes',type=Path)
a=p.parse_args()
def rows(path):return [json.loads(x)for x in path.read_bytes().splitlines()if x]
def can(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()
def digest(x):return hashlib.sha256(can(x)).hexdigest()
G={}
if a.graph:
 for r in json.loads(a.graph.read_bytes()):
  k=(r['lane'],r['mode'],tuple(sorted(r['ids'])))
  assert k not in G;G[k]=r
P={}
if a.probes:
 for path in sorted(a.probes.glob('*.json')):
  if not path.stat().st_size:continue
  r=json.loads(path.read_bytes())
  if r.get('failure')is None and r.get('diagnostic'):
   k=(r['lane'],r['command'],r['mode'],tuple(sorted(r['fileIds'])))
   P[k]=r
def classify(details,g,probe):
 reasons={v for f in details for v in f['reasons']};p=(probe or {}).get('diagnostic',[{}])[0];ls=set(p.get('limitations',[]));py=p.get('pythonProject')or{};pi=py.get('issueCounts')or{}
 if 'excluded-by-native-policy'in reasons:return ('admission-intentional-exclusion','unavailable-by-protected-cli-policy','Use a separately authorized intended source root; do not change CLI defaults, pretend excluded bytes read or count a staging change as scanner recovery.')
 if any(v.get('limitReached')for v in [f['coverage']for f in details]):return ('flow-or-resource-limit','unproven','Preserve actual limit; test bounded resolver on supported structure without raising budgets.')
 if any(f['coverage'].get('projectIncomplete')for f in details):
  issues=(g or{}).get('issues',[]);k={x['reason']for x in issues}
  if k=={'duplicate-export'}:return ('graph-duplicate-ambient-export','declaration-file-admitted','Group valid same-name ambient overload declarations without granting executable/provider authority; retain genuine duplicate implementations.')
  if {'outside-root-module','missing-local-module','missing-module','unsupported-cjs','unsupported-commonjs'}&k or k:return ('graph-missing-or-unsupported-runtime-dependency','missing/outside-root/unsupported loader; see actual graph issues','Only independently supplied exact supported local dependencies could resolve this; retain missing edges and unsupported loader refusal.')
  return ('graph-incomplete-unlocalized','not-established','Keep native graph incomplete until an independent exact dependency/authority proof exists.')
 if 'python-flow-incomplete'in ls:return ('python-control-flow-coverage-incomplete','not-applicable JS/TS edit scope','Protected Python analyzer; retain command failure for unsupported exits or binding joins.')
 if pi.get('relative-import-outside-root',0):return ('python-relative-import-outside-root','dependency-not-admitted-in-scope','Retain relative import refusal and exact source scope; do not fetch or edit Python analyzer.')
 if 'scale-scope-incomplete'in ls:return ('scale-native-scope-incomplete','not-established; actual scope partial','No cap widening or fabricated context; keep native scale incompleteness, Python scope outside edit.')
 if 'source-attribution-withheld'in reasons:return ('privacy-projection-withheld','not-adjudicable from public report','Retain attribution withholding. Do not reconstruct anonymous source associations or infer runtime context.')
 if 'privileged-binding-unverified'in reasons:return ('provider-authority-unverified','privileged/internal provider not established','Retain source-only abstention; no privileged runtime or caller authority may be invented.')
 if 'project-cross-file-authority-bounded'in reasons:return ('source-inventory-project-authority-bounded','source-only route; cross-file authority not established','Preserve source-only contract and independent project attribution limits; no completion through widening evidence.')
 if 'declaration-only-no-execution'in reasons:return ('declaration-not-executable','declaration-only admitted','Retain declaration distinction; no operation from ambient signature alone.')
 if any(f['parserStatus']not in ('parsed','partial')for f in details):return ('parse-or-admission-unavailable','not-established','Preserve parser/admission refusal; inspect actual status instead of marking complete.')
 if 'metadata-only-report'in reasons:return ('privacy-metadata-only','source identity withheld','Do not map anonymous metadata to exact calls; no invented attribution.')
 return ('command-shared-incompleteness','not-established','Retain actual incomplete report; targeted product diagnostic required before promoting any cause.')
out=[]
for r in rows(a.details):
 exit=r[a.side+'Exit']
 if exit!=2:continue
 fs=[f[a.side]for f in r['files']]
 ids=tuple(sorted(f['fileId']for f in fs))
 g=G.get((r['lane'],r['mode'],ids));pr=P.get((r['lane'],r['command'],r['mode'],ids))
 if pr and pr['tree']!=r['baseTree' if a.side=='before'else'tree']:pr=None
 cls,dep,remedy=classify(fs,g,pr)
 out.append({'id':a.side+'-cause-'+r['id'],'kind':'incomplete-command-first-layer','tree':r['baseTree'if a.side=='before'else'tree'],'commandId':r['id'],'side':a.side,'lane':r['lane'],'mode':r['mode'],'command':r['command'],'exit':exit,'stageDigest':r['stageDigest'],'firstDecisiveLayer':cls,'dependencyAvailability':dep,'boundedDecision':remedy,'graphInputSha256':g['inputSha256']if g else None,'graphIssues':[{x:y for x,y in z.items()if x in ('reason','count','files','moduleHashes')}for z in g.get('issues',[])]if g else [],'diagnosticReceiptSha256':digest(pr)if pr else None,'diagnostic':pr.get('diagnostic')if pr else None,'files':[{'fileId':f['fileId'],'sha256':f['sourceSha256'],'declaredBytes':f['bytes'],'seenBytes':f['seenBytes'],'parser':f['parserStatus'],'terminal':f['status'],'reasons':f['reasons'],'coverage':f['coverage'],'predictions':f['factCount']}for f in fs]})
a.output.write_bytes(b''.join(can(x)+b'\n'for x in out))
print(json.dumps({'rows':len(out),'layers':collections.Counter(x['firstDecisiveLayer']for x in out)}))

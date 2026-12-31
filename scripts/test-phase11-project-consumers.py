#!/usr/bin/env python3
"""Isolated native scanner CLI controls. No target code or external provider is executed."""
import argparse,hashlib,json,os,pathlib,shutil,subprocess,tempfile,sys
P=pathlib.Path
def digest(v):
 return hashlib.sha256(v if isinstance(v,bytes) else json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def norm(x):
 x=json.loads(json.dumps(x));x.pop('generatedAt',None);return x
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--root',type=P,required=True);ap.add_argument('--output',type=P,required=True);ap.add_argument('--case',action='append');a=ap.parse_args()
 root=a.root.resolve();node=shutil.which('node');tests=[];inv=[]
 marker="P11_SYNTHETIC_PRIVATE_27412"
 sent="import {createHash as s} from 'node:crypto';s('sha256');"
 files={'lib/api.ts':"export {createHash as h} from 'node:crypto';",'entry.ts':"import {h} from './lib/api.js';\nh('sha512');",'sentinel.mjs':sent}
 wrong={**files,'lib/api.ts':'export function h(x){return x;}'}
 partial={**files,'absent.mts':"import {h} from './not-listed.js'; h('sha512');"}
 private={**files,marker+'.js':"import {createHash as keep} from 'node:crypto'; keep('sha256'); // "+marker}
 for n in range(67):private['safe-'+str(n)+'.mjs']='export const q=1;'
 with tempfile.TemporaryDirectory(prefix='p11-consumer-') as td:
  work=P(td);scope=work/'scope'; hom=work/'home';trans=work/'temp';empty=work/'empty'
  for d in [hom,trans,empty]:d.mkdir()
  env={'PATH':str(empty),'HOME':str(hom),'TMPDIR':str(trans),'TEMP':str(trans),'TMP':str(trans),'QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'TZ':'UTC','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1'}
  requests={}
  def stage(fs):
   if scope.exists():shutil.rmtree(scope)
   scope.mkdir()
   for path,v in fs.items():
    f=scope/path;f.parent.mkdir(parents=True,exist_ok=True);f.write_text(v)
  def scan(label,fs,flags,expected):
   if label not in requests:
    stage(fs)
    args=[node,'--max-old-space-size=512','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',str(scope),'--format','json',*flags]
    q=subprocess.run(args,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,stdin=subprocess.DEVNULL,timeout=90)
    assert len(q.stdout)<=16*1024*1024 and len(q.stderr)<=65536
    report=json.loads(q.stdout) if q.stdout else None
    before=digest(fs);seen={p.relative_to(scope).as_posix():p.read_text() for p in scope.rglob('*') if p.is_file()};assert seen==fs
    row={'invocation':label,'exit':q.returncode,'expectedExit':expected,'inputSha256':before,'outputSha256':digest(norm(report)) if report is not None else None,'rawSha256':digest(q.stdout),'stderrSha256':digest(q.stderr),'sourceUnchanged':True,'stdoutBytes':len(q.stdout),'stderrBytes':len(q.stderr),'flags':flags}
    inv.append(row);requests[label]=q,report
   return requests[label]
  def ordinary():return scan('ordinary',files,[],0)
  def scaled():return scan('scaled',files,['--scale-project'],0)
  def decoy():return scan('wrong-provider',wrong,['--scale-project'],0)
  def missing():return scan('partial',partial,['--scale-project'],2)
  def opaque():return scan('opaque',private,['--scale-project'],0)
  def redacted():return scan('opaque-redacted',private,['--scale-project','--redact'],0)
  def summary():return scan('opaque-summary',private,['--scale-project','--scale-summary'],0)
  def locations(q,exit):
   p,r=q;assert p.returncode==exit;assert r['schemaVersion']=='1.13'
   return [loc for v in r['inventory'] for loc in v['locations']]
  def bound(loc,p,f):return loc['path']==p and loc.get('evidenceScope')=='source-bound' and (loc.get('dataFlow') or {}).get('resolvedCallee')=='node:crypto.createHash' and (loc.get('dataFlow') or {}).get('algorithm')==f
  def known(route,p='entry.ts',fam='SHA-512',expected=0):
   vals=locations(route,expected)
   hits=[x for x in vals if bound(x,p,fam)]
   sentinel=sum(bound(x,'sentinel.mjs','SHA-256') for x in vals)
   return hits,sentinel
  def check(id,fn):
   if a.case and id not in a.case:return
   try:
    observed=fn()
    assert observed is not None
    tests.append({'id':id,'state':'pass','observed':observed})
   except (AssertionError,ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError) as e:
    tests.append({'id':id,'state':'fail','observed':{'error':type(e).__name__}})
  def known_ordinary():
   h,s=known(ordinary());assert len(h)==s==1
   # Public inventory retains scanText's selected literal-token coordinate
   # when the flow upgrades a matching textual occurrence; the native
   # boundSourceSites seam separately asserts the call-expression anchor.
   selector=files['entry.ts'].splitlines()[1].index('sha512')+1
   assert h[0]['line']==2 and h[0]['column']==selector and h[0].get('dataFlow')
   return {'target':1,'sentinel':1,'line':2,'selectorColumn':selector}
  check('consumer-public-selector',known_ordinary)
  def opt_in():
   h,s=known(scaled());a,_=known(ordinary());assert len(h)==s==len(a)==1
   def identity(x):return [x[k] for k in ['id','evidenceHash','path','line','column']]
   assert identity(h[0])==identity(a[0])
   return {'idEvidenceCoordinateEqual':True}
  check('consumer-scale-identity',opt_in)
  def wrong_provider():
   h,s=known(decoy());assert not h and s==1
   return {'target':0,'sentinel':1}
  check('consumer-wrong-provider',wrong_provider)
  def missing_provider():
   h,s=known(missing(),expected=2);a,_=known(missing(),'absent.mts',expected=2)
   assert len(h)==s==1 and len(a)==0 and missing()[1]['summary']['incomplete'] is True
   return {'supportedNeighbor':1,'missingEdge':0,'incomplete':True}
  check('consumer-missing-context',missing_provider)
  def privacy(q):
   p,r=q
   assert p.returncode==0 and marker.encode() not in p.stdout+p.stderr and str(scope).encode() not in p.stdout+p.stderr
   assert digest(private[marker+'.js'].encode()).encode() not in p.stdout+p.stderr
   return r
  def plain_privacy():
   r=privacy(opaque());locs=locations(opaque(),0)
   assert locs and all(x['evidenceScope']=='metadata-only' and not x.get('dataFlow') and not x.get('sourceContext') and x['path'].startswith('file-') for x in locs)
   assert not r['provenance']['sourceFiles']
   return {'opaqueLocations':len(locs),'rawPathsAbsent':True,'flowWithheld':True,'rawDigestWithheld':True}
  check('consumer-opaque-privacy',plain_privacy)
  def restricted():
   r=privacy(redacted());assert r['format']=='quantumsafe-redacted' and r['inventory']
   assert 'provenance' not in r
   for x in locations(opaque(),0):
    assert x['evidenceHash'].encode() not in redacted()[0].stdout
   return {'redactionFormat':True,'provenanceWithheld':True,'evidenceHashWithheld':True}
  check('consumer-restricted-privacy',restricted)
  def aggregate():
   r=privacy(summary());assert r['kind']=='scale-coverage' and r['privacyWithheld'] and r['totals']['graphAnalyzed']==len(private) and r['totals']['withheld']==len(private)
   assert set(r)=={'version','kind','scope','discoveryComplete','incomplete','privacyWithheld','languages','totals','resources','reasons','reportedFindings'}
   return {'graphAnalyzed':len(private),'withheld':len(private),'complete':True,'closedEnvelope':True}
  check('consumer-aggregate-privacy',aggregate)
  def scratch():
   assert not list(trans.iterdir()) and not list(hom.iterdir()) and not list(empty.iterdir())
   return {'privateScratchEndpointEmpty':True}
  check('consumer-scratch-boundary',scratch)
  if a.case:assert set(a.case)=={t['id'] for t in tests}
 with a.output.open('x') as out:
  for r in tests+inv:out.write(json.dumps(r,separators=(',',':'),sort_keys=True)+'\n')
 print(json.dumps({'suite':'phase11-project-consumers','checks':{t['id']:t['state'] for t in tests},'invocations':len(inv)}))
 return int(any(t['state']!='pass' for t in tests))
if __name__=='__main__':sys.exit(main())

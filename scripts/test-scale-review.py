#!/usr/bin/env python3
"""Independent scoped package and measurement review. Standard-library only.
Runs the original handoff verifier against disposable archives. Does not import
any target fixture or product code.
"""
from __future__ import annotations
import argparse, hashlib, json, os, subprocess, sys, tempfile, zipfile
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
ORACLE_SHA='75770cf1ad5ff7ade2d05eaa22ef397043382643208d88741c9e33873120dbf4'
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(x):return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
def digest(d):return sha(canon({k:sha(v) for k,v in sorted(d.items())}))
def unique(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError('duplicate JSON')
  d[k]=v
 return d
def parse(b):return json.loads(b,object_pairs_hook=unique)
def jsonrows(p):return [parse(x) for x in p.read_bytes().splitlines() if x.strip()]
def read_zip(path):
 with zipfile.ZipFile(path) as z:
  info=z.infolist()
  assert len(info)<=5000 and sum(i.file_size for i in info)<=128*1024**2
  assert len({i.filename.casefold() for i in info})==len(info)
  return {i.filename:z.read(i) for i in info}
def oracle():
 p=ROOT/'tests/xxl/scale-oracle.json';raw=p.read_bytes()
 assert sha(raw)==ORACLE_SHA
 x=parse(raw);assert set(x['languages'])=={'python','javascript','typescript'}
 checked=0
 for key,v in x['languages'].items():
  start=v['consumer'].rindex(v['call'])
  prefix=v['consumer'][:start];end=start+len(v['call'])
  actual={'callStartUtf16':len(prefix.encode('utf-16-le'))//2,'callEndUtf16':len(v['consumer'][:end].encode('utf-16-le'))//2,
          'lineOneBased':prefix.count('\n')+1,'columnOneBasedUtf16':len(prefix.split('\n')[-1].encode('utf-16-le'))//2+1}
  assert actual==v['anchors']
  assert len({v['consumer'],*v['negatives'].values()})==6 and len(v['negatives'])==5
  assert v['count']==(129 if key=='python' else 65);checked+=1
 return {'sha256':ORACLE_SHA,'independentlyRecomputedAnchorFamilies':checked,'pairedNegativeTexts':15,'sourceOnly':True}
def public_negatives(paths):
 # Select the candidate *named* small cases explicitly. Python parser flag is
 # required there, not silently enabled for automatic mode.
 rows=[r for p in paths for r in jsonrows(p) if r.get('mode')=='enabled' and r.get('reportKind')=='inventory'
       and r.get('shape')=='sparse' and r.get('repetition')==0 and ((r.get('language'),r.get('files')) in {('python',127),('javascript',63),('typescript',63)})
       and (r.get('language')!='python' or r.get('parserRequested') is True)]
 assert len(rows)==3 and len({r['language'] for r in rows})==3
 unknown=[];positive=[];bad=[]
 for r in rows:
  d=r.get('reduced')
  if d is None or not d.get('namedSourceScope'):unknown.append(r['language']);continue
  if d.get('crossLinkExactIfNamed')==1 and d.get('wrongCallerBoundIfNamed')==0:positive.append(r['language'])
  else:bad.append(r['language'])
 if unknown or bad:raise ValueError('named public negative unavailable or failed')
 return {'independentSparseFixtureFamilies':sorted(positive),'positiveLinks':3,'unexpectedWrongCallerBindings':0,'aboveCapPrivacyNotInterpreted':True}
def runtime_gaps(root):
 packages={name:(root/'node_modules'/name/'package.json') for name in ('typescript','ajv','tsx','next','react')}
 v={k:parse(p.read_bytes()).get('version') if p.is_file() else None for k,p in packages.items()}
 assert v['typescript'] and v['ajv']
 return {'suppliedDependencies':v,'actualPython':sys.version.split()[0],'platform':sys.platform,
         'installedCliNotClaimed':v['tsx'] is None,'webStackUnavailable':v['next'] is None,'WindowsAclNotMeasured':sys.platform!='win32'}
def verify_archive(handoff,archive,reconstructed):
 base=parse((handoff/'base.json').read_bytes())['files'];before=read_zip(handoff/'source.zip')
 assert len(base)==1169 and set(base)==set(before) and all(base[k]==sha(before[k]) for k in base)
 obj=read_zip(archive);meta=parse(obj.pop('manifest.json'))
 assert {n:sha(b) for n,b in obj.items()}==meta['hashes']
 assert digest(before)==meta['before']
 after=dict(before);seen=set()
 for row in meta['files']:
  n=row['path'];assert n not in seen;seen.add(n)
  assert row['before']==(sha(before[n]) if n in before else None)
  if row['after'] is None:del after[n]
  else:
   b=obj['changes/'+n];assert sha(b)==row['after'];after[n]=b
 assert digest(after)==meta['after']
 for n,b in after.items():
  path=reconstructed/n;assert path.is_file() and not path.is_symlink() and path.read_bytes()==b
 for n in before.keys()-after.keys():assert not (reconstructed/n).exists()
 restored=dict(after)
 for row in reversed(meta['files']):
  n=row['path']
  if row['before'] is None:del restored[n]
  else:restored[n]=before[n]
 assert set(restored)==set(before) and all(sha(restored[n])==base[n] for n in restored)
 assert digest(restored)==meta['before']
 return {'beforeTree':meta['before'],'afterTree':meta['after'],'baselineFiles':len(before),'reconstructedFiles':len(after),'changedPaths':len(seen),
         'archiveSha256':sha(archive.read_bytes()),'allBeforeHashesRestored':True,'allAfterBytesVerified':True}
def rehash(obj,manifest,name,data):
 obj[name]=data;manifest['hashes'][name]=sha(data)
def write_zip(path,obj,manifest):
 with zipfile.ZipFile(path,'x',zipfile.ZIP_DEFLATED) as z:
  for n,b in sorted(obj.items()):z.writestr(n,b)
  z.writestr('manifest.json',canon(manifest))
def tamper(handoff,archive,case):
 original=read_zip(archive);manifest=parse(original.pop('manifest.json'))
 from copy import deepcopy
 with tempfile.TemporaryDirectory(prefix='scale-archive-tamper-') as tmp:
  root=Path(tmp);rows=[parse(b) for b in original['batches.jsonl'].splitlines()]
  assert rows
  obj=dict(original);m=deepcopy(manifest)
  if case=='stale-tree':rows[0]['tree']='0'*64
  elif case=='missing-suite':
   rows[0]['suite']='scripts/nonexistent-scale-review-control.py';rows[0]['suiteSha256']='0'*64
  else:raise ValueError('unknown mutation')
  rehash(obj,m,'batches.jsonl',b'\n'.join(canon(x) for x in rows)+b'\n')
  candidate=root/'mutation.zip';write_zip(candidate,obj,m)
  proc=subprocess.run([sys.executable,'-I','-B','tools/scale.py','review',str(candidate),str(root/'rebuilt'),'scale-review-tamper'],
      cwd=handoff,capture_output=True,timeout=60)
  assert proc.returncode!=0 and not (root/'rebuilt').exists()
  return {'mutation':case,'coherentlyRehashedMember':True,'originalReviewExit':proc.returncode,'reconstructionRejected':True,'diagnosticSha256':sha(proc.stderr)}
def original_replay(handoff,archive,reconstructed):
 with tempfile.TemporaryDirectory(prefix='scale-review-rebuild-') as td:
  dest=Path(td)/'rebuilt'
  proc=subprocess.run([sys.executable,'-I','-B','tools/scale.py','review',str(archive.resolve()),str(dest),'independent-scale-review'],
       cwd=handoff,capture_output=True,timeout=120)
  assert proc.returncode==0
  verified=verify_archive(handoff,archive,dest/'candidate')
  expected=verify_archive(handoff,archive,reconstructed)
  assert verified==expected
  return {'originalReviewExit':0,'secondIndependentReconstruction':True,**verified}
def docs_review(root,doc):
 p=root/doc
 assert p.is_file()
 text=p.read_text(encoding='utf-8').lower()
 # Distinct contract assertions: flag, default, graph/planner, limits, privacy, no execution, report semantics.
 assertions={'explicitFlag':'--scale-project' in text,'defaultCompatibility':'default' in text and ('opt-in' in text or 'opt in' in text),
             'aggregateContract':'--scale-summary' in text,'boundedGraph':'component' in text and ('limit' in text or 'bound' in text),
             'attributionDistinction':'privacy' in text and ('withheld' in text or 'opaque' in text),
             'incompleteStatus':'exit 2' in text,'resourceBounds':'1000' in text or '1,000' in text}
 assert all(assertions.values())
 return assertions
def residuals(path):
 text=path.read_text(encoding='utf-8').lower()
 checks={'platform':'windows' in text or 'installed' in text,'privacy':'privacy' in text or 'withheld' in text,
         'limits':'component' in text or 'budget' in text,'measurement':'not' in text and ('speedup' in text or 'peak' in text or 'shared' in text),
         'humanReview':'human' in text and ('review' in text or 'adjudication' in text),
         'prioritized':('priorit' in text or 'backlog' in text) and '1.' in text and '2.' in text}
 assert all(checks.values());return checks
def main():
 p=argparse.ArgumentParser();p.add_argument('--handoff',type=Path);p.add_argument('--archive',type=Path);p.add_argument('--rebuilt',type=Path)
 p.add_argument('--perf',type=Path,action='append',default=[]);p.add_argument('--doc',default='docs/PROJECT_SCALING.md');p.add_argument('--limits',type=Path)
 p.add_argument('--case',action='append',required=True);a=p.parse_args()
 funcs={'15-01':oracle,'15-02':lambda:public_negatives(a.perf),'15-06':lambda:tamper(a.handoff.resolve(),a.archive.resolve(),'stale-tree'),
        '15-07':lambda:tamper(a.handoff.resolve(),a.archive.resolve(),'missing-suite'),
        '15-08':lambda:original_replay(a.handoff.resolve(),a.archive.resolve(),a.rebuilt.resolve()),
        '15-09':lambda:verify_archive(a.handoff.resolve(),a.archive.resolve(),a.rebuilt.resolve()),
        '15-10':lambda:runtime_gaps(ROOT),'15-11':lambda:docs_review(ROOT,a.doc),'15-12':lambda:residuals(a.limits)}
 results={}
 for case in a.case:
  try:results[case]={'state':'pass','observed':funcs[case]()}
  except Exception as e:results[case]={'state':'fail','observed':{'reason':type(e).__name__}}
 print(json.dumps({'results':results,'runtime':sys.version.split()[0]},sort_keys=True))
 return 0 if all(x['state']=='pass' for x in results.values()) else 1
if __name__=='__main__':sys.exit(main())

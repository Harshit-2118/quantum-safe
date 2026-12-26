"""Small evaluator controls; no benchmark label or real target used."""
import hashlib,pathlib,runpy,tempfile,json
S=runpy.run_path(str(pathlib.Path(__file__).with_name('benchmark-v3-score.py')))
m={'id':'X','repo':'repo/a','path':'expansion/a/site.js','sha256':hashlib.sha256(b'abc()').hexdigest(),'length':5,'language':'javascript','split':'repair','base':'partial','final':'partial','role':'source'}
label=dict(id='label-X',file='X',start=0,end=5,anchorStart=0,anchorEnd=3,operation='digest',provider='node:crypto',family='SHA-256',role='digest',evidenceTier='source-only',reachability='possible',purpose='unknown',context='unknown',parameters={},consumer='unknown',inclusion='eligible',reason='source')
pred=dict(label,id='pred-X',recommendation={'status':'none','runtimeAssumptionDisclosed':True})
def metrics(p,l=None,manifest=None):
 return S['score'](manifest or [m],l or [label],p,'final')
def check(name,fn):fn();print(name+' pass')
check('exact-span',lambda: (_ for _ in ()).throw(AssertionError()) if metrics([pred])['strict']['tp']!=1 else None)
check('single-use-duplicate',lambda: (_ for _ in ()).throw(AssertionError()) if metrics([pred,dict(pred,id='pred-copy')])['strict']['fp']!=1 else None)
check('tier-mismatch-retained',lambda: (_ for _ in ()).throw(AssertionError()) if metrics([dict(pred,evidenceTier='bound-static')])['strict']['tp']!=0 else None)
check('point-endpoint',lambda: (_ for _ in ()).throw(AssertionError()) if metrics([dict(pred,locationKind='point',end=0,anchorEnd=0)])['strict']['tp']!=1 else None)
check('raw-canonical-independent',lambda: (_ for _ in ()).throw(AssertionError()) if (v:=metrics([dict(pred,locationKind='point',start=1,end=1,anchorEnd=0)]))['strict']['tp']!=0 or v['canonical']['tp']!=1 else None)
def cross():
 m2=dict(m,id='Y',repo='repo/b',path='expansion/b/site.js',split='replication',zeroEligibleReason='control')
 v=metrics([dict(pred,file='Y')],manifest=[m,m2]);assert v['strict']['tp']==0 and v['strict']['fp']==1 and v['strict']['fn']==1
check('cross-split-file-not-matched',cross)
def bad():
 try:metrics([dict(pred,file='Y')])
 except S['Invalid']:return
 raise AssertionError('admission not enforced')
check('unknown-file-rejected',bad)
def rates():
 v=metrics([pred,dict(pred,id='extra',family='MD5')])['strict'];assert v['precision']==.5 and v['recall']==1 and v['f1']==2/3
check('metric-arithmetic',rates)
def sha():
 with tempfile.TemporaryDirectory() as d:
  root=pathlib.Path(d);f=root/m['path'];f.parent.mkdir(parents=True);f.write_bytes(b'wrong')
  try:S['score']([m],[label],[pred],'final',root)
  except S['Invalid']:return
  raise AssertionError('sha validation missing')
check('stale-input-rejected',sha)

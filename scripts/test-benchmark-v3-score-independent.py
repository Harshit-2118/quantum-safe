import importlib.util,pathlib,tempfile,hashlib,json
s=importlib.util.spec_from_file_location('score',pathlib.Path(__file__).with_name('benchmark-v3-score.py'));m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
def r(id,**updates):
 row={'id':id,'file':'R','start':0,'end':3,'anchorStart':0,'anchorEnd':1,'operation':'digest','provider':'hashlib','family':'SHA256','role':'digest-configuration','evidenceTier':'bound-static','reachability':'possible','purpose':'unknown','context':'unknown','parameters':{},'consumer':'unknown','inclusion':'eligible','reason':'synthetic'};row.update(updates);return row
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp);b=b'f()\ng()\n';f={'id':'R','repo':'repo','path':'a.py','sha256':hashlib.sha256(b).hexdigest(),'length':len(b),'language':'python','split':'repair','base':'parsed','final':'parsed'};(root/'a.py').write_bytes(b)
 def scan(l,p,files=None):return m.score(files or [f],l,p,'base',root)
 def reject(id,fn):
  try:fn()
  except m.Invalid as e:print(id,'REJECTED',str(e))
  else:raise AssertionError(id)
 raw={'line':2,'column':1,'anchorLine':2,'anchorColumn':1,'coordinateSystem':'one-based-utf16'}
 pred=r('P',start=0,end=0,anchorStart=0,anchorEnd=0,locationKind='point',raw=raw)
 reject('forged-coord',lambda:scan([r('L')],[pred]))
 reject('forged-anchor',lambda:scan([r('L')],[dict(pred,raw=dict(raw,line=1))]))
 assert scan([r('L')],[dict(pred,raw=dict(raw,line=1,anchorLine=1))])['strict']['tp']==1;print('valid-coordinates PASS')
 for path in ('a.d.ts','a.d.mts','a.d.cts'):
  (root/path).write_bytes(b);d=dict(f,path=path,role='declaration',language='typescript');reject(path,lambda:scan([r('L')],[r('P')],[d]))
 p=r('P',evidenceTier='text',inclusion='excluded',recommendation={'status':'definite','runtimeAssumptionDisclosed':False});assert scan([r('L')],[p])['recommendations']['misleadingDefinite']==1;print('noneligible-definite PASS')
 l=r('L',recommendation={'status':'none','warranted':True});p=r('P',recommendation={'status':'definite'});reject('contradiction',lambda:scan([l],[p]))
 l1=r('L1',end=2,role='configuration');l2=r('L2',end=3,role='execution');p1=r('P1',end=0,anchorEnd=0,role='configuration',locationKind='point');p2=r('P2',end=0,anchorEnd=0,role='execution',locationKind='point')
 s=scan([l1,l2],[p1,p2]);print('secondary-role-tie',s['semantic']['role'])

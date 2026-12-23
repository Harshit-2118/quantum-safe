from pathlib import Path
import json,runpy,sys,tempfile,hashlib,subprocess,copy,os
r=Path(__file__).resolve().parents[1]; mod=runpy.run_path(str(r/'scripts/depth-inventory.py')); out=[]
def check(i,v,detail=None):out.append({'id':i,'state':'pass' if v else 'fail',**({'detail':detail} if detail is not None else {})})
def test_compare(a,b):
 try:return mod['compare'](a,b)['coverageComparable']
 except (ValueError,TypeError,KeyError,AttributeError):return False
f={'ordinal':1,'language':'python','sha256':'a'*64,'source':'pass','path':'a.py'}
clean=mod['report']([mod['file_row'](f,'parsed',None,True,[])])
partial=mod['report']([mod['file_row'](f,'unavailable','missing-parser')])
check('REV-CMP-PARTIAL',not test_compare(clean,partial))
x=copy.deepcopy(partial);x['status']='complete';check('REV-CMP-FORGED-COMPLETE',not test_compare(x,x),'states-with-unavailable')
x=copy.deepcopy(clean);x['distribution']=[{'language':'python','family':'TEST','role':'TEST','certainty':'definite-static','count':999}];check('REV-CMP-FORGED-DISTRIBUTION',not test_compare(x,x),'distribution-not-backed-by-file-observations')
x=copy.deepcopy(clean);x['coverage']['python']['requested']=0;check('REV-CMP-FORGED-COUNT',not test_compare(x,x),'inconsistent-requested')
# Synthetic child receipts only; monkeypatch adapter boundary, not candidate source.
g=mod['source_rows'].__globals__; orig=g['bounded']; oldwhich=g['shutil'].which; g['shutil'].which=lambda _: '/scanner-owned-fake-node'
def run_receipt(x,rc):
 g['bounded']=lambda *a,**kw:(x,rc)
 return mod['source_rows']([f],'python',False)[0]
base={'version':1,'files':[{'ordinal':1,'sha256':'a'*64,'status':'parsed','parserParsed':True,'reasonCodes':[],'observations':[]}],'parserAvailability':{'python':True,'javascriptTypescript':False}}
q=run_receipt(base,0);check('REV-SRC-OK',q['status']=='parsed')
q=run_receipt(base,2);check('REV-SRC-RC-CONTRADICTION',q['status']!='parsed',q['status'])
x=copy.deepcopy(base);x['version']=999;q=run_receipt(x,0);check('REV-SRC-BAD-VERSION',q['status']!='parsed',q['status'])
x=copy.deepcopy(base);x['parserAvailability']['python']=False;q=run_receipt(x,0);check('REV-SRC-MISSING-PARSER-CLEAN',q['status']!='parsed',q['status'])
x=copy.deepcopy(base);x['files'][0]['status']='unavailable';x['files'][0]['observations']=[{'family':'canary-path/PRIVATE_MARKER','role':'flow','certainty':'definite-static','context':'PRIVATE_MARKER','line':1,'column':1}];q=run_receipt(x,2);check('REV-SRC-UNAVAILABLE-NATIVE-OBS',not q['observations'] and not q['parserParsed'],{'status':q['status'],'count':len(q['observations'])});y=mod['report']([q],redact=True);check('REV-SRC-FREE-TEXT-REDACTION','PRIVATE_MARKER' not in json.dumps(y),'arbitrary-adapter-token-in-distribution')
x=copy.deepcopy(base);x['files'][0]['reasonCodes']=['missing-parser'];q=run_receipt(x,0);check('REV-SRC-REASON-CONTRADICTION',q['status']!='parsed',q['status'])
g['bounded']=orig; g['shutil'].which=oldwhich
# Real admission tests with explicit inert files, no submitted fixture execution.
with tempfile.TemporaryDirectory(prefix='qs-reviewer-depth-') as td:
 p=Path(td);root=p/'source';root.mkdir();(root/'a.py').write_text('pass\n');h=hashlib.sha256((root/'a.py').read_bytes()).hexdigest();m=p/'input.json'
 for i,x,w in [('REV-MAN-BOOL-VERSION',{'version':True,'files':[{'path':'a.py','sha256':h}]},False),('REV-MAN-PATH-ESCAPE',{'version':1,'files':[{'path':'../a.py','sha256':h}]},False)]:
  m.write_text(json.dumps(x));accepted=True
  try:mod['admit'](m,root)
  except (ValueError,TypeError,OSError):accepted=False
  check(i,accepted==w,{'accepted':accepted})
 if os.name!='nt':
  (root/'alias.py').hardlink_to(root/'a.py');m.write_text(json.dumps({'version':1,'files':[{'path':'a.py','sha256':h},{'path':'alias.py','sha256':h}]}));accepted=True
  try:mod['admit'](m,root)
  except (ValueError,TypeError,OSError):accepted=False
  check('REV-MAN-HARDLINK-ALIAS',not accepted,{'accepted':accepted,'policy':'duplicate physical source would count twice; manifest paths distinct'})
print(json.dumps({'version':1,'lane':'independent synthetic validation-boundary controls; scanner-owned code only','results':out,'counts':{s:sum(q['state']==s for q in out) for s in ('pass','fail')}},sort_keys=True))

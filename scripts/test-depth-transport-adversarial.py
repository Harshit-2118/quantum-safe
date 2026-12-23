from pathlib import Path
import json,runpy,subprocess,sys,time,copy,tempfile
root=Path(__file__).resolve().parents[1];m=runpy.run_path(str(root/'scripts/depth-inventory.py'));rows=[]
def check(i,ok,reason=None):rows.append({'id':i,'state':'pass' if ok else 'fail',**({'reason':reason} if reason else {})})
py=[sys.executable,'-I','-S','-B','-c'];bp=m['bounded_process'];
a,rc=bp(py+['import sys;sys.stdout.buffer.write(b"x"*64)'],timeout=2,output_limit=64);check('REV-BP-EXACT',len(a)==64 and rc==0)
start=time.monotonic();ok=False
try:bp(py+['import sys;sys.stdout.buffer.write(b"x"*1048576);sys.stdout.flush()'],timeout=2,output_limit=128)
except ValueError:ok=True
check('REV-BP-OVERFLOW',ok and time.monotonic()-start<4)
start=time.monotonic();ok=False
try:bp(py+['import time;time.sleep(5)'],timeout=.25,output_limit=128)
except subprocess.TimeoutExpired:ok=True
check('REV-BP-DEADLINE',ok and time.monotonic()-start<3)
f={'ordinal':1,'language':'python','sha256':'a'*64,'path':'a.py','source':'pass'}; g=m['settings_rows'].__globals__;orig=g['bounded'];base={'version':1,'status':'complete','files':[{'fileId':'input-1','status':'parsed','kind':'python'}],'coverage':{'admittedFiles':1,'frameworkRecords':0,'settingRecords':0},'settings':[],'frameworks':[],'reasons':[]}
def settings(x,rc):g['bounded']=lambda *a,**kw:(x,rc);return m['settings_rows']([f],{})
check('REV-SETTINGS-GOOD',settings(base,0)['status']=='complete')
x=copy.deepcopy(base);x['files']=[];check('REV-SETTINGS-MISSING',settings(x,0)['status']!='complete')
x=copy.deepcopy(base);x['files'][0]['fileId']='input-999';check('REV-SETTINGS-WRONG-MEMBER',settings(x,0)['status']!='complete')
x=copy.deepcopy(base);x['files'][0]['status']='unsupported';check('REV-SETTINGS-INCOMPLETE',settings(x,0)['status']!='complete')
check('REV-SETTINGS-EXIT',settings(base,2)['status']!='complete');g['bounded']=orig
j={**f,'language':'java','path':'a.java'};orig=g['bounded_process'];base={'version':1,'adapter':'java-source-only','status':'parsed','files':[{'ordinal':1,'sha256':'a'*64,'status':'parsed','reasonCodes':[],'observations':[]}],'coverage':{'requestedFiles':1,'parsedFiles':1,'partialFiles':0,'unavailableFiles':0,'observations':0}}
def java(x,rc):
 def fake(args,*a,**kw):Path(args[args.index('--output')+1]).write_text(json.dumps(x));return b'',rc
 g['bounded_process']=fake;return m['java_rows']([j],{},root,None)[0]
check('REV-JAVA-GOOD',java(base,0)['status']=='parsed')
x=copy.deepcopy(base);x['files'][0]['ordinal']=9;check('REV-JAVA-WRONG-MEMBER',java(x,0)['status']!='parsed')
x=copy.deepcopy(base);x['files'][0]['ordinal']=True;check('REV-JAVA-BOOL-ORDINAL',java(x,0)['status']!='parsed')
x=copy.deepcopy(base);x['files'][0]['sha256']='b'*64;check('REV-JAVA-DIGEST',java(x,0)['status']!='parsed')
check('REV-JAVA-EXIT',java(base,2)['status']!='parsed');g['bounded_process']=orig
print(json.dumps({'version':1,'lane':'synthetic controlled subprocess and adapter receipt validation; no target execution','results':rows,'counts':{s:sum(x['state']==s for x in rows) for s in ('pass','fail')}},sort_keys=True))

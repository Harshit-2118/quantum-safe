"""Current-run workflow ledger, separate from scanner accuracy. No incoming receipt earns execution credit."""
import argparse,hashlib,json,runpy,subprocess,sys,os,secrets,math,threading
from pathlib import Path
from collections import Counter
ROOT=Path(__file__).resolve().parents[1]
PLAN_SHA='6b7e93008e5189d83e57663bd46ceeadb412410915708bcdeaa7b78db41abdcd'
VERSION='explain-ledger-1'
def require(b):
 if not b: raise ValueError('inconsistent-workflow-receipt')
def sha(b):return hashlib.sha256(b).hexdigest()
def canonical(obj):return json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
def load(raw):
 require(0<len(raw)<=4*1024*1024)
 def pairs(v):
  d={}
  for k,x in v:require(k not in d);d[k]=x
  return d
 try: value=json.loads(raw.decode('utf8'),object_pairs_hook=pairs,parse_constant=lambda _:require(False))
 except RecursionError:raise ValueError('inconsistent-workflow-receipt') from None
 pending=[(value,0)]
 while pending:
  v,depth=pending.pop();require(depth<=64)
  if type(v)==float:require(math.isfinite(v))
  if type(v)==dict:pending.extend((x,depth+1) for x in v.values())
  elif type(v)==list:pending.extend((x,depth+1) for x in v)
 return value
def plan(root=ROOT):
 raw=(root/'scripts/review-pair-challenge-plan.json').read_bytes();require(sha(raw)==PLAN_SHA)
 p=load(raw);require(len(p['cases'])==101 and len({r['id'] for r in p['cases']})==101)
 return p['cases']
def identity(root=ROOT):
 return runpy.run_path(str(root/'scripts/coverage-identity.py'))['scoped_tree'](root)['contentSha256']
def index(rows,key,expected):
 require(type(rows)==list and len(rows)==len(expected))
 got={}
 for r in rows:
  require(type(r)==dict and type(r.get(key))==str and r[key] not in got and r.get('status') in ('pass','fail','skip','disputed'))
  got[r[key]]=r
 require(set(got)==set(expected));return got
def envelope(name,receipt,code,candidate,run,node):
 return dict(version=VERSION,command=name,candidate=candidate,run=run,planSha256=PLAN_SHA,runtime=node,exit=code,receipt=receipt)
def unwrap(env,name,candidate,run,node):
 require(type(env)==dict and set(env)=={'version','command','candidate','run','planSha256','runtime','exit','receipt'})
 require((env['version'],env['command'],env['candidate'],env['run'],env['planSha256'],env['runtime'])==(VERSION,name,candidate,run,PLAN_SHA,node))
 require(type(env['exit'])==int and env['exit'] in (0,1,2))
 require(type(env['receipt'])==dict and env['receipt'].get('runtime')==node)
 return env['receipt'],env['exit']
SUP=['directory-as-tool','cancel-publish','privacy-ignored','privacy-summary','contract-cap','contract-reverse']
BROWSER={'browser-picker':'generated-picker','browser-offline':'generated-offline','browser-filter':'generated-filter','browser-download':'generated-download','browser-keyboard':'generated-keyboard','browser-clear':'generated-clear','browser-320':'generated-320','browser-zoom':'generated-zoom'}
NATIVE_EXITS={'pass':0,'fail':1,'skip':2,'disputed':2}
def disposition(rows,exit,placeholders=False):
 states=Counter(r['status'] for r in rows.values()); expected=1 if states['fail'] else 2 if (states['skip'] or states['disputed']) and not placeholders else 0
 require(exit==expected)
def report_phase(r,phase):
 require(r['phase']==phase and type(r['exit'])==int and r['exit'] in (0,2))
 s=r['summary'];require(type(s)==dict and s['restricted']==(phase=='restricted') and type(s['restricted'])==bool)
 for key in ('before','after','changedFamilies','limitedFamilies'):require(type(s[key])==int and s[key]>=0)
 require(s['mode']=='aggregate' and type(s['beforeIncomplete'])==bool and type(s['afterIncomplete'])==bool and r['exit']==(2 if (s['beforeIncomplete'] or s['afterIncomplete']) else 0))
 require(s['changedFamilies']+s['limitedFamilies']<=9)
 if phase=='restricted':require(s['changedFamilies']==0 and s['limitedFamilies']==9)
 require(r.get('projectionVerified') is True)
 proj=r['projection'];require(type(proj)==dict and set(proj)=={'unequalRows','unequalSettings','pairedTransitionRows','comparableFamilies'})
 require(all(type(v)==int and 0<=v<=24576 for v in proj.values()) and proj['unequalSettings']<=proj['unequalRows'] and proj['comparableFamilies']<=9 and proj['comparableFamilies']+s['limitedFamilies']==9)
 if phase=='restricted':require(all(v==0 for v in proj.values()))
 bs=r['bytes'];require(type(bs)==list and len(bs)==3 and {x['name'] for x in bs}=={'README.md','comparison.json','review.html'})
 for v in bs:require(type(v['bytes'])==int and 0<v['bytes']<=8*1024*1024 and isinstance(v['sha256'],str) and len(v['sha256'])==64 and all(c in '0123456789abcdef' for c in v['sha256']))
 return s
def combine(envelopes,candidate,run,node,root=ROOT):
 require(type(candidate)==str and len(candidate)==64 and all(c in '0123456789abcdef' for c in candidate) and type(run)==str and len(run)==32 and all(c in '0123456789abcdef' for c in run))
 p=plan(root);ids=[r['id'] for r in p]
 require(set(envelopes)=={'original','supplement','installed','browser'})
 orig,oe=unwrap(envelopes['original'],'original',candidate,run,node);require(orig['planSha256']==PLAN_SHA)
 original=index(orig['results'],'id',ids);disposition(original,oe,True)
 require(orig['counts']=={s:sum(r['status']==s for r in original.values()) for s in ('pass','fail','skip')})
 for r in p:
  require(original[r['id']]['lane']==r['lane'])
  if r['id'] in SUP or r['lane'] in ('installed-cli','browser'):require(original[r['id']]['status']=='skip')
 sup,se=unwrap(envelopes['supplement'],'supplement',candidate,run,node);sr=index(sup['results'],'id',SUP);disposition(sr,se)
 mini,me=unwrap(envelopes['installed'],'installed',candidate,run,node);require(mini['fidelity']=='installed workflow')
 mids=[i.removeprefix('integration-') for i in ids if i.startswith('integration-')];mr=index(mini['results'],'project',mids);disposition(mr,me)
 require(mini['projectCounts']=={s:sum(r['status']==s for r in mr.values()) for s in ('pass','fail','skip')})
 require(type(mini['reports'])==int and mini['reports']==sum(len(r.get('reports',[])) for r in mr.values()))
 for v in mr.values():
  if v['status']=='pass':
   phases=v['reports'];require(len(phases)==3 and [x['phase'] for x in phases]==['forward','reverse','restricted'])
   a,b,c=[report_phase(x,p) for x,p in zip(phases,['forward','reverse','restricted'])]
   require(a['before']==b['after']==c['before'] and a['after']==b['before']==c['after'])
   require(len({next(f['sha256'] for f in ph['bytes'] if f['name']=='review.html') for ph in phases})==1)
  elif v['status']=='skip':require(not v.get('reports') and type(v.get('reason'))==str)
 browser,be=unwrap(envelopes['browser'],'browser',candidate,run,node);br=index(browser['results'],'id',list(BROWSER.values())+['generated-restricted']);disposition(br,be)
 if any(r['status']=='pass' for r in br.values()):require(type(browser.get('browser'))==str and len(browser['browser'])>0)
 if br['generated-zoom']['status']=='pass':
  z=browser['zoomMetrics'];require(len(z)==2);a,b=z
  for m in z:require(all(type(m[k]) in (int,float) for k in ('width','outer','dpr','scale','scroll')) and m['scroll']<=m['width'])
  require(a['outer']==b['outer'] and a['scale']==b['scale']==1 and a['dpr']==1 and b['dpr']==2 and abs(a['width']-2*b['width'])<=2)
 records=[]
 for id in ids:
  initial=original[id]['status'];current=initial;lane='native-original'
  if id in SUP:current=sr[id]['status'];lane='supplement-'+('installed-cli' if id=='privacy-ignored' else 'simulated-fs-interruption' if id=='cancel-publish' else 'native')
  if id in BROWSER:current=br[BROWSER[id]]['status'];lane='real-browser'
  if id.startswith('integration-'):current=mr[id[12:]]['status'];lane='installed-cli'
  if initial=='fail':current='fail'
  if lane=='native-original':
   l=original[id]['lane']
   if l=='pipeline' or id in {'partial','no-change','interrupted','publish-viewer-identity','privacy-filename','privacy-source','privacy-child-error'}:lane='simulated-orchestration-original'
   elif id in {'help','json-invalid','text-invalid','unavailable-tools','oversize-diagnostics'}:lane='native-cli-original'
   elif l=='paths' or l=='publication':lane='native-filesystem-original'
   else:lane='native-module-original'
  records.append(dict(id=id,original=initial,status=current,fidelity=lane))
 return dict(version=1,candidate=candidate,run=run,planSha256=PLAN_SHA,records=records,counts=dict(Counter(r['status'] for r in records)),fidelityCounts={k:dict(Counter(r['status'] for r in records if r['fidelity']==k)) for k in sorted({r['fidelity'] for r in records})},receipts=envelopes,extraBrowser=br['generated-restricted'])
def validate_ledger(payload,root=ROOT):
 require(type(payload)==dict and payload.get('candidate')==identity(root))
 node=subprocess.run(['node','--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
 computed=combine(payload['receipts'],payload['candidate'],payload['run'],node,root)
 require(payload==computed)
 return computed

def bounded_run(cmd):
 # Trusted fixed lane commands only; refuse excess bytes without emitting raw child logs.
 with subprocess.Popen(cmd,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env={**os.environ,'NEXT_TELEMETRY_DISABLED':'1','QS_TEST_PYTHON':sys.executable}) as proc:
  stdout=bytearray();overflow=[]
  def drain(pipe,cap,retain):
   n=0
   while True:
    chunk=pipe.read(65536)
    if not chunk:break
    n+=len(chunk)
    if n>cap:
     overflow.append(True);proc.kill();break
    if retain:stdout.extend(chunk)
  threads=[threading.Thread(target=drain,args=(proc.stdout,4*1024*1024,True),daemon=True),threading.Thread(target=drain,args=(proc.stderr,1024*1024,False),daemon=True)]
  for t in threads:t.start()
  try: code=proc.wait(timeout=1800)
  except subprocess.TimeoutExpired:proc.kill();proc.wait();raise
  for t in threads:t.join(timeout=5)
  require(not overflow and not any(t.is_alive() for t in threads))
  return bytes(stdout),code

def main():
 p=argparse.ArgumentParser();p.add_argument('--output',required=True,type=Path);a=p.parse_args()
 out=a.output.resolve();require(not out.exists() and not out.is_relative_to(ROOT));candidate=identity();run=secrets.token_hex(16)
 node=subprocess.run(['node','--version'],capture_output=True,text=True,check=True,timeout=10).stdout.strip()
 pre=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/review-desk-register.mjs']
 commands={'original':pre+['scripts/test-review-pair-challenge.ts'],'supplement':pre+['scripts/test-explain-supplement.ts'],'installed':pre+['scripts/test-review-pair-mini-apps.ts',sys.executable],'browser':['node','scripts/test-review-pair-browser.mjs',sys.executable]}
 envelopes={}
 for lane,cmd in commands.items():
  raw,code=bounded_run(cmd)
  require(identity()==candidate);envelopes[lane]=envelope(lane,load(raw),code,candidate,run,node)
 final=combine(envelopes,candidate,run,node);out.write_text(json.dumps(final,indent=2)+'\n')
 print(json.dumps({'status':'complete','counts':final['counts'],'candidate':candidate[:16]}))
 return 1 if final['counts'].get('fail') else 2 if final['counts'].get('skip') else 0
if __name__=='__main__':
 try:sys.exit(main())
 except (ValueError,KeyError,TypeError,OSError,subprocess.SubprocessError):print('{"status":"invalid-current-ledger"}');sys.exit(1)

"""Opt-in, source-only depth inventory. No target imports, builds, network or runtime protection claims."""
import argparse,collections,hashlib,json,os,re,shutil,subprocess,sys,tempfile,threading,signal,stat,time
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
MAX_FILES=128;MAX_FILE=1024*1024;MAX_TOTAL=4*1024*1024;MAX_REPORT=16*1024*1024
LANG={'.py':'python','.js':'javascript','.jsx':'javascript','.mjs':'javascript','.cjs':'javascript','.ts':'typescript','.tsx':'typescript','.mts':'typescript','.cts':'typescript','.java':'java','.go':'go','.json':'config','.toml':'config','.yaml':'config','.yml':'config'}
VOCAB=json.loads((ROOT/"scripts/depth-report-vocab.json").read_text())
STATES={'parsed','partial','unavailable','unsupported','disabled','rejected'}
TOKEN=re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._+\/():-]{0,95}\Z')
def strict(b):
 def obj(pairs):
  x={}
  for k,v in pairs:
   if k in x:raise ValueError('duplicate key')
   x[k]=v
  return x
 return json.loads(b,object_pairs_hook=obj,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
def sha(b):return hashlib.sha256(b).hexdigest()
def token(s):return s if isinstance(s,str) and TOKEN.fullmatch(s) else 'unknown'
def source_reason(s):return s if s in {'native-parser-unavailable','source-line-or-finding-limit','native-parser-or-syntax-failed','project-analysis-partial','native-adapter-failed','native-node-loader-unavailable','java-tool-unavailable','parser-unavailable','syntax-error','parse-error','source-limit','project-limit','unsupported-context','incomplete-graph','invalid-response','timeout','missing-parser','unsupported-reflection','ast-node-limit','input-size-limit','file-budget','source-size-limit'}|set(VOCAB.get('javaReasons',[]))|set(VOCAB.get('settingsReasons',[])) else 'adapter-reason-withheld'
def framework_role(s):return s if s in VOCAB.get('settingsRoles',[]) else 'other-role'
def coord(v):return type(v) is int and 0<v<=2**31-1
def file_row(f,status,reason,parsed=False,observations=None):return {'ordinal':f['ordinal'],'sha256':f['sha256'],'language':f['language'],'status':status,'parserParsed':bool(parsed),'reasonCodes':[reason] if reason else [],'observations':observations or []}
def path_admit(root,name):
 if not isinstance(name,str) or not name or len(name)>1024 or '\\' in name or ':' in name or any(ord(c)<32 for c in name):raise ValueError('invalid path')
 q=PurePosixPath(name)
 if q.is_absolute() or '/'.join(q.parts)!=name or any(x in ('.','..') for x in q.parts):raise ValueError('invalid path')
 p=root
 for part in q.parts:
  p=p/part
  if p.is_symlink():raise ValueError('symbolic path')
 if not p.is_file() or not p.resolve().is_relative_to(root):raise ValueError('not admitted file')
 return p

def read_member(root,name):
 path=path_admit(root,name)
 # On POSIX each descendant is opened relative to a no-follow directory fd.
 # A concurrent symlink replacement cannot redirect the admitted read.
 if os.name!='nt' and hasattr(os,'O_NOFOLLOW') and os.open in os.supports_dir_fd:
  flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW;parent=os.open(root,flags)
  try:
   parts=PurePosixPath(name).parts
   for part in parts[:-1]:
    child=os.open(part,flags,dir_fd=parent);os.close(parent);parent=child
   fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0),dir_fd=parent)
  finally:os.close(parent)
 else:fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
 with os.fdopen(fd,'rb') as stream:
  info=os.fstat(stream.fileno())
  if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>MAX_FILE:raise ValueError('file budget or nonregular')
  raw=stream.read(MAX_FILE+1)
 return raw,info

def admit(manifest,root):
 with manifest.open('rb') as stream:raw=stream.read(1024*1024+1)
 if len(raw)>1024*1024:raise ValueError('manifest budget')
 x=strict(raw)
 if set(x)-{'version','files','selection','profiles','syntheticProfile'} or type(x.get('version')) is not int or x.get('version')!=1 or not isinstance(x.get('files'),list) or not 0<len(x['files'])<=MAX_FILES:raise ValueError('bad manifest')
 if not root.is_absolute() or root.resolve()!=root or not root.is_dir():raise ValueError('bad root')
 files=[];seen=set();physical=set();total=0
 for ordinal,v in enumerate(x['files'],1):
  if not isinstance(v,dict) or set(v)!={'path','sha256'} or not re.fullmatch('[0-9a-f]{64}',str(v.get('sha256'))):raise ValueError('bad member')
  name=v['path'];b,info=read_member(root,name);fold=name.casefold()
  if fold in seen:raise ValueError('duplicate member')
  seen.add(fold);identity=(info.st_dev,info.st_ino)
  if info.st_ino and identity in physical:raise ValueError('duplicate physical member')
  if info.st_ino:physical.add(identity)
  total+=len(b)
  if len(b)>MAX_FILE or total>MAX_TOTAL or sha(b)!=v['sha256']:raise ValueError('digest or budget')
  files.append({'ordinal':ordinal,'path':name,'sha256':v['sha256'],'language':LANG.get(PurePosixPath(name).suffix.lower(),'other'),'source':b.decode('utf8','strict')})
 return x,files

class ProcessCancelled(RuntimeError):
 """Explicit caller cancellation before or during a trusted child invocation."""

def bounded_process(argv,request=None,timeout=45,output_limit=MAX_REPORT,*,cancel_event=None,max_address_space=None):
 # One deadline includes process execution and transport drain. A parent exit
 # is not proof of complete output: an inherited pipe may outlive that parent.
 if type(timeout) not in (int,float) or not 0<timeout<=900 or type(output_limit) is not int or not 0<output_limit<=MAX_REPORT:
  raise ValueError('invalid process budget')
 if cancel_event is not None and cancel_event.is_set():raise ProcessCancelled('cancelled')
 # Optional Linux per-process virtual memory cap, applied before exec by
 # the existing OS launcher. This is not an aggregate RSS/cgroup limit.
 # No platform substitute or silent unbounded fallback is allowed.
 if max_address_space is not None:
  if type(max_address_space) is not int or not 16*1024*1024<=max_address_space<=4*1024*1024*1024:raise ValueError('invalid address-space budget')
  launcher='/usr/bin/prlimit'
  if not sys.platform.startswith('linux') or not os.path.isfile(launcher) or not os.access(launcher,os.X_OK):raise ValueError('address-space cap unavailable')
  argv=[launcher,'--as='+str(max_address_space),'--',*argv]
 payload=None if request is None else json.dumps(request,ensure_ascii=False).encode()
 if payload is not None and len(payload)>12*1024*1024:raise ValueError('request budget')
 deadline=time.monotonic()+timeout
 proc=subprocess.Popen(argv,cwd=ROOT,stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=os.name!="nt")
 def stop():
  try:
   if os.name!="nt":os.killpg(proc.pid,signal.SIGKILL)
   elif proc.poll() is None:proc.kill()
  except (ProcessLookupError,OSError):pass
 data=bytearray();overflow=threading.Event();read_error=threading.Event();write_error=threading.Event()
 def reader():
  try:
   while True:
    chunk=proc.stdout.read1(65536)
    if not chunk:break
    if len(data)+len(chunk)>output_limit:
     overflow.set();stop();break
    data.extend(chunk)
  except (OSError,ValueError):read_error.set()
 def writer():
  try:
   proc.stdin.write(payload);proc.stdin.close()
  except (OSError,ValueError):write_error.set()
 rt=threading.Thread(target=reader,daemon=True);rt.start()
 wt=None
 if payload is not None:wt=threading.Thread(target=writer,daemon=True);wt.start()
 try:
  while proc.poll() is None:
   if cancel_event is not None and cancel_event.is_set():raise ProcessCancelled('cancelled')
   remaining=deadline-time.monotonic()
   if remaining<=0:raise subprocess.TimeoutExpired(argv,timeout)
   try:proc.wait(timeout=min(remaining,.05))
   except subprocess.TimeoutExpired:pass
  rc=proc.returncode
  # Drain genuine completed replies, but fail closed when an inherited pipe
  # remains open past the shared deadline (including an orphaned child).
  while rt.is_alive() or (wt is not None and wt.is_alive()):
   if cancel_event is not None and cancel_event.is_set():raise ProcessCancelled('cancelled')
   remaining=deadline-time.monotonic()
   if remaining<=0:raise ValueError('response drain incomplete')
   if rt.is_alive():rt.join(timeout=min(remaining,.05))
   if wt is not None and wt.is_alive():wt.join(timeout=min(max(0,deadline-time.monotonic()),.05))
  if overflow.is_set() or read_error.is_set() or write_error.is_set():raise ValueError('response budget or transport')
  return bytes(data),rc
 except BaseException:
  stop()
  if proc.poll() is None:
   try:proc.wait(timeout=2)
   except subprocess.TimeoutExpired:stop()
  raise
 finally:
  # Threads are daemons only as a platform fallback. Never block on closing
  # an I/O buffer owned by a thread that could not be joined.
  rt.join(timeout=1)
  if wt is not None:wt.join(timeout=1)
  if not rt.is_alive():proc.stdout.close()
  if wt is not None and not wt.is_alive() and not proc.stdin.closed:proc.stdin.close()

def bounded(argv,request=None,timeout=45):
 raw,rc=bounded_process(argv,request,timeout)
 if rc not in (0,2) or not raw:raise ValueError('unusable response')
 return strict(raw),rc

def observation(v,java=False):
 if not isinstance(v,dict):raise ValueError('bad observation')
 prefix='java' if java else 'source';fam=v.get('family');role=v.get('role');ctx=v.get('context');certainty=v.get('certainty')
 if fam not in VOCAB[prefix+'Families'] or role not in VOCAB[prefix+'Roles'] or ctx not in VOCAB[prefix+'Contexts']:raise ValueError('invalid closed observation vocabulary')
 if certainty not in ('definite','definite-static','possible','unknown','unsupported'):raise ValueError('invalid certainty')
 # Only static certainty categories, never runtime/deployment.
 certainty={'definite':'definite-static','definite-static':'definite-static','possible':'possible','unknown':'unknown','unsupported':'unknown'}.get(certainty,'unknown')
 origin='source-only';out={'family':fam,'role':role,'certainty':certainty,'origin':origin,'context':ctx}
 if java:pos=v.get('start',{});line=pos.get('line');column=pos.get('column');end=v.get('end',{})
 else:line=v.get('line');column=v.get('column');end={}
 if coord(line) and coord(column):out.update(line=line,column=column)
 if coord(end.get('line')) and coord(end.get('column')) and coord(line) and (end['line'],end['column'])>=(line,column):out.update(endLine=end['line'],endColumn=end['column'])
 return out

def source_rows(files,python,experimental):
 if not files:return []
 node=shutil.which('node')
 if not node:return [file_row(f,'unavailable','native-node-loader-unavailable') for f in files]
 try:
  q,rc=bounded([node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/pq-test-register.mjs').as_uri(),str(ROOT/'scripts/depth-source-driver.mjs'),python or ''],{'version':1,'files':files,'experimentalAwaitedLiteralImport':experimental},timeout=60)
  if set(q)!={'version','files','parserAvailability'} or type(q['version']) is not int or q['version']!=1:raise ValueError('adapter version')
  avail=q['parserAvailability']
  if set(avail)!={'python','javascriptTypescript'} or any(type(v) is not bool for v in avail.values()):raise ValueError('availability')
  rr=q['files'];by={r['ordinal']:r for r in rr};out=[]
  if len(rr)!=len(by) or set(by)!={f['ordinal'] for f in files}:raise ValueError('membership')
  for f in files:
   r=by[f['ordinal']]
   if set(r)!={'ordinal','sha256','status','parserParsed','reasonCodes','observations'} or type(r['ordinal']) is not int or r['sha256']!=f['sha256'] or r['status'] not in STATES or type(r['parserParsed']) is not bool or len(r['observations'])>4096:raise ValueError('response validation')
   obs=[observation(v) for v in r['observations']];reason=[source_reason(v) for v in r['reasonCodes']][:12]
   if r['parserParsed'] and not avail['python' if f['language']=='python' else 'javascriptTypescript']:raise ValueError('missing parser contradiction')
   if r['status']=='parsed' and (not r['parserParsed'] or reason) or r['status']!='parsed' and not reason or not r['parserParsed'] and obs or r['status'] not in ('parsed','partial') and (r['parserParsed'] or obs):raise ValueError('contradictory status')
   out.append({**file_row(f,r['status'],None,r['parserParsed'],obs),'reasonCodes':reason})
  if (rc==0)!=all(r['status']=='parsed' for r in out):raise ValueError('exit contradiction')
  return out
 except (OSError,subprocess.SubprocessError,ValueError,KeyError,TypeError,AttributeError):return [file_row(f,'partial','invalid-native-adapter-response') for f in files]

def java_rows(files,manifest,root,java):
 if not files:return []
 if not (ROOT/'scripts/java-depth-scan.py').is_file():return [file_row(f,'unsupported','java-adapter-not-installed') for f in files]
 with tempfile.TemporaryDirectory(prefix='depth-java-adapter-') as td:
  p=Path(td);m=p/'members.json';o=p/'output.json';doc={'version':1,'files':[{k:f[k] for k in ('path','sha256')} for f in files]}
  if 'syntheticProfile' in manifest:doc['syntheticProfile']=manifest['syntheticProfile']
  m.write_text(json.dumps(doc));args=[sys.executable,'-I','-S','-B',str(ROOT/'scripts/java-depth-scan.py'),'--enable-java-source','--manifest',str(m),'--data-root',str(root),'--output',str(o)]
  if java:args+=['--java',java]
  try:
   _,rc=bounded_process(args,timeout=90,output_limit=65536)
   if rc not in (0,2) or not o.is_file() or o.stat().st_size>MAX_REPORT:raise ValueError('invalid response')
   x=strict(o.read_bytes());
   if type(x.get('version')) is not int or x['version']!=1 or x.get('adapter')!='java-source-only' or x.get('status') not in ('parsed','partial','parser-unavailable'):raise ValueError('java header')
   rr=x['files'];by={v['ordinal']:v for v in rr};out=[]
   if len(by)!=len(rr) or len(by)!=len(files):raise ValueError('membership')
   for i,f in enumerate(files,1):
    v=by[i]
    if set(v)!={'ordinal','sha256','status','reasonCodes','observations'} or type(v['ordinal']) is not int or v['ordinal']!=i or v['sha256']!=f['sha256'] or v['status'] not in ('parsed','partial','parse-error','parser-unavailable','timeout','canceled','invalid-response','worker-error') or not isinstance(v['observations'],list) or len(v['observations'])>2048 or v['status'] not in ('parsed','partial') and v['observations']:raise ValueError('identity or contradictory java row')
    status={'parsed':'parsed','partial':'partial','parser-unavailable':'unavailable','parse-error':'partial','timeout':'partial','canceled':'partial','invalid-response':'partial','worker-error':'partial'}.get(v['status'],'partial');reasons=[source_reason(t) for t in v.get('reasonCodes',[])][:12];obs=[observation(t,True) for t in v['observations']]
    parsed=status=='parsed' or bool(obs)
    if status=='parsed' and reasons:raise ValueError('java reason contradiction')
    if status!='parsed' and not reasons:raise ValueError('java incomplete without reason')
    if status in ('unavailable','rejected','unsupported') and obs:raise ValueError('contradictory status')
    out.append({**file_row(f,status,None,parsed,obs),'reasonCodes':reasons})
   co=x.get('coverage',{});expected={'requestedFiles':len(rr),'parsedFiles':sum(v['status']=='parsed' for v in rr),'partialFiles':sum(v['status'] not in ('parsed','parser-unavailable') for v in rr),'unavailableFiles':sum(v['status']=='parser-unavailable' for v in rr),'observations':sum(len(v['observations']) for v in rr)}
   if co!=expected or (rc==0)!=(x['status']=='parsed') or (x['status']=='parsed')!=all(r['status']=='parsed' for r in out):raise ValueError('java exit/status contradiction')
   return out
  except (OSError,subprocess.SubprocessError,ValueError,KeyError,TypeError,AttributeError):return [file_row(f,'partial','invalid-java-adapter-response') for f in files]

def settings_rows(files,manifest):
 if not files:return None
 worker=ROOT/'src/lib/python-settings-context.py'
 if not worker.is_file():return {'status':'unavailable','reasonCodes':['settings-adapter-not-installed'],'files':0,'requestedFiles':len(files),'admittedFiles':0,'parsedPythonFiles':0,'appliedConfigFiles':0,'settingsCounts':{},'frameworkCounts':{}}
 try:
  req={'version':1,'files':[{k:f[k] for k in ('path','source')} for f in files]}
  for k in ('selection','profiles'):
   if k in manifest:req[k]=manifest[k]
  x,rc=bounded([sys.executable,'-I','-B',str(worker),'--settings-context-v1','--redact'],req)
  if type(x.get('version')) is not int or x['version']!=1 or x['status'] not in ('complete','partial','rejected') or (rc==0)!=(x['status']=='complete'):raise ValueError('status')
  fr=x.get('files');co=x.get('coverage',{})
  if x['status']=='rejected':
   if fr!=[] or any(co.get(k)!=0 for k in ('admittedFiles','parsedPythonFiles','appliedConfigFiles','frameworkRecords','settingRecords')) or x.get('settings')!=[] or x.get('frameworks')!=[] or not x.get('reasons'):raise ValueError('contradictory rejected settings envelope')
   return {'status':'rejected','reasonCodes':[source_reason(v) for v in x['reasons']][:32],'files':0,'requestedFiles':len(files),'admittedFiles':0,'parsedPythonFiles':0,'appliedConfigFiles':0,'settingsCounts':{},'frameworkCounts':{}}
  if not isinstance(fr,list) or len(fr)!=len(files) or {v['fileId'] for v in fr}!={f'input-{i}' for i in range(1,len(files)+1)} or co.get('admittedFiles')!=len(files):raise ValueError('settings membership')
  if x['status']=='complete' and any(v.get('status') not in ('parsed','parsed-selected-config','admitted-data-unselected') for v in fr):raise ValueError('settings incomplete file')
  # Restricted cross-adapter summary only; no source identifiers or configured values.
  if co.get('frameworkRecords')!=len(x.get('frameworks',[])) or co.get('settingRecords')!=len(x.get('settings',[])):raise ValueError('settings counter mismatch')
  settings=dict(collections.Counter(v.get('state') if v.get('state') in ('known','unknown','absent','ambiguous','unsupported','configured') else 'other-state' for v in x.get('settings',[])));frameworks=dict(collections.Counter((v.get('framework') if v.get('framework') in VOCAB['settingsFrameworks'] else 'other-framework')+':'+framework_role(v.get('role')) for v in x.get('frameworks',[])))
  return {'status':x['status'],'reasonCodes':[source_reason(v) for v in x.get('reasons',[])][:32],'files':len(x.get('files',[])),'requestedFiles':len(files),'admittedFiles':co['admittedFiles'],'parsedPythonFiles':co['parsedPythonFiles'],'appliedConfigFiles':co['appliedConfigFiles'],'settingsCounts':settings,'frameworkCounts':frameworks}
 except (OSError,subprocess.SubprocessError,ValueError,KeyError,TypeError):return {'status':'partial','reasonCodes':['invalid-settings-adapter-response'],'files':0,'requestedFiles':len(files),'admittedFiles':0,'parsedPythonFiles':0,'appliedConfigFiles':0,'settingsCounts':{},'frameworkCounts':{}}

def random_rows(files):
 if not files:return None
 worker=ROOT/'src/lib/python-random-inventory.py';base={'requestedFiles':len(files),'completeFiles':0,'partialFiles':len(files),'resolved':0,'unresolved':0,'distribution':[]}
 if not worker.is_file():return {**base,'status':'unavailable','reasonCodes':['random-adapter-not-installed']}
 if len(files)>64 or any(not re.fullmatch(r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.py',f['path']) for f in files):return {**base,'status':'partial','reasonCodes':['random-admission-limit']}
 req={'version':1,'files':[{'input':i,'path':f['path'],'source':f['source']} for i,f in enumerate(files,1)]}
 try:
  raw,rc=bounded_process([sys.executable,'-I','-S','-B',str(worker)],req,45)
  x=strict(raw)
  if set(x)!={'version','status','files','facts'} or type(x['version']) is not int or x['version']!=1 or x['status'] not in ('complete','partial','rejected') or rc not in (0,1,2) or (rc==0)!=(x['status']=='complete') or (rc==1)!=(x['status']=='rejected'):raise ValueError('random header')
  if x['status']=='rejected':
   if x['files'] or x['facts']:raise ValueError('rejected random evidence')
   return {**base,'status':'partial','reasonCodes':['random-rejected-request']}
  rr=x['files'];fs=x['facts']
  if not isinstance(rr,list) or len(rr)!=len(files) or not isinstance(fs,list) or len(fs)>4096:raise ValueError('random membership')
  for i,v in enumerate(rr,1):
   if set(v)!={'input','status','reason'} or type(v['input']) is not int or v['input']!=i or v['status'] not in ('complete','partial') or v['reason'] not in ('parsed','unresolved-operations','parse-error','analysis-budget','unsupported-context') or (v['status']=='complete')!=(v['reason']=='parsed'):raise ValueError('random file status')
  if (x['status']=='complete')!=all(v['status']=='complete' for v in rr):raise ValueError('random status contradiction')
  dist=collections.Counter();seen=set()
  for f in fs:
   if set(f)!={'input','line','column','family','provider','role','state','reason','conditional'} or type(f['input']) is not int or not 1<=f['input']<=len(files) or not coord(f['line']) or not coord(f['column']) or f['family']!='random-source' or f['provider'] not in ('secrets','os','unknown') or f['role'] not in ('token-bytes','token-hex','token-urlsafe','random-bytes','unknown') or f['state'] not in ('resolved','unresolved') or type(f['conditional']) is not bool or f['reason'] not in ('exact-import','unsupported-scope','star-import','global-or-nonlocal','rebound-or-shadowed','conditional-import','foreign-or-shadowed','import-order-unknown','local-module-collision','dynamic-context','provider-escape-or-mutation','unbound-provider','not-callable-provider','provider-method-mismatch','dynamic-receiver','dynamic-member'):raise ValueError('random fact')
   if f['state']=='resolved' and (f['reason']!='exact-import' or f['provider']=='unknown' or f['role']=='unknown' or f['provider']=='secrets' and f['role']=='random-bytes' or f['provider']=='os' and f['role']!='random-bytes') or f['state']=='unresolved' and (f['provider']!='unknown' or f['role']!='unknown' or f['reason']=='exact-import'):raise ValueError('random authority')
   row=rr[f['input']-1];source=files[f['input']-1]['source'].replace('\r\n','\n').replace('\r','\n').split('\n')
   if row['reason'] in ('parse-error','analysis-budget') or row['status']=='complete' and f['state']=='unresolved' or f['line']>len(source):raise ValueError('contradictory random file or coordinate')
   encoded=source[f['line']-1].encode('utf-16-le');offset=(f['column']-1)*2
   if offset>=len(encoded):raise ValueError('random coordinate outside source')
   encoded[:offset].decode('utf-16-le','strict')
   k=(f['input'],f['line'],f['column'])
   if k in seen:raise ValueError('duplicate random fact')
   seen.add(k);dist[(f['provider'],f['role'],f['state'])]+=1
  complete=sum(v['status']=='complete' for v in rr);resolved=sum(v['state']=='resolved' for v in fs);unresolved=len(fs)-resolved
  if unresolved and x['status']=='complete':raise ValueError('random uncertainty contradiction')
  return {**base,'status':x['status'],'completeFiles':complete,'partialFiles':len(files)-complete,'resolved':resolved,'unresolved':unresolved,'reasonCodes':[] if x['status']=='complete' else ['random-source-analysis-partial'],'distribution':[{'provider':k[0],'role':k[1],'state':k[2],'count':n} for k,n in sorted(dist.items())]}
 except (ValueError,TypeError,KeyError,OSError,UnicodeError,subprocess.SubprocessError):return {**base,'status':'partial','reasonCodes':['invalid-random-adapter-response']}

def go_reason():
 exe=shutil.which('go')
 if not exe:return 'native-go-tool-unavailable'
 try:
  raw,rc=bounded_process([exe,'version'],timeout=3,output_limit=65536)
  if rc==0 and re.fullmatch(rb'go version go[0-9][0-9.]+[^\r\n]*\r?\n?',raw):return 'native-go-parser-adapter-not-implemented'
 except (OSError,subprocess.SubprocessError,ValueError):pass
 return 'native-go-tool-unavailable'

def report(rows,settings=None,redact=False,reason=None,options=None,random=None):
 coverage={};distribution=collections.Counter();total=0
 for r in rows:
  lang=r['language'];c=coverage.setdefault(lang,{'requested':0,'parserParsed':0,'parsed':0,'partial':0,'unavailable':0,'unsupported':0,'disabled':0,'rejected':0,'observations':0});c['requested']+=1;c['parserParsed']+=r['parserParsed'];c[r['status']]+=1;c['observations']+=len(r['observations']);total+=len(r['observations']);
  for v in r['observations']:distribution[(lang,v['family'],v['role'],v['certainty'])]+=1
 complete=bool(rows) and all(v['status']=='parsed' for v in rows) and (settings is None or settings['status']=='complete') and (random is None or random['status']=='complete') and reason is None
 fingerprint=sha(json.dumps(options or {},sort_keys=True,separators=(',',':')).encode());o={'version':1,'adapter':'depth-source-only','optionsSha256':fingerprint,'disclosure':'restricted' if redact else 'local','status':'complete' if complete else 'rejected' if reason else 'partial','reasonCodes':[reason] if reason else [],'coverage':coverage,'observations':total,'distribution':[dict(language=k[0],family=k[1],role=k[2],certainty=k[3],count=n) for k,n in sorted(distribution.items())],'files':rows,'settings':settings,'random':random,'readiness':None,'score':None,'deploymentEvidence':'not-collected','humanReview':'pending'}
 if redact:o['files']=[{k:v for k,v in r.items() if k not in ('sha256','observations')}|{'observationCount':len(r['observations'])} for r in rows]
 return o

def validate_report(x):
 required={'version','adapter','optionsSha256','disclosure','status','reasonCodes','coverage','observations','distribution','files','settings','random','readiness','score','deploymentEvidence','humanReview'}
 if not isinstance(x,dict) or set(x)!=required or type(x['version']) is not int or x['version']!=1 or x['adapter']!='depth-source-only' or x['readiness'] is not None or x['score'] is not None or x['deploymentEvidence']!='not-collected' or x['humanReview']!='pending' or not re.fullmatch('[0-9a-f]{64}',str(x['optionsSha256'])):raise ValueError('incompatible report')
 if x['disclosure'] not in ('local','restricted') or x['status'] not in ('complete','partial','rejected') or not isinstance(x['reasonCodes'],list) or not isinstance(x['files'],list) or len(x['files'])>MAX_FILES:raise ValueError('report header')
 local=x['disclosure']=='local';coverage={};observed=collections.Counter();total=0
 for i,r in enumerate(x['files'],1):
  keys={'ordinal','language','status','parserParsed','reasonCodes'}|({'sha256','observations'} if local else {'observationCount'})
  if set(r)!=keys or type(r['ordinal']) is not int or r['ordinal']!=i or r['language'] not in set(LANG.values())|{'other'} or r['status'] not in STATES or type(r['parserParsed']) is not bool or not isinstance(r['reasonCodes'],list):raise ValueError('file row')
  if local:
   if not re.fullmatch('[0-9a-f]{64}',str(r['sha256'])) or not isinstance(r['observations'],list) or len(r['observations'])>4096:raise ValueError('file evidence')
   count=len(r['observations'])
   for o in r['observations']:
    if set(o)-{'family','role','certainty','origin','context','line','column','endLine','endColumn'} or not {'family','role','certainty','origin','context'}<=set(o):raise ValueError('observation shape')
    prefix='java' if r['language']=='java' else 'source';fam=o['family'];role=o['role'];ctx=o['context'];certainty=o['certainty']
    if fam not in VOCAB[prefix+'Families'] or role not in VOCAB[prefix+'Roles'] or ctx not in VOCAB[prefix+'Contexts'] or certainty not in ('definite-static','possible','unknown') or o['origin']!='source-only':raise ValueError('observation vocabulary')
    if any(k in o and not coord(o[k]) for k in ('line','column','endLine','endColumn')) or ('line' in o)!=('column' in o) or ('endLine' in o)!=('endColumn' in o):raise ValueError('observation position')
    observed[(r['language'],fam,role,certainty)]+=1
  else:
   count=r['observationCount']
   if type(count) is not int or not 0<=count<=4096:raise ValueError('observation count')
  if r['status']=='parsed' and (not r['parserParsed'] or r['reasonCodes']) or r['status']=='partial' and not r['reasonCodes'] or r['status'] not in ('parsed','partial') and (r['parserParsed'] or count) or not r['parserParsed'] and count:raise ValueError('contradictory file status')
  c=coverage.setdefault(r['language'],{'requested':0,'parserParsed':0,'parsed':0,'partial':0,'unavailable':0,'unsupported':0,'disabled':0,'rejected':0,'observations':0});c['requested']+=1;c['parserParsed']+=r['parserParsed'];c[r['status']]+=1;c['observations']+=count;total+=count
 if not isinstance(x['coverage'],dict) or any(not isinstance(v,dict) or any(type(n) is not int or n<0 for n in v.values()) for v in x['coverage'].values()) or x['coverage']!=coverage or type(x['observations']) is not int or x['observations']!=total:raise ValueError('coverage counter mismatch')
 distro={};bylang=collections.Counter()
 if not isinstance(x['distribution'],list):raise ValueError('distribution')
 for v in x['distribution']:
  if set(v)!={'language','family','role','certainty','count'} or v['language'] not in coverage or type(v['count']) is not int or v['count']<1:raise ValueError('distribution row')
  prefix='java' if v['language']=='java' else 'source'
  if v['family'] not in VOCAB[prefix+'Families'] or v['role'] not in VOCAB[prefix+'Roles'] or v['certainty'] not in ('definite-static','possible','unknown'):raise ValueError('distribution vocabulary')
  k=(v['language'],v['family'],v['role'],v['certainty'])
  if k in distro:raise ValueError('duplicate distribution')
  distro[k]=v['count'];bylang[v['language']]+=v['count']
 if any(bylang[k]!=v['observations'] for k,v in coverage.items()) or local and distro!=dict(observed):raise ValueError('distribution counter mismatch')
 settings=x['settings'];settings_complete=settings is None or isinstance(settings,dict) and settings.get('status')=='complete'
 if settings is not None and (not isinstance(settings,dict) or set(settings)!={'status','reasonCodes','files','requestedFiles','admittedFiles','parsedPythonFiles','appliedConfigFiles','settingsCounts','frameworkCounts'} or settings['status'] not in ('complete','partial','rejected','unavailable') or any(type(settings[k]) is not int or settings[k]<0 for k in ('files','requestedFiles','admittedFiles','parsedPythonFiles','appliedConfigFiles')) or settings['files']!=settings['admittedFiles'] or settings['admittedFiles']>settings['requestedFiles'] or settings['parsedPythonFiles']+settings['appliedConfigFiles']>settings['admittedFiles']):raise ValueError('settings report')
 random=x['random'];random_complete=random is None or isinstance(random,dict) and random.get('status')=='complete'
 if random is not None:
  if random.get('requestedFiles')!=coverage.get('python',{}).get('requested',0):raise ValueError('random admission mismatch')
  if set(random)!={'status','reasonCodes','requestedFiles','completeFiles','partialFiles','resolved','unresolved','distribution'} or random['status'] not in ('complete','partial','unavailable') or any(type(random[k]) is not int or random[k]<0 for k in ('requestedFiles','completeFiles','partialFiles','resolved','unresolved')) or random['requestedFiles']!=random['completeFiles']+random['partialFiles'] or (random['status']=='complete')!=(random['partialFiles']==0):raise ValueError('random coverage')
  rd=collections.Counter();seen=set()
  for v in random['distribution']:
   if set(v)!={'provider','role','state','count'} or v['provider'] not in ('secrets','os','unknown') or v['role'] not in ('token-bytes','token-hex','token-urlsafe','random-bytes','unknown') or v['state'] not in ('resolved','unresolved') or type(v['count']) is not int or v['count']<1:raise ValueError('random distribution')
   if v['state']=='resolved' and (v['provider']=='unknown' or v['role']=='unknown' or v['provider']=='secrets' and v['role']=='random-bytes' or v['provider']=='os' and v['role']!='random-bytes') or v['state']=='unresolved' and (v['provider']!='unknown' or v['role']!='unknown'):raise ValueError('random distribution authority')
   k=(v['provider'],v['role'],v['state'])
   if k in seen:raise ValueError('duplicate random distribution')
   seen.add(k);rd[v['state']]+=v['count']
  if rd['resolved']!=random['resolved'] or rd['unresolved']!=random['unresolved'] or random['status']=='complete' and random['unresolved']:raise ValueError('random counters')
 complete=bool(x['files']) and all(r['status']=='parsed' for r in x['files']) and settings_complete and random_complete and not x['reasonCodes']
 if (x['status']=='complete')!=complete or x['status']=='rejected' and x['files']:raise ValueError('global status contradiction')
 return distro

def compare(a,b):
 x,y=validate_report(a),validate_report(b)
 comparable=a['status']==b['status']=='complete' and a['optionsSha256']==b['optionsSha256'] and a['disclosure']==b['disclosure'] and [(r['ordinal'],r['language']) for r in a['files']]==[(r['ordinal'],r['language']) for r in b['files']]
 ra=a.get('random');rb=b.get('random');rrows=[]
 if ra is not None and rb is not None:
  cr=bool(comparable and ra['status']==rb['status']=='complete');u={(v['provider'],v['role'],v['state']):v['count'] for v in ra['distribution']};w={(v['provider'],v['role'],v['state']):v['count'] for v in rb['distribution']}
  rrows=[{'provider':k[0],'role':k[1],'state':k[2],'before':u.get(k,0),'after':w.get(k,0),'delta':w.get(k,0)-u.get(k,0) if cr else None} for k in sorted(set(u)|set(w))]
 return {'version':1,'comparison':'depth-static-distribution','randomRows':rrows,'coverageComparable':comparable,'scope':'structural same admission shape and mode; source identity and execution not verified','direction':'not-assessed','readiness':None,'rows':[{'language':k[0],'family':k[1],'role':k[2],'certainty':k[3],'before':x.get(k,0),'after':y.get(k,0),'delta':y.get(k,0)-x.get(k,0) if comparable else None} for k in sorted(set(x)|set(y))]}

def read_report(p):
 with p.open('rb') as f:raw=f.read(MAX_REPORT+1)
 if len(raw)>MAX_REPORT:raise ValueError('report budget')
 return strict(raw)

def save(out,data):
 if not out.is_absolute() or out.parent.resolve()!=out.parent or out.exists() or out.is_symlink():raise ValueError('output must be fresh absolute path')
 b=(json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode()
 if len(b)>MAX_REPORT:raise ValueError('report budget')
 with out.open('xb') as f:f.write(b)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--manifest',type=Path);p.add_argument('--data-root',type=Path);p.add_argument('--output',type=Path,required=True);p.add_argument('--enable-python-source',action='store_true');p.add_argument('--enable-js-source',action='store_true');p.add_argument('--enable-java-source',action='store_true');p.add_argument('--enable-python-settings',action='store_true');p.add_argument('--enable-python-random',action='store_true');p.add_argument('--experimental-awaited-literal-import',action='store_true');p.add_argument('--python');p.add_argument('--java');p.add_argument('--redact',action='store_true');p.add_argument('--compare',nargs=2,type=Path);a=p.parse_args()
 if a.compare:
  try:
   if a.output.is_relative_to(ROOT):raise ValueError('outside output needed')
   o=compare(*(read_report(v) for v in a.compare));save(a.output,o);return 0 if o['coverageComparable'] else 2
  except (OSError,ValueError,TypeError,KeyError):return 2
 try:
  if not a.manifest or not a.data_root or a.output.is_relative_to(a.data_root) or a.output.is_relative_to(ROOT):raise ValueError('outside output needed')
  manifest,files=admit(a.manifest,a.data_root);rows=[];native=[];java=[];settings=[];go_state=None
  for f in files:
   lang=f['language']
   if lang=='python' and a.enable_python_source or lang in ('javascript','typescript') and a.enable_js_source:native.append(f)
   elif lang=='java' and a.enable_java_source:java.append(f)
   elif lang=='go':
    if go_state is None:go_state=go_reason()
    rows.append(file_row(f,'unavailable' if go_state.endswith('unavailable') else 'unsupported',go_state))
   elif lang=='config':rows.append(file_row(f,'unsupported','configuration-not-operation-inventory'))
   elif lang=='other':rows.append(file_row(f,'unsupported','unsupported-source-language'))
   else:rows.append(file_row(f,'disabled','explicit-opt-in-required'))
   if a.enable_python_settings and lang in ('python','config'):settings.append(f)
  rows+=source_rows(native,(a.python or sys.executable) if a.enable_python_source else None,a.experimental_awaited_literal_import);rows+=java_rows(java,manifest,a.data_root,a.java)
  s=settings_rows(settings,manifest);random=random_rows([f for f in files if f['language']=='python']) if a.enable_python_random else None;rows.sort(key=lambda x:x['ordinal'])
  if len(rows)!=len(files) or [r['ordinal'] for r in rows]!=list(range(1,len(files)+1)):raise ValueError('partial adapter membership')
  options={'python':a.enable_python_source,'js':a.enable_js_source,'java':a.enable_java_source,'settings':a.enable_python_settings,'random':a.enable_python_random,'experimentalAwaitedLiteralImport':a.experimental_awaited_literal_import,'syntheticSelection':manifest.get('selection'),'syntheticProfiles':manifest.get('profiles'),'syntheticJavaProfile':manifest.get('syntheticProfile')};o=report(rows,s,a.redact,options=options,random=random);validate_report(o);save(a.output,o);return 0 if o['status']=='complete' else 2
 except (OSError,UnicodeError,ValueError,TypeError,KeyError):
  try:
   if not a.output.is_relative_to(ROOT) and (not a.data_root or not a.output.is_relative_to(a.data_root)):save(a.output,report([],redact=a.redact,reason='invalid-or-unusable-request'))
  except (OSError,ValueError):pass
  return 2
if __name__=='__main__':sys.exit(main())

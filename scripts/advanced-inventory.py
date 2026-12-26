"""Offline opt-in source inventory/CBOM. Only explicit digest-checked manifest inputs."""
import argparse,hashlib,json,os,re,runpy,secrets,shutil,sys,stat,subprocess
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
M=runpy.run_path(str(ROOT/'scripts/xxl/inventory_model.py'));D=runpy.run_path(str(ROOT/'scripts/depth-inventory.py'));W=runpy.run_path(str(ROOT/'scripts/xxl/review_workflow.py'))
RESERVED={'evaluation','holdout','holdouts','reserved','reservation','reservations','reservation-metadata','private-review','private-reviews','review-drafts','human-labels','evaluation-freeze','.private','.git','.agents','.codex','.env','.aws','.ssh','node_modules'}
def excluded(p):return p.casefold() in RESERVED or bool(re.match(r'^(?:holdout|reserved|reservation|evaluation-freeze|private-review|human-labels)(?:[-_.]|$)',p,re.I)) or p.casefold().startswith('.env.')
def safe_name(s):
 return type(s)is str and 0<len(s)<=1024 and not s.startswith('/') and '\\' not in s and ':' not in s and not any(ord(c)<32 or 127<=ord(c)<=159 or 0xd800<=ord(c)<=0xdfff for c in s) and all(p not in ('','.','..') and not excluded(p) and not p.endswith((' ','.')) and not re.match(r'^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:[.]|$)',p,re.I) for p in s.split('/'))
def read_bounded_file(path,limit):
 require(path.is_absolute() and all(p not in ('.','..') and not excluded(p) for p in path.parts),'excluded or nonabsolute input')
 # Open each component relative to an already admitted directory, never follow a symlink.
 if os.name!='nt' and hasattr(os,'O_NOFOLLOW') and os.open in os.supports_dir_fd:
  parts=path.parts;fd=os.open(parts[0],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
   for part in parts[1:-1]:
    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);os.close(fd);fd=child
   leaf=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|getattr(os,'O_NONBLOCK',0),dir_fd=fd)
  finally:os.close(fd)
 else:
  # Conservative fallback, actual platform-specific race guarantee not claimed.
  require(path.resolve()==path and not path.is_symlink() and all(not p.is_symlink() for p in path.parents),'symlink input')
  leaf=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
 with os.fdopen(leaf,'rb') as f:
  info=os.fstat(f.fileno());require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=limit,'input budget/nonregular')
  raw=f.read(limit+1)
 require(len(raw)<=limit,'input budget');return raw
def admit(manifest,root):
 # Reject reserved path references from the explicit manifest before any file is opened.
 raw=read_bounded_file(manifest,1024*1024)
 require(len(raw)<=1024*1024,'manifest budget');obj=D['strict'](raw)
 require(exact(obj,('version','files')) and type(obj['version'])is int and obj['version']==1 and type(obj['files'])is list and 0<len(obj['files'])<=128,'manifest format')
 require(all(type(f)is dict and set(f)=={'path','sha256'} and safe_name(f['path']) for f in obj['files']),'manifest path')
 require(root.is_absolute() and root.resolve()==root and root.is_dir(),'root')
 require(not any(excluded(p) for p in root.parts),'root excluded')
 files=[];seen=set();physical=set();total=0
 for i,f in enumerate(obj['files'],1):
  name=f['path'];require(name.casefold() not in seen and type(f['sha256'])is str and re.fullmatch('[0-9a-f]{64}',f['sha256']),'member identity');seen.add(name.casefold())
  data,info=D['read_member'](root,name);identity=(info.st_dev,info.st_ino);require(not info.st_ino or identity not in physical,'duplicate physical member');physical.add(identity)
  total+=len(data);require(total<=D['MAX_TOTAL'] and len(data)<=D['MAX_FILE'] and hashlib.sha256(data).hexdigest()==f['sha256'],'digest or budget')
  files.append({'ordinal':i,'path':name,'sha256':f['sha256'],'language':D['LANG'].get(PurePosixPath(name).suffix.lower(),'other'),'source':data.decode('utf8','strict')})
 return files
require=M['require'];exact=M['exact']
def output(dest,obj):
 require(dest.is_absolute() and not any(v in ('.','..') or excluded(v) for v in dest.parts) and not dest.is_relative_to(ROOT),'exclusive external output')
 data=(M['canonical'](obj)+'\n').encode()
 require(len(data)<=16*1024*1024,'output budget')
 # A complete, private, exclusive same-directory temp is published by hard
 # link only. Existing paths cannot be overwritten. No durability guarantee:
 # the parent hierarchy, ACL inheritance and other writers must be trusted.
 relative=os.name!='nt'
 if relative:
  require(hasattr(os,'O_NOFOLLOW') and {os.open,os.link,os.stat,os.unlink}<=os.supports_dir_fd and os.stat in os.supports_follow_symlinks and os.link in os.supports_follow_symlinks,'safe publication unavailable')
 parent=dest.parent
 directory=None;leaf=None;temp=None;owned=None;primary=None
 def identity(info):
  return (info.st_dev,info.st_ino)
 def path_info(name):
  if relative:return os.stat(name,dir_fd=directory,follow_symlinks=False)
  return os.lstat(parent/name)
 def check_parent(original):
  require(parent.resolve(strict=True)==parent and all(not p.is_symlink() for p in (parent,*parent.parents)),'linked output parent')
  current=os.lstat(parent)
  require(stat.S_ISDIR(current.st_mode) and current.st_ino and identity(current)==identity(original),'changed output parent')
  if relative:require(current.st_uid==os.geteuid() and not current.st_mode&0o022,'untrusted output parent')
 def current_owned():
  try:info=path_info(temp)
  except FileNotFoundError:return None
  require(stat.S_ISREG(info.st_mode) and info.st_ino and identity(info)==identity(owned),'changed temporary identity')
  return info
 def close_leaf():
  nonlocal leaf
  fd,leaf=leaf,None
  if fd is not None:os.close(fd)
 def close_directory():
  nonlocal directory
  fd,directory=directory,None
  if fd is not None:os.close(fd)
 def clean_owned():
  if owned is None:return
  if current_owned() is None:return
  if relative:os.unlink(temp,dir_fd=directory)
  else:
   check_parent(initial_parent)
   os.unlink(parent/temp)
 try:
  if relative:
   parts=parent.parts
   directory=os.open(parts[0],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
   for part in parts[1:]:
    child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
    old,directory=directory,child
    os.close(old)
   initial_parent=os.fstat(directory)
  else:initial_parent=os.lstat(parent)
  check_parent(initial_parent)
  for _ in range(8):
   candidate='.qs-private-'+secrets.token_hex(16)+'-output.tmp'
   if candidate==dest.name or os.name=='nt' and candidate.casefold()==dest.name.casefold():continue
   flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_BINARY',0)
   try:
    if relative:leaf=os.open(candidate,flags,0o600,dir_fd=directory)
    else:leaf=os.open(parent/candidate,flags,0o600)
   except FileExistsError:continue
   temp=candidate
   info=os.fstat(leaf)
   require(stat.S_ISREG(info.st_mode) and info.st_ino and info.st_nlink==1,'temporary identity unavailable')
   owned=info
   if relative:require(not info.st_mode&0o077,'nonprivate temporary')
   break
  require(leaf is not None and owned is not None,'temporary collisions exhausted')
  remaining=memoryview(data)
  while remaining:
   n=os.write(leaf,remaining)
   require(0<n<=len(remaining),'incomplete output write')
   remaining=remaining[n:]
  written=os.fstat(leaf)
  require(identity(written)==identity(owned) and written.st_size==len(data),'incomplete output bytes')
  close_leaf()
  check_parent(initial_parent)
  verified=current_owned()
  require(verified is not None and verified.st_size==len(data) and verified.st_nlink==1,'temporary unavailable')
  if relative:require(not verified.st_mode&0o077,'nonprivate temporary')
  try:
   if relative:os.link(temp,dest.name,src_dir_fd=directory,dst_dir_fd=directory,follow_symlinks=False)
   else:os.link(parent/temp,dest,follow_symlinks=False)
  except NotImplementedError as error:raise OSError('exclusive publication unavailable') from None
 except BaseException as error:
  primary=error
  raise
 finally:
  cleanup_error=None
  for cleanup in (close_leaf,clean_owned,close_directory):
   try:cleanup()
   except BaseException as error:
    if cleanup_error is None:cleanup_error=error
  if cleanup_error is not None and primary is None:raise cleanup_error
def read_report(p):
 raw=read_bounded_file(p,16*1024*1024)
 require(len(raw)<=16*1024*1024,'report budget')
 x=D['strict'](raw);require(type(x)is dict,'report object')
 if x.get('kind')=='quantumsafe-native-cbom':return M['read_cbom'](x)['inventory']
 return M['validate'](x)
def source_sites(files):
 # Precompute source line lengths in UTF-16 units lazily by ordinal. Python
 # treats CR/LF only as line separators; JS additionally uses U+2028/2029.
 by={f['ordinal']:f for f in files};cache={};encoded={}
 def valid(ref):
  try:
   if type(ref['ordinal'])is not int or type(ref['line'])is not int or type(ref['column'])is not int:return False
   i=ref['ordinal'];f=by[i]
   if i not in cache:
    src=f['source'].replace('\r\n','\n').replace('\r','\n')
    if f['language'] in ('javascript','typescript'):src=src.replace('\u2028','\n').replace('\u2029','\n')
    cache[i]=src.split('\n')
   lines=cache[i]
   if not 1<=ref['line']<=len(lines) or ref['column']<1:return False
   k=(i,ref['line']);line=encoded.get(k)
   if line is None:line=encoded[k]=lines[ref['line']-1].encode('utf-16-le','strict')
   offset=(ref['column']-1)*2
   # UTF-16 little-endian low surrogate at the offset is inside a
   # supplementary character, not an independent source anchor.
   return offset<len(line) and not 0xdc<=line[offset+1]<=0xdf
  except (KeyError,TypeError,ValueError,UnicodeError):return False
 return valid

def pq_facts(result,files):
 # Do not trust raw labels or operation state from a child without closed vocab validation.
 require(exact(result,('status','facts','reasons')) and result['status'] in ('bounded','partial','failed','unsupported','unavailable') and type(result['facts'])is list and len(result['facts'])<=4096 and type(result['reasons'])is list,'PQ envelope')
 if result['status'] not in ('bounded','partial'):require(not result['facts'],'PQ status contradiction')
 by={f['ordinal']:f for f in files};rows=[];valid_site=source_sites(files)
 for fact in result['facts']:
  require(exact(fact,('input','line','column','provider','provenance','family','parameter','operation','state','reason')) and type(fact['input'])is int and fact['input'] in by and fact['provider'] in ('node-crypto','python-cryptography','experimental','unknown') and fact['family'] in ('ML-KEM','ML-DSA','SLH-DSA','hybrid','legacy','generic','unknown') and fact['state'] in ('text','import','configured','resolved','operation-unknown','ambiguous','unsupported'),'PQ fields')
  prov=fact['provenance'];state=fact['state'];family=fact['family'];param=None if fact['parameter']=='unknown' else fact['parameter']
  require(prov in ('documented','experimental','none') and M['family_param'](family,param),'PQ provenance')
  if state=='resolved' and prov=='documented':
   require(fact['reason']=='none' and param is not None and fact['provider'] in ('node-crypto','python-cryptography') and fact['operation'] in ('key-generation','key-import','key-export','encapsulation','decapsulation','sign','verify'),'resolved PQ contract')
   require(not(family=='ML-KEM' and fact['operation'] in ('sign','verify')) and not(family!='ML-KEM' and fact['operation'] in ('encapsulation','decapsulation')),'PQ role')
   if fact['provider']=='python-cryptography':require(param in ('ML-KEM-768','ML-KEM-1024','ML-DSA-44','ML-DSA-65','ML-DSA-87'),'Python PQ declared family')
  e='bound-call' if state=='resolved' and prov=='documented' else 'declaration' if state=='import' else 'configured' if state=='configured' else 'mention' if state=='text' else 'unknown'
  reason=None if fact['reason']=='none' else fact['reason'] if fact['reason'] in M['REASONS'] else 'unknown'
  if e=='unknown' and reason is None:reason='unknown'
  if prov=='experimental':e='unknown';reason='unsupported-provider'
  x={'ordinal':fact['input'],'line':fact['line'],'column':fact['column'],'language':by[fact['input']]['language'],'family':family,'parameter':param,'provider':fact['provider'],'operation':fact['operation'],'evidence':e,'reason':reason}
  if fact['provider'] not in ('unknown','experimental'):x['library']=fact['provider']
  M['check_fact'](x);require(valid_site(x),'PQ coordinate outside source');rows.append(x)
 return rows
def scan(files,java,root,lifecycle_details=False):
 valid_site=source_sites(files)
 def checked_fact(v):
  M['check_fact'](v);require(valid_site(v),'fact coordinate outside source')
  for k in ('key','certificate'):
   if k in v:require(valid_site(v[k]),'related coordinate outside source')
 native=[f for f in files if f['language'] in ('python','javascript','typescript')];java_files=[f for f in files if f['language']=='java'];py=[f for f in native if f['language']=='python'];js=[f for f in native if f['language']!='python']
 def valid_reason(r):return r['reason'] is None if r['status']=='parsed' else r['reason'] in M['REASONS']
 coverage={f['ordinal']:{'ordinal':f['ordinal'],'language':f['language'],'status':'unsupported' if f['language']!='go' else 'unavailable','reason':'unsupported-form' if f['language']!='go' else 'missing-parser'} for f in files};facts=[]
 def partial(fs,reason='partial-source'):
  for f in fs:
   c=coverage[f['ordinal']];c.update(status='partial' if c['status'] in ('parsed','partial') else c['status'],reason=reason if c['status'] in ('parsed','partial') else c['reason'])
 def pq(res,fs):
  try:
   rows=pq_facts(res,fs);facts.extend(rows)
   for v in rows:
    c=coverage[v['ordinal']]
    if c['status'] not in ('parsed','partial'):c.update(status='partial',reason='missing-parser')
   if res['status']!='bounded':partial(fs,'partial-source')
  except (ValueError,TypeError,KeyError):partial(fs,'unsupported-form')
 if native:
  node_pq=None;bad_native=set();native_bad_exit=False
  try:
   node=shutil.which('node');require(node,'native node absent')
   out,rc=D['bounded']([node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/pq-test-register.mjs').resolve().as_uri(),str(ROOT/'scripts/xxl/advanced-source-driver.mjs'),sys.executable],{'version':1,'files':native},timeout=100)
   native_bad_exit=rc!=0;require(not native_bad_exit,'native worker unsuccessful exit')
   require(exact(out,('version','rows','nodePq')) and type(out['version'])is int and out['version']==1,'source envelope');node_pq=out['nodePq'];require(type(out['rows'])is list and len(out['rows'])==len(native),'source rows')
   by={x['ordinal']:x for x in out['rows']};require(len(by)==len(out['rows']) and set(by)=={x['ordinal'] for x in native},'source membership')
   for f in native:
    r=by[f['ordinal']];require(exact(r,('ordinal','sha256','status','reason','facts')) and type(r['ordinal'])is int and r['sha256']==f['sha256'] and r['status'] in M['STATUSES'] and type(r['facts'])is list and len(r['facts'])<=4096,'source row')
    if not valid_reason(r):bad_native.add(f['ordinal']);coverage[f['ordinal']].update(status='partial',reason='unsupported-form');continue
    try:
     for v in r['facts']:checked_fact(v);require(v['ordinal']==f['ordinal'] and v['language']==f['language'],'fact membership')
     require(r['status'] in ('parsed','partial') or not r['facts'],'source status contradiction')
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):bad_native.add(f['ordinal']);coverage[f['ordinal']].update(status='partial',reason='unsupported-form');continue
    coverage[f['ordinal']].update(status=r['status'],reason=r['reason']);facts.extend(r['facts'])
  except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError,UnicodeError):
   # Discard all native rows on malformed response, not a partially validated prefix.
   node_pq=None
   facts=[f for f in facts if f['ordinal'] not in {x['ordinal'] for x in native}]
   for f in native:coverage[f['ordinal']].update(status='partial' if native_bad_exit else 'unavailable',reason='unsupported-form' if native_bad_exit else 'missing-parser')
  if js and node_pq is not None:
   if bad_native:
    # A malformed member row cannot lend authority to another result in
    # the same child response. Retain other valid member PQ facts only.
    try:
     require(type(node_pq)is dict and type(node_pq.get('facts'))is list,'PQ member filtering')
     known={f['ordinal'] for f in js}
     require(all(type(v)is dict and type(v.get('input'))is int and v['input'] in known for v in node_pq['facts']),'PQ invalid member')
     node_pq={**node_pq,'facts':[v for v in node_pq['facts'] if v['input'] not in bad_native]}
    except (ValueError,TypeError,KeyError):node_pq=None
   if node_pq is not None:pq(node_pq,[f for f in js if f['ordinal'] not in bad_native])
 if py:
  try:
   out,rc=D['bounded']([sys.executable,'-I','-S','-B',str(ROOT/'src/lib/python-pq-inventory.py')],{'files':[{'path':f['path'],'source':f['source'],'input':f['ordinal']} for f in py]},timeout=45);require(rc==0,'PQ worker unsuccessful exit');pq(out,py)
  except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError,UnicodeError):partial(py,'unsupported-form')
 # Native Java adapter projection preserves family/role/site but does not reveal provider authority.
 if java_files:
  try:
   rows=D['java_rows'](java_files,{'version':1},root,java)
   for r in rows:
    f=next(x for x in java_files if x['ordinal']==r['ordinal']);coverage[f['ordinal']].update(status=r['status'] if r['status'] in M['STATUSES'] else 'partial',reason=None if r['status']=='parsed' else 'partial-source')
    for o in r['observations']:
     if 'line' not in o or 'column' not in o or o['family'] not in M['FAMILIES'] or o['role'] not in M['OPERATIONS']:continue
     v={'ordinal':f['ordinal'],'line':o['line'],'column':o['column'],'language':'java','family':o['family'],'parameter':None,'provider':'unknown','operation':o['role'],'evidence':'unknown','reason':'unresolved-owner'}
     if valid_site(v):facts.append(v)
     else:partial([f],'unsupported-form')
  except (ValueError,TypeError,KeyError,OSError,subprocess.SubprocessError,RecursionError,UnicodeError):pass
 # Supplemental adapters independently prove their admitted static facts.
 def supplement(name,argv,fs,allow_config=False):
  if not fs:return
  try:
   obj,rc=D['bounded'](argv,{'version':1,'files':fs},timeout=100)
   require(rc==0,'supplement worker unsuccessful exit')
   require(exact(obj,('version','rows')) and type(obj['version'])is int and obj['version']==1 and type(obj['rows'])is list and len(obj['rows'])==len(fs),'supplement envelope')
   by={f['ordinal']:f for f in fs};seen=set();pending=[]
   for r in obj['rows']:
    require(type(r)is dict and type(r.get('ordinal'))is int and r['ordinal'] in by and r['ordinal'] not in seen and r.get('sha256')==by[r['ordinal']]['sha256'],'supplement row identity')
    seen.add(r['ordinal']);f=by[r['ordinal']]
    try:
     require(exact(r,('ordinal','sha256','status','reason','facts'),('details',)) and r['status'] in M['STATUSES'] and type(r['facts'])is list and len(r['facts'])<=4096,'supplement row')
     require(valid_reason(r) and (r['status'] in ('parsed','partial') or not r['facts']),'supplement status')
     for v in r['facts']:checked_fact(v);require(v['ordinal']==r['ordinal'] and v['language']==f['language'],'supplement membership')
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):
     pending.append((f,{'status':'partial','reason':'unsupported-form','facts':[]}));continue
    pending.append((f,r))
   require(seen==set(by),'supplement missing member')
   for f,r in pending:
    # Config is a specifically authorized, parsed metadata input; unsupported code remains partial.
    c=coverage[f['ordinal']]
    if allow_config and f['language']=='config':c.update(status=r['status'],reason=r['reason'])
    elif c['status'] in ('parsed','partial') and r['status']!='parsed' or r['facts'] and c['status'] not in ('parsed','partial'):c.update(status='partial',reason='partial-source')
    if r['facts']:facts.extend(r['facts'])
  except (ValueError,TypeError,KeyError,OSError,AttributeError,subprocess.SubprocessError,RecursionError,UnicodeError):
   partial(fs,'unsupported-form')
 protocol=ROOT/'scripts/xxl/protocol_worker.mjs'
 if protocol.is_file():
  node=shutil.which('node')
  fs=[f for f in files if f['language'] in ('python','javascript','typescript') or f['language']=='config' and f['path'].endswith('.qs-protocol.json')]
  if node:supplement('tls',[node,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(ROOT/'scripts/pq-test-register.mjs').resolve().as_uri(),str(protocol),sys.executable],fs,True)
  else:partial(fs,'missing-parser')
 keys=ROOT/'scripts/xxl/key_inventory.py'
 if keys.is_file():supplement('keys',[sys.executable,'-I','-S','-B',str(keys)]+(['--lifecycle-details'] if lifecycle_details else []),py)
 java_keys=ROOT/'scripts/xxl/java_keystore_inventory.py'
 if java_keys.is_file():supplement('java-keys',[sys.executable,'-I','-S','-B',str(java_keys)]+(['--java',java] if java else []),java_files)
 # Consolidate identical source operation identities only when metadata fields agree.
 groups={}
 for fact in facts:
  identity=tuple(fact[k] for k in ('ordinal','line','column','language','family','parameter','provider','operation','evidence','reason'))+(M['canonical'](fact.get('policy')),M['canonical'](fact.get('detail')),M['canonical'](fact.get('protocolDetail')))
  if identity not in groups:groups[identity]=fact;continue
  old=groups[identity]
  if any(k in old and old[k]!=v for k,v in fact.items() if k not in ('context','library')): # conflicting semantic metadata stays separate
   groups[identity+(M['canonical'](fact),)]=fact
  else:groups[identity]={**fact,**old}
 facts=list(groups.values())
 return M['build'](facts,[coverage[k] for k in sorted(coverage)],source_identity=M['digest']([[f['ordinal'],f['language'],f['sha256']] for f in files]))
def main():
 p=argparse.ArgumentParser(description=__doc__);sp=p.add_subparsers(dest='command',required=True)
 s=sp.add_parser('scan');s.add_argument('--manifest',type=Path,required=True);s.add_argument('--data-root',type=Path,required=True);s.add_argument('--output',type=Path,required=True);s.add_argument('--local',action='store_true');s.add_argument('--cbom',action='store_true');s.add_argument('--java');s.add_argument('--lifecycle-details',action='store_true',help='capture bounded source request intervals, never effective state')
 for c in ('export','validate','explain','review-plan'):
  s=sp.add_parser(c);s.add_argument('report',type=Path);s.add_argument('--output',type=Path,required=True)
  if c in ('export','review-plan'):s.add_argument('--local',action='store_true')
 s=sp.add_parser('review-check');s.add_argument('report',type=Path);s.add_argument('--records',type=Path,required=True);s.add_argument('--today',required=True);s.add_argument('--local',action='store_true');s.add_argument('--output',type=Path,required=True)
 s=sp.add_parser('compare');s.add_argument('before',type=Path);s.add_argument('after',type=Path);s.add_argument('--output',type=Path,required=True)
 s=sp.add_parser('config',help='explicit inert service configuration declarations only');s.add_argument('--manifest',type=Path,required=True);s.add_argument('--data-root',type=Path,required=True);s.add_argument('--plan',type=Path,required=True);s.add_argument('--output',type=Path,required=True)
 s=sp.add_parser('config-validate',help='validate restricted config declaration document');s.add_argument('report',type=Path);s.add_argument('--output',type=Path,required=True)
 a=p.parse_args()
 try:
  if a.command in ('config','config-validate'):
   C=runpy.run_path(str(ROOT/'scripts/xxl/closure_config.py'))
   if a.command=='config':
    require(a.data_root.is_absolute() and a.data_root.resolve()==a.data_root and not a.output.is_relative_to(a.data_root),'root/output')
    plan=D['strict'](read_bounded_file(a.plan,64*1024));files=admit(a.manifest,a.data_root)
    require(all(f['language']=='config' for f in files),'configuration members only')
    x=C['validate'](C['analyze'](plan,files));output(a.output,x);return 0 if x['status']=='complete' else 2
   x=C['validate'](D['strict'](read_bounded_file(a.report,1024*1024)))
   output(a.output,{'version':1,'valid':True,'status':x['status'],'deploymentEvidence':'not-collected','humanReview':'pending'});return 0 if x['status']=='complete' else 2
  if a.command=='scan':
   require(a.data_root.is_absolute() and a.data_root.resolve()==a.data_root and not a.output.is_relative_to(a.data_root),'root/output')
   x=scan(admit(a.manifest,a.data_root),a.java,a.data_root,a.lifecycle_details)
   if not a.local:x=M['restrict'](x)
   output(a.output,M['cbom'](x) if a.cbom else x);return 0 if x['status']=='complete' else 2
  if a.command=='compare':
   x=M['compare'](read_report(a.before),read_report(a.after));output(a.output,x);return 0 if x['coverageComparable'] else 2
  x=read_report(a.report)
  if a.command=='review-plan':out=W['plan'](x if a.local else M['restrict'](x))
  elif a.command=='review-check':
   raw=read_bounded_file(a.records,1024*1024)
   require(len(raw)<=1024*1024,'record budget');out=W['evaluate'](x,D['strict'](raw),a.today,not a.local)
  elif a.command=='export':out=M['cbom'](x if a.local else M['restrict'](x))
  elif a.command=='validate':out={'version':1,'valid':True,'status':x['status'],'deploymentEvidence':'not-collected','humanReview':'pending'}
  else:out={'version':1,'status':x['status'],'counts':{k:sum(r['kind']==k for r in x['components']) for k in M['KINDS']},'review':'confirm source ownership, consumers, provider availability, compatibility and rollback; no operation implies protection','humanReview':'pending','deploymentEvidence':'not-collected'}
  output(a.output,out);return 0 if x['status']=='complete' else 2
 except (ValueError,TypeError,KeyError,OSError,UnicodeError,RecursionError,AttributeError,subprocess.SubprocessError):
  sys.stderr.write('invalid or unusable advanced inventory request\n');return 1
if __name__=='__main__':sys.exit(main())

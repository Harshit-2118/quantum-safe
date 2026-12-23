"""Development-only bounded cache of complete synthetic restricted receipts.
Not used by production scans, strict gates, timing samples or human evaluation.
Caller must generate and own synthetic scratch fixtures; never cache private data.
No raw source, filenames, source hashes or local evidence are persisted in results.
"""
import hashlib,json,os,re,stat,tempfile
from pathlib import Path,PurePosixPath
MAX_ENTRY=256*1024
MAX_TOTAL=1024*1024
MAX_ENTRIES=8
KEY=re.compile(r'[0-9a-f]{64}\Z')
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def digest(value):return hashlib.sha256(canonical(value)).hexdigest()
def safe_name(p):
 return type(p)is str and 0<len(p)<=512 and not any(ord(x)<32 for x in p) and '\\' not in p and ':' not in p and not PurePosixPath(p).is_absolute() and '/'.join(PurePosixPath(p).parts)==p and all(x not in ('','.','..') for x in p.split('/'))
def build_key(*,project_root,project_nonce,files,options,config_digest,scanner_digest,parser_digest,toolchain):
 """Case-preserving manifest membership; all changes cause full invalidation.
 project_nonce must be supplied by the synthetic fixture creator; root identity
 prevents cross-root reuse even if nonce and bytes happen to match.
 """
 root=Path(project_root)
 if not root.is_absolute() or root.resolve()!=root or not root.is_dir() or root.is_symlink():raise ValueError('invalid synthetic root')
 if not isinstance(project_nonce,str) or not project_nonce.startswith('synthetic-') or len(project_nonce)>128:raise ValueError('synthetic scope required')
 if not isinstance(files,list) or not 0<len(files)<=128:raise ValueError('file membership limit')
 names=[];items=[]
 for row in files:
  if type(row)is not dict or set(row)!={'path','sha256'} or not safe_name(row['path']) or not KEY.fullmatch(str(row['sha256'])):raise ValueError('invalid member')
  path=row['path'];names.append(path.casefold());items.append([path,row['sha256']])
 if len(set(names))!=len(names):raise ValueError('case collision')
 if any(not KEY.fullmatch(str(v)) for v in (config_digest,scanner_digest,parser_digest)):raise ValueError('identity required')
 if type(options)is not dict or type(toolchain)is not dict or len(canonical(options))>4096 or len(canonical(toolchain))>4096:raise ValueError('options or tools limit')
 # Ordered manifest, not sorted: file ordinal is output identity.
 return digest({'version':1,'scope':{'nonce':project_nonce,'root':str(root)},'members':items,'options':options,'config':config_digest,'scanner':scanner_digest,'parser':parser_digest,'tools':toolchain})
def _strict(raw):
 def pairs(xs):
  out={}
  for k,v in xs:
   if k in out:raise ValueError('duplicate key')
   out[k]=v
  return out
 return json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
class SyntheticReceiptCache:
 def __init__(self,root,validator,*,max_entry=MAX_ENTRY,max_total=MAX_TOTAL,max_entries=MAX_ENTRIES):
  self.root=Path(root)
  if not self.root.is_absolute() or self.root.resolve()!=self.root or not self.root.is_dir() or self.root.is_symlink():raise ValueError('invalid cache root')
  if not 128<=max_entry<=MAX_ENTRY or not max_entry<=max_total<=MAX_TOTAL or not 1<=max_entries<=MAX_ENTRIES:raise ValueError('invalid cache caps')
  self.validate=validator;self.max_entry=max_entry;self.max_total=max_total;self.max_entries=max_entries
 def _path(self,key):
  if not KEY.fullmatch(str(key)):raise ValueError('invalid cache key')
  return self.root/(key+'.json')
 def _ok_report(self,report):
  if not isinstance(report,dict) or report.get('status')!='complete' or report.get('disclosure')!='restricted' or report.get('readiness') is not None or report.get('score') is not None or report.get('deploymentEvidence')!='not-collected':return False
  try:self.validate(report)
  except (ValueError,TypeError,KeyError,AttributeError):return False
  return True
 def get(self,key):
  path=self._path(key)
  try:
   fd=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0))
   with os.fdopen(fd,'rb') as stream:
    st=os.fstat(stream.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_size>self.max_entry or path.is_symlink():return None
    raw=stream.read(self.max_entry+1)
   if len(raw)>self.max_entry:return None
   envelope=_strict(raw)
   if type(envelope)is not dict or set(envelope)!={'version','key','reportSha256','report'} or type(envelope['version'])is not int or envelope['version']!=1 or envelope['key']!=key:return None
   report=envelope['report']
   if envelope['reportSha256']!=digest(report) or not self._ok_report(report):return None
   return report
  except (OSError,ValueError,TypeError,KeyError,UnicodeError,RecursionError):return None
 def _entries(self):
  # Own dedicated cache directory only. Bound enumeration and never follow symlinks.
  found=[]
  for p in self.root.iterdir():
   if len(found)>=self.max_entries*4:raise ValueError('cache directory budget')
   if not re.fullmatch(r'[0-9a-f]{64}\.json',p.name):raise ValueError('unexpected cache member')
   st=p.lstat()
   if not stat.S_ISREG(st.st_mode) or p.is_symlink():raise ValueError('unsafe cache entry')
   found.append((st.st_mtime_ns,p,st.st_size))
  return found
 def put(self,key,report):
  path=self._path(key)
  if not self._ok_report(report):return False
  raw=canonical({'version':1,'key':key,'reportSha256':digest(report),'report':report})
  if len(raw)>self.max_entry:return False
  try:
   entries=self._entries();rest=[x for x in entries if x[1]!=path]
   total=sum(x[2] for x in rest)
   # Single-owner synthetic cache only, no concurrency guarantee. Refuse any
   # unexpected directory member or symlink, do not delete unrelated artifacts.
   for _,old,size in sorted(rest):
    if len(rest)<self.max_entries and total+len(raw)<=self.max_total:break
    old.unlink();total-=size;rest=[x for x in rest if x[1]!=old]
   if total+len(raw)>self.max_total or len(rest)>=self.max_entries:return False
   fd,tmp=tempfile.mkstemp(prefix='.pending-',dir=self.root)
   try:
    with os.fdopen(fd,'wb') as stream:
     stream.write(raw);stream.flush();os.fsync(stream.fileno())
    os.replace(tmp,path) # atomic; interrupted temp never read as completed key
    return True
   finally:
    if os.path.exists(tmp):os.unlink(tmp)
  except (OSError,ValueError):return False
 def stats(self):
  entries=self._entries();return {'entries':len(entries),'bytes':sum(x[2] for x in entries),'maxEntries':self.max_entries,'maxBytes':self.max_total,'maxEntryBytes':self.max_entry}

"""Offline corpus admission and denominator accounting. Source bytes are never returned."""
import collections,hashlib,os,pathlib,re,stat
HEX40=re.compile(r'^[0-9a-f]{40}$');HEX64=re.compile(r'^[0-9a-f]{64}$')
MAX=2*1024*1024
SUFFIX={'.py':'python','.js':'javascript','.mjs':'javascript','.cjs':'javascript','.ts':'typescript','.tsx':'typescript','.mts':'typescript','.cts':'typescript','.java':'java','.go':'go','.json':'configuration','.yaml':'configuration','.yml':'configuration','.toml':'configuration','.xml':'configuration'}
def require(cond,code):
 if not cond:raise ValueError(code)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def safe_path(name):
 require(isinstance(name,str) and 0<len(name)<1024 and '\\' not in name and ':' not in name and all(ord(c)>=32 for c in name),'invalid-path')
 p=pathlib.PurePosixPath(name)
 require(not p.is_absolute() and all(part not in ('','.','..') for part in name.split('/')),'invalid-path')
 return p
def read_checked(root,name,allowlist,opener=None):
 p=safe_path(name);require(name in allowlist,'unapproved-path');root=pathlib.Path(root).resolve(strict=True)
 f=root
 for part in p.parts:
  f=f/part
  try:q=f.lstat()
  except OSError:raise ValueError('missing-source') from None
  require(not stat.S_ISLNK(q.st_mode),'symlink-source')
 before=f.lstat();require(stat.S_ISREG(before.st_mode) and before.st_size<=MAX,'source-size-or-kind')
 flags=os.O_RDONLY|getattr(os,'O_NOFOLLOW',0)|getattr(os,'O_NONBLOCK',0)
 try:
  # Anchor every POSIX path step at a directory descriptor; replacing a
  # parent directory with a symlink cannot redirect the admitted byte read.
  if os.name!='nt' and os.open in os.supports_dir_fd and hasattr(os,'O_NOFOLLOW'):
   dflags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW
   parent=os.open(root,dflags)
   try:
    for part in p.parts[:-1]:
     child=os.open(part,dflags,dir_fd=parent);os.close(parent);parent=child
    fd=os.open(p.parts[-1],flags,dir_fd=parent)
   finally:os.close(parent)
  else:fd=os.open(f,flags)
  with os.fdopen(fd,'rb') as fh:
   pre=os.fstat(fh.fileno());require(stat.S_ISREG(pre.st_mode),'source-size-or-kind');require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==(pre.st_dev,pre.st_ino,pre.st_size,pre.st_mtime_ns,pre.st_ctime_ns),'source-replaced-before-read')
   raw=fh.read(MAX+1) if opener is None else opener(fh,f)
   post=os.fstat(fh.fileno())
  after=f.lstat()
 except OSError:raise ValueError('unstable-source') from None
 ident=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
 require(ident(before)==ident(pre)==ident(post)==ident(after),'source-replaced-during-read')
 require(len(raw)==before.st_size and len(raw)<=MAX,'truncated-source')
 return raw
def audit(root,rows,allowlist,opener=None):
 require(isinstance(rows,list) and len(rows)<=4096,'manifest-shape')
 require(all(isinstance(r,dict) for r in rows),'manifest-shape')
 ids=set();fold={};revision={};digest={};projects=collections.Counter();library=collections.Counter();strata=collections.Counter();excluded=collections.Counter();out=[]
 fields={'id','path','sha256','repo','revision','upstream','gitBlobSha','license','licensePath','licenseSha256','lines','language','stratum','parserStatus','framework','operations','lineage'}
 for row in rows:
  require(set(row)==fields,'manifest-field')
  id=row['id'];require(isinstance(id,str) and id and id not in ids,'duplicate-id');ids.add(id)
  name=row['path'];safe_path(name);foldkey=name.casefold();require(foldkey not in fold or fold[foldkey]==name,'casefold-collision');require(foldkey not in fold,'duplicate-path');fold[foldkey]=name
  for k in ('repo','revision','upstream','license','licensePath','lineage','framework'):
   require(isinstance(row[k],str) and 0<len(row[k])<512,'manifest-field')
  require(HEX40.fullmatch(row['revision']) and HEX40.fullmatch(row['gitBlobSha']) and HEX64.fullmatch(row['sha256']) and HEX64.fullmatch(row['licenseSha256']),'malformed-digest')
  safe_path(row['upstream']);require(row['lineage']!='unknown' or row['stratum']!='fork','unknown-fork-lineage')
  raw=read_checked(root,name,allowlist,opener=opener);require(sha(raw)==row['sha256'],'source-digest-mismatch');require(blob(raw)==row['gitBlobSha'],'git-blob-mismatch')
  license_bytes=read_checked(root,row['licensePath'],allowlist);require(bool(license_bytes.strip()) and sha(license_bytes)==row['licenseSha256'],'license-digest-mismatch')
  try:src=raw.decode('utf-8','strict')
  except UnicodeError:raise ValueError('invalid-utf8') from None
  require(type(row['lines'])is int and row['lines']==len(src.splitlines()),'stale-line-count')
  require(SUFFIX.get(pathlib.PurePosixPath(name).suffix)==row['language'],'language-suffix-mismatch')
  require(row['stratum'] in {'operation','negative-only','configuration-only','test-only','vendored','generated','fork'},'unknown-stratum')
  require(row['parserStatus'] in {'parsed','partial','unavailable','unparsed','not-run'},'unknown-parser-status')
  require(type(row['operations'])is int and row['operations']>=0,'invalid-operation-count')
  require(row['stratum'] not in {'negative-only','configuration-only'} or row['operations']==0,'stratum-operation-conflict')
  prev=revision.setdefault((row['repo'],row['revision'],row['upstream']),row['sha256']);require(prev==row['sha256'],'revision-content-conflict')
  dg=row['sha256'];group=digest.setdefault(dg,[])
  group.append(row);out.append({'id':id,'sourceId':dg,'language':row['language'],'parserStatus':row['parserStatus'],'stratum':row['stratum']})
 for dg,grp in sorted(digest.items()):
  langs={r['language'] for r in grp};require(len(langs)==1,'digest-language-conflict')
  # Canonical denominator uses one source unit and no copied operation weight.
  weights={r['operations'] for r in grp};require(len(weights)==1,'duplicate-operation-conflict')
  reps=sorted(grp,key=lambda r:(r['stratum'] in {'vendored','generated'},r['id']))
  r=reps[0];projects[r['lineage'] if r['lineage']!='unknown' else r['repo']]+=1;library[r['repo']]+=1;strata[r['stratum']]+=1
  excluded[r['parserStatus']]+=r['operations']
 return {'rows':sorted(out,key=lambda r:r['id']),'aliases':len(rows),'uniqueSources':len(digest),'duplicates':len(rows)-len(digest),'projectStrata':dict(sorted(projects.items())),'libraryStrata':dict(sorted(library.items())),'strata':dict(sorted(strata.items())),'operationWeightsByParserStatus':dict(sorted(excluded.items())),'unsupportedFrameworkSources':len({r['sha256'] for r in rows if r['framework']=='unsupported'}),'operationWeight':sum(excluded.values())}

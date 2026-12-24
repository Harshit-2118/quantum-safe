"""Native stdlib offline trust controls. Per-ID distinct assertions."""
import argparse,copy,hashlib,json,pathlib,sys,tempfile
# -I excludes script directory; only explicit trusted scanner module loaded.
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from corpus_audit import audit,sha,blob
P=pathlib.Path
records=[]
def check(id,expect,fn):
 try:obs=fn();state='pass' if obs==expect else 'fail'
 except ValueError as e:obs=str(e);state='pass' if obs==expect else 'fail'
 except Exception as e:obs=type(e).__name__;state='fail'
 records.append({'id':id,'state':state,'expected':str(expect),'observed':str(obs)})
def synthetic():
 with tempfile.TemporaryDirectory(prefix='qs-corpus-control-') as t:
  r=P(t);lic=b'MIT inert notice\n';(r/'LICENSE').write_bytes(lic)
  def make(path='a.py',content=b'pass\n',id='a',**kw):
   p=r/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(content)
   val=dict(id=id,path=path,sha256=sha(content),repo='org/repo',revision='a'*40,upstream=path,gitBlobSha=blob(content),license='MIT',licensePath='LICENSE',licenseSha256=sha(lic),lines=len(content.decode().splitlines()),language='python',stratum='operation',parserStatus='parsed',framework='none',operations=1,lineage='org/root')
   return dict(val,**kw)
  def run(rows,allow=None,opener=None):
   if allow is None:allow={'LICENSE',*[x['path'] for x in rows if isinstance(x,dict) and 'path'in x]}
   return audit(r,rows,allow,opener)
  def bad(row,**kw):return dict(row,**kw)
  a=make();b=make('b.py',id='b')
  check('01-01',1,lambda:run([a,b])['uniqueSources'])
  check('01-02','git-blob-mismatch',lambda:run([bad(a,gitBlobSha='b'*40)]))
  check('01-03','license-digest-mismatch',lambda:run([bad(a,licenseSha256='b'*64)]))
  c=make('c.py',b'a=1\n',id='c',upstream='a.py')
  check('01-04','revision-content-conflict',lambda:run([a,c]))
  check('01-05',1,lambda:run([a,bad(b,stratum='vendored')])['operationWeight'])
  check('01-06',1,lambda:len(run([a,bad(c,repo='org/fork',stratum='fork',lineage='org/root',upstream='c.py')])['projectStrata']))
  check('01-07',1,lambda:run([bad(a,stratum='generated'),b])['strata']['operation'])
  ts=make('file.ts',id='ts',language='typescript')
  check('01-08','digest-language-conflict',lambda:run([a,ts]))
  upper=make('A.py',b'pass\n',id='upper')
  check('01-09','casefold-collision',lambda:run([a,upper]))
  check('01-10',2,lambda:len(run([a,bad(c,lineage='other/root',upstream='c.py')])['projectStrata']))
  check('01-11',2,lambda:len(run([a,bad(c,repo='other/library',upstream='c.py')])['libraryStrata']))
  check('01-12',0,lambda:run([bad(a,stratum='negative-only',operations=0)])['operationWeight'])
  conf=make('settings.json',b'{}\n',id='cfg',language='configuration',stratum='configuration-only',operations=0)
  check('01-13',1,lambda:run([conf])['strata']['configuration-only'])
  check('01-14',1,lambda:run([bad(a,stratum='test-only')])['strata']['test-only'])
  check('01-15',1,lambda:run([bad(a,parserStatus='unparsed')])['operationWeightsByParserStatus']['unparsed'])
  check('01-16','truncated-source',lambda:run([a],opener=lambda fh,p:fh.read(2)))
  check('01-17',1,lambda:run([bad(a,framework='unsupported'),bad(b,framework='unsupported')])['unsupportedFrameworkSources'])
  check('01-18','duplicate-operation-conflict',lambda:run([a,bad(b,operations=2)]))
  check('01-19','missing-source',lambda:run([bad(a,path='uncreated.py')]))
  check('01-20','source-digest-mismatch',lambda:run([bad(a,sha256='f'*64)]))
  check('01-21','stale-line-count',lambda:run([bad(a,lines=99)]))
  check('01-22','unapproved-path',lambda:run([a],allow={'LICENSE'}))
  check('01-23','manifest-field',lambda:run([{k:v for k,v in a.items() if k!='repo'}]))
  check('01-24','invalid-path',lambda:run([bad(a,path='../a.py')]))
  lf=make('line.py',id='lf');(r/'line.py').write_bytes(b'pass\r\n')
  check('01-25','source-digest-mismatch',lambda:run([lf]))
  def replace(fh,p):
   raw=fh.read();temp=p.with_suffix('.tmp');temp.write_bytes(raw);temp.replace(p);return raw
  check('01-26','source-replaced-during-read',lambda:run([a],opener=replace))
  check('01-27',True,lambda:run([a,bad(c,upstream='c.py')])==run([bad(c,upstream='c.py'),a]))
  # Independent anchored-open control: swap an intermediate source directory
  # to an inert sibling symlink just before root fd traversal. Verify no
  # outside bytes are consumed; no actual reserved or private file involved.
  import os
  if os.name!='nt' and os.open in os.supports_dir_fd and hasattr(os,'O_NOFOLLOW'):
   nested=make('nested/a.py',id='nested');outside=r/'outside';outside.mkdir();(outside/'a.py').write_bytes(b'PRIVATE_INERT_RACE_SENTINEL')
   oldOpen=os.open;trigger=[False];opened=[]
   def race(path,*args,**kwargs):
    if not trigger[0] and pathlib.Path(path)==r.resolve() and 'dir_fd' not in kwargs:
     trigger[0]=True;(r/'nested').rename(r/'nested-original');(r/'nested').symlink_to(outside,target_is_directory=True)
    return oldOpen(path,*args,**kwargs)
   # os.supports_dir_fd is keyed by the function object; update only the
   # synthetic harness for the wrapper and restore in finally.
   def attempt():
    orig=os.supports_dir_fd
    try:
     os.open=race;os.supports_dir_fd=set(orig)|{race}
     return run([nested],opener=lambda f,p:(opened.append(True),f.read())[1])
    finally:os.open=oldOpen;os.supports_dir_fd=orig
   check('01-RACE-DIRFD','unstable-source',attempt)
   check('01-RACE-NO-READ',False,lambda:bool(opened))

def actual(base,index_path):
 base=P(base);idx=json.loads(P(index_path).read_bytes());by={x['id']:x for x in idx['rows']};rows=[];allow=set(idx['files'])
 for stem in ('tests/real-sources','tests/api-sources'):
  manifest=json.loads((base/stem/'manifest.json').read_bytes())
  for x in manifest['cases']:
   ir=by[x['id']];path=stem+'/'+x['file'];lp=stem+'/'+x['licenseFile'];assert ir['path']==path and ir['repo']==x['repository'] and ir['commit']==x['commit'] and lp in allow and path in allow
   # No operation weights imported from heterogeneous historical rubrics.
   up=x.get('upstreamPath') or x['sourceUrl'].split('/blob/'+x['commit']+'/',1)[1]
   if x.get('licenseGitBlobSha'):assert blob((base/lp).read_bytes())==x['licenseGitBlobSha']
   ext=P(path).suffix;lang={'.py':'python','.js':'javascript','.ts':'typescript'}[ext]
   rows.append({'id':x['id'],'path':path,'sha256':ir['sha256'],'repo':x['repository'],'revision':x['commit'],'upstream':up,'gitBlobSha':x['gitBlobSha'],'license':x['license'],'licensePath':lp,'licenseSha256':idx['files'][lp],'lines':ir['lines'],'language':lang,'stratum':'test-only' if 'test' in up.split('/')[0] or up.startswith('test/') else 'operation','parserStatus':'not-run','framework':'none','operations':0,'lineage':x['repository']})
 assert len(rows)==len(by)
 out=audit(base,rows,allow);assert out['aliases']==13 and out['uniqueSources']==12 and len(out['projectStrata'])==11
 return {'aliases':out['aliases'],'uniqueSources':out['uniqueSources'],'projectStrata':len(out['projectStrata']),'matchedGitBlobs':len(rows),'checkedLicensePairs':len(rows),'explicitOpsNotMeasured':True,'languages':{l:len({r['sha256'] for r in rows if r['language']==l}) for l in ('python','javascript','typescript')},'indexSha256':sha(P(index_path).read_bytes())}
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--root');p.add_argument('--index');a=p.parse_args();synthetic();result={'version':1,'results':records,'summary':{'pass':sum(x['state']=='pass' for x in records),'fail':sum(x['state']=='fail' for x in records)}}
 if a.root and a.index:result['approvedCorpus']=actual(a.root,a.index)
 print(json.dumps(result,sort_keys=True));raise SystemExit(bool(result['summary']['fail']))

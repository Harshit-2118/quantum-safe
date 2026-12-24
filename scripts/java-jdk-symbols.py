"""Opt-in native JDK-only attribution corroboration for approved Java source.

No target execution, bytecode generation, processor discovery, external
classpath or source-path resolution. This is not a runtime provider check.
Default java-depth-scan reports remain untouched.
"""
from __future__ import annotations
import argparse,base64,hashlib,importlib.util,json,os,shutil,subprocess,sys,tempfile,threading,re
from pathlib import Path
ROOT=Path(__file__).resolve().parent
WORKER=ROOT/'JavaJdkSymbols.java'
spec=importlib.util.spec_from_file_location('java_depth_scope',ROOT/'java-depth-scan.py')
J=importlib.util.module_from_spec(spec);spec.loader.exec_module(J)
# Exact allowed owner/member pairs, never a separately valid cross product.
OWNER_MEMBERS={owner:set(members)-{""} for owner,members in J.API_MEMBERS.items()
               if owner.startswith(("java.security.","javax.crypto.","javax.net.ssl."))
               and owner!="javax.net.ssl.SSLSocketFactory"}
OWNER_MEMBERS.update({
 'java.security.KeyStore':{'getInstance','load','getKey','getCertificate','getCertificateChain','getEntry','deleteEntry','setEntry','setKeyEntry'},
 'javax.net.ssl.TrustManagerFactory':{'getInstance','init'},
 'javax.net.ssl.KeyManagerFactory':{'getInstance','init'},
})
STATUSES={'attributed','type-error','parse-error','unsupported-module','batch-incomplete','unavailable','timeout','invalid-response'}
MAX_ROWS=4096
MAX_OUT=1024*1024
def need(x):
 if not x:raise ValueError('symbol-contract')
def failure(files,status):return [{'ordinal':i,'sha256':sha,'status':status,'symbols':[]} for i,(sha,_,_) in enumerate(files,1)]
def request(files):
 need(type(files)is list and 0<len(files)<=J.MAX_FILES)
 total=0;rows=[f'QSJDKSYMBOL/1\t{len(files)}']
 for i,(sha,raw,source) in enumerate(files,1):
  need(type(raw)is bytes and len(raw)<=J.MAX_FILE and raw.decode('utf-8','strict')==source and hashlib.sha256(raw).hexdigest()==sha)
  total+=len(raw);need(total<=J.MAX_TOTAL);rows.append(f'F\t{i}\t{sha}\t'+base64.b64encode(raw).decode('ascii'))
 return ('\n'.join(rows+['END'])+'\n').encode('ascii')
def run(payload,java,timeout=15.0):
 if not java or not Path(java).is_absolute() or not Path(java).is_file():return 'unavailable',None
 env={'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'}
 if os.name=='nt' and 'SystemRoot' in os.environ:env['SystemRoot']=os.environ['SystemRoot']
 with tempfile.TemporaryDirectory(prefix='qs-jdk-symbols-') as d:
  try:p=subprocess.Popen([str(java),'-Xmx256m',str(WORKER)],cwd=d,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=os.name!='nt')
  except OSError:return 'unavailable',None
  out=bytearray();err=bytearray();oversize=threading.Event()
  def drain(stream,buf,cap):
   try:
    while True:
     chunk=stream.read(8192)
     if not chunk:break
     if len(buf)+len(chunk)>cap:oversize.set();p.kill();break
     buf.extend(chunk)
   except (OSError,ValueError):pass
   finally:stream.close()
  def feed():
   try:p.stdin.write(payload);p.stdin.close()
   except (OSError,ValueError):pass
  threads=[threading.Thread(target=feed,daemon=True),threading.Thread(target=drain,args=(p.stdout,out,MAX_OUT),daemon=True),threading.Thread(target=drain,args=(p.stderr,err,64*1024),daemon=True)]
  for t in threads:t.start()
  status=None
  try:p.wait(timeout=timeout)
  except subprocess.TimeoutExpired:status='timeout';p.kill();p.wait()
  except KeyboardInterrupt:p.kill();p.wait();raise
  for t in threads:t.join(timeout=1)
  if status:return status,None
  if oversize.is_set() or any(t.is_alive() for t in threads) or p.returncode!=0:return 'invalid-response',None
  # Trusted worker intentionally never exports compiler diagnostics.
  return 'response',bytes(out)
def validate(raw,files):
 need(len(raw)<=MAX_OUT);result=[];count=0;seen=set();lines=[J.line_boundaries(f[2]) for f in files];raw_lines=[[v.encode('utf-16-le') for v in re.split(r'\r\n|\r|\n',f[2])] for f in files];current=None
 for line in raw.decode('ascii','strict').splitlines():
  x=line.split('\t');need(len(x) in (4,5))
  if x[0]=='S':
   need(len(x)==4 and x[1].isdigit());i=int(x[1]);need(i==len(result)+1 and i<=len(files) and x[2]==files[i-1][0] and x[3] in STATUSES)
   current={'ordinal':i,'sha256':x[2],'status':x[3],'symbols':[]};result.append(current)
  else:
   need(x[0]=='F' and len(x)==5 and current is not None and x[1].isdigit() and int(x[1])==current['ordinal'] and current['status']=='attributed')
   i=current['ordinal'];need(x[2].isdigit() and x[3].isdigit());anchor={'line':int(x[2]),'column':int(x[3])}
   J.coordinates(lines[i-1],anchor)
   api=x[4];owner,sep,member=api.rpartition('.');need(sep and member in OWNER_MEMBERS.get(owner,set()))
   source_line=raw_lines[i-1][anchor['line']-1]
   token=member.encode('utf-16-le');offset=(anchor['column']-1)*2;need(source_line[offset:offset+len(token)]==token)
   k=(i,anchor['line'],anchor['column'],api);need(k not in seen);seen.add(k);count+=1;need(count<=MAX_ROWS)
   current['symbols'].append({'anchor':anchor,'api':api,'module':'java.base'})
 need(len(result)==len(files))
 # No type-resolved authority credit in an incomplete attribution batch.
 need(all(v['status']=='attributed' for v in result) or all(not v['symbols'] for v in result))
 return result
def attribute(files,java,timeout=15.0):
 need(type(timeout) in (int,float) and 0<timeout<=15)
 status,raw=run(request(files),java,timeout)
 if status!='response':return failure(files,status)
 try:return validate(raw,files)
 except (ValueError,KeyError,TypeError,IndexError,UnicodeError,J.Invalid):return failure(files,'invalid-response')
def scan(files,profiles,properties,java):
 parser=J.scan(files,profiles,properties,java,canonical_anchors=True)
 attributed=attribute(files,java)
 output=[]
 for p,a in zip(parser['files'],attributed):
  need(p['ordinal']==a['ordinal'] and p['sha256']==a['sha256'])
  remaining=list(a['symbols']);rows=[]
  for r in p['observations']:
   point=r['canonicalAnchor']
   matched=next((s for s in remaining if s['anchor']==point and s['api']==r['api']),None)
   if matched:remaining.remove(matched)
   status='confirmed-jdk-symbol' if matched else 'attribution-unavailable' if a['status']!='attributed' else 'unconfirmed'
   rows.append({**r,'jdkSymbolStatus':status})
  output.append({'ordinal':p['ordinal'],'sha256':p['sha256'],'parserStatus':p['status'],'parserReasons':p['reasonCodes'],'attributionStatus':a['status'],'observations':rows,'unmatchedJdkSymbols':remaining})
 status='complete-source' if all(x['parserStatus']=='parsed' and x['attributionStatus']=='attributed' and not x['unmatchedJdkSymbols'] and all(r['jdkSymbolStatus']=='confirmed-jdk-symbol' for r in x['observations']) for x in output) else 'partial'
 return {'version':1,'adapter':'java-jdk-symbols-v1','status':status,'files':output,'runtimeProviderVerified':False}
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--enable-jdk-symbols',action='store_true')
 p.add_argument('--manifest',type=Path,required=True);p.add_argument('--data-root',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--java')
 a=p.parse_args()
 if not a.enable_jdk_symbols:p.error('explicit --enable-jdk-symbols required')
 try:
  need(not a.output.exists() and not a.output.is_symlink() and not a.output.resolve().is_relative_to(a.data_root.resolve()))
  files,profiles,properties=J.read_manifest(a.manifest,a.data_root)
  obj=scan(files,profiles,properties,a.java or shutil.which('java'))
  raw=json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode();need(len(raw)<=4*1024*1024)
  with a.output.open('xb') as out:out.write(raw+b'\n')
  print(json.dumps({'adapter':obj['adapter'],'status':obj['status'],'files':len(obj['files'])},sort_keys=True))
  return 0 if obj['status']=='complete-source' else 2
 except (ValueError,TypeError,KeyError,OSError,UnicodeError,J.Invalid):return 1
if __name__=='__main__':raise SystemExit(main())

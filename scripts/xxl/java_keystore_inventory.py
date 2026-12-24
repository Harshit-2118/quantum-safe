"""Trusted source-only JDK keystore worker host; no target paths passed to JDK."""
from __future__ import annotations
import argparse,base64,hashlib,json,os,re,shutil,subprocess,sys,tempfile
from pathlib import Path
WORKER=Path(__file__).resolve().with_name('JavaKeyStoreInventory.java')
MAX_FILES=64;MAX_FILE=256*1024;MAX_TOTAL=2*1024*1024;MAX_OUT=2*1024*1024;MAX_ROWS=4096
OPS={"keystore-setup","keystore-pkcs12","keystore-jks","keystore-pkcs11","keystore-android","keystore-format-unknown","truststore-reference","configuration","key-read","key-write","delete-request","certificate-load","public-key","key-handle","initialize"}
REASONS={"runtime-unverified","unknown","unsupported-form","ambiguous-binding","limit","partial-source","missing-parser"}
STATUSES={"parsed","partial","unavailable"}
def need(v):
    if not v:raise ValueError('contract')
def points(s):
    out=[]
    for row in re.split(r'\r\n|\r|\n',s):
        n=1;valid={1}
        for c in row:n+=len(c.encode('utf-16-le'))//2;valid.add(n)
        out.append(valid)
    return out
def position(ord,line,col,ps):
    need(1<=line<=len(ps) and col in ps[line-1])
    return {"ordinal":ord,"line":line,"column":col}
def failure(files,reason,status='unavailable'):
    return [{'ordinal':f['ordinal'],'sha256':f['sha256'],'status':status,'reason':reason,'facts':[]} for f in files]
def analyze(files,java=None):
    need(type(files) is list and len(files)<=MAX_FILES)
    if not files:return []
    seen=set();total=0;by={};lines=[f'QSKS/1\t{len(files)}']
    for f in files:
        need(type(f)is dict and set(f)=={'ordinal','path','language','sha256','source'} and f['language']=='java' and type(f['ordinal'])is int and 1<=f['ordinal']<=128 and f['ordinal'] not in seen and type(f['source'])is str and type(f['path'])is str)
        raw=f['source'].encode('utf8','strict');total+=len(raw)
        need(len(raw)<=MAX_FILE and total<=MAX_TOTAL and hashlib.sha256(raw).hexdigest()==f['sha256'])
        seen.add(f['ordinal']);by[f['ordinal']]=f
        lines.append('F\t%d\t%s\t%s'%(f['ordinal'],f['sha256'],base64.b64encode(raw).decode('ascii')))
    payload=('\n'.join(lines+['END'])+'\n').encode('ascii')
    exe=Path(java or shutil.which('java') or '')
    if not exe.is_absolute() or not exe.is_file():return failure(files,'missing-parser')
    # A closed, bounded trusted worker emits at most 4096 short rows and no
    # target diagnostics. Environment contains no caller secrets or user classpath.
    env={'LANG':'C.UTF-8','LC_ALL':'C.UTF-8'}
    if os.name=='nt' and 'SystemRoot' in os.environ:env['SystemRoot']=os.environ['SystemRoot']
    try:
        with tempfile.TemporaryDirectory(prefix='qs-xxl-keystore-') as d:
            q=subprocess.run([str(exe),'-Xmx256m',str(WORKER)],input=payload,capture_output=True,timeout=30,cwd=d,env=env)
    except (OSError,subprocess.TimeoutExpired):return failure(files,'missing-parser')
    if q.returncode!=0 or len(q.stdout)>MAX_OUT:return failure(files,'partial-source','partial')
    try:
        rows={};ps={i:points(f['source']) for i,f in by.items()};count=0
        for line in q.stdout.decode('ascii').splitlines():
            p=line.split('\t');need(len(p) in (4,14));i=int(p[1]);need(i in by)
            if p[0]=='S':
                need(len(p)==4 and i not in rows and p[2] in STATUSES and (p[3]=='-' if p[2]=='parsed' else p[3] in REASONS))
                rows[i]={'ordinal':i,'sha256':by[i]['sha256'],'status':p[2],'reason':None if p[3]=='-' else p[3],'facts':[]};continue
            need(p[0]=='F' and len(p)==14 and i in rows and rows[i]['status'] in ('parsed','partial') and p[4] in OPS and p[5] in ('bound-call','conditional-call','configured','unknown') and (p[6]=='-' or p[6] in REASONS) and p[13] in ('0','1'))
            need(p[5]!='unknown' or p[6]!='-')
            count+=1;need(count<=MAX_ROWS)
            row={**position(i,int(p[2]),int(p[3]),ps[i]),'language':'java','family':'certificate' if p[4]=='certificate-load' else 'key','parameter':None,'provider':'java-jca','operation':p[4],'evidence':p[5],'reason':None if p[6]=='-' else p[6],'context':'conditional' if p[5]=='conditional-call' else 'application-or-unknown','library':'java-jca'}
            if p[7]=='0':
                need(p[8]=='0' and p[9]==p[10]=='-')
            else:
                need(p[9] in ('unknown','public','private','symmetric') and p[10]=='provider-managed')
                row['key']={**position(i,int(p[7]),int(p[8]),ps[i]),'role':p[9],'origin':p[10]}
            if p[11]=='0':need(p[12]=='0')
            else:
                row['certificate']={**position(i,int(p[11]),int(p[12]),ps[i]),'role':'unknown','publicKeyFamily':'unknown','signatureFamily':'unknown','usage':[]}
            if p[13]=='1':row['configuration']='source'
            rows[i]['facts'].append(row)
        need(set(rows)==seen)
        for row in rows.values():
            r=row['facts'];need(len(r)==len({json.dumps(x,sort_keys=True) for x in r}))
        return [rows[f['ordinal']] for f in files]
    except (ValueError,TypeError,KeyError,UnicodeError,IndexError):return failure(files,'partial-source','partial')
def main():
    p=argparse.ArgumentParser();p.add_argument('--java');a=p.parse_args()
    try:
        raw=sys.stdin.buffer.read(3*1024*1024+1);need(len(raw)<=3*1024*1024)
        def unique(pairs):
            d={}
            for k,v in pairs:need(k not in d);d[k]=v
            return d
        obj=json.loads(raw.decode('utf8'),object_pairs_hook=unique)
        need(type(obj)is dict and set(obj)=={'version','files'} and type(obj['version'])is int and obj['version']==1)
        result={'version':1,'rows':analyze(obj['files'],a.java)}
        raw=json.dumps(result,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode();need(len(raw)<=MAX_OUT)
        sys.stdout.buffer.write(raw+b'\n');return 0
    except (ValueError,TypeError,KeyError,UnicodeError,RecursionError):return 1
if __name__=='__main__':raise SystemExit(main())

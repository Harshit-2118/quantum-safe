"""Conservative affected-test selector for the explicit scanner-owned development scope.

Not a replacement for release gates. No implicit filesystem scans or dependency
discovery; provide an admitted source manifest. Unknown/deleted dependencies,
toolchain changes, missing scope and stale receipts expand or reject safely.
"""
import argparse, hashlib, json, math, os, platform, re, runpy, shutil, subprocess, sys, tempfile, time
from pathlib import Path, PurePosixPath

ROOT=Path(__file__).resolve().parents[1]
MAP=Path(__file__).with_name('closure-affected-map.json')
MAX_FILES=5000; MAX_FILE=24*1024*1024; MAX_OUT=4*1024*1024
HEX=re.compile(r'[a-f0-9]{64}\Z')
SUITES=('python-truth','python-scope','js-admission','coordinates','graph')
def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
def sha(x): return hashlib.sha256(x).hexdigest()
def hash_obj(x): return sha(canon(x))
def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate key')
        out[k]=v
    return out
def parse(raw): return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite')))
def valid_path(s):
    if type(s)is not str or not 0<len(s)<=320 or re.search(r'[\\:\x00-\x1f]',s) or PurePosixPath(s).is_absolute():return False
    parts=s.split('/')
    for i,part in enumerate(parts):
        p=part.casefold()
        if not p or p.startswith('.') or p in ('node_modules','__pycache__','evaluation','review-drafts','reviewer-draft','secrets','credentials') or re.search(r'^(?:holdout|freeze|reserved|reservation|human-labels)(?:[-_.]|$)',p):return False
        if i<len(parts)-1 and re.search(r'^(?:private|reviewer-draft|secret)(?:[-_.]|$)',p):return False
    return True
def load_map():
    m=parse(MAP.read_bytes())
    if m['version']!=1 or tuple(m['suites'])!=SUITES: raise ValueError('unknown map')
    return m
def filehash(root,p):
    if not valid_path(p): raise ValueError('invalid scope path')
    x=root/p
    for par in (x,*x.parents):
        if par==root: break
        if par.is_symlink(): raise ValueError('linked scope path')
    if not x.exists(): return None
    if not x.is_file() or x.stat().st_size>MAX_FILE: raise ValueError('invalid source member')
    return sha(x.read_bytes())
def scanner_paths(root):
    # Only scanner-owned directories in the caller-approved disposable copy.
    # No project source, dependency traversal, hidden directories or holdout.
    out=set()
    for name in ('src','scripts','schemas','docs','tests/xxl'):
        d=root/name
        if not d.exists():continue
        if d.is_symlink() or not d.is_dir():raise ValueError('invalid scanner directory')
        for current,dirs,files in os.walk(d,followlinks=False):
            dirs[:]=[v for v in dirs if v not in ('node_modules','__pycache__','.git','.next','dist','build','.cache')]
            for v in dirs:
                q=Path(current)/v
                if q.is_symlink() or not valid_path(q.relative_to(root).as_posix()+'/member'):raise ValueError('unsafe scanner scope')
            for n in files:
                q=Path(current)/n
                if n.endswith(('.pyc','.tsbuildinfo')):continue
                rp=q.relative_to(root).as_posix()
                if not valid_path(rp) or q.is_symlink():raise ValueError('unsafe scanner file')
                out.add(rp)
                if len(out)>MAX_FILES:raise ValueError('scanner scope budget')
    out.update(('package.json','tsconfig.json'))
    return out
def tree_hash(root):
    if not root.is_dir() or root.is_symlink() or root.resolve()!=root:return 'unavailable'
    found={}
    for current,dirs,files in os.walk(root,followlinks=False):
        for n in dirs:
            if (Path(current)/n).is_symlink():return 'unavailable'
        for n in files:
            p=Path(current)/n
            if p.is_symlink() or not p.is_file() or p.stat().st_size>MAX_FILE or len(found)>=2000:return 'unavailable'
            found[p.relative_to(root).as_posix()]=sha(p.read_bytes())
    return hash_obj(found) if found else 'unavailable'
def toolchain(root,flags):
    def version(tool):
        p=shutil.which(tool)
        if not p:return 'unavailable'
        q=subprocess.run([p,'--version'],capture_output=True,timeout=5)
        return q.stdout.decode('utf-8','replace').strip()[:48]+':'+sha(Path(p).resolve().read_bytes()) if q.returncode==0 else 'unavailable'
    out={'python':platform.python_version()+':'+sha(Path(sys.executable).resolve().read_bytes()),'node':version('node'),'platform':platform.system()+':'+platform.machine(),'scopeFlags':flags}
    out['typescript']=tree_hash(root/'node_modules/typescript')
    ajv={n:tree_hash(root/'node_modules'/n) for n in ('ajv','fast-deep-equal','fast-json-stable-stringify','json-schema-traverse','uri-js','punycode')}
    out['ajv']='unavailable' if 'unavailable' in ajv.values() else hash_obj(ajv)
    return out
def snapshot(root,paths,flags):
    if not root.is_absolute() or root.is_symlink() or root.resolve()!=root or not root.is_dir(): raise ValueError('explicit canonical root')
    if not isinstance(paths,list) or not 0<len(paths)<=MAX_FILES or any(not valid_path(x) for x in paths) or len(set(x.casefold() for x in paths))!=len(paths):raise ValueError('invalid manifest')
    if flags not in ('offline-focused-v1','offline-focused-v1-python-only'):raise ValueError('unrecognized flags')
    paths=set(paths)|scanner_paths(root)
    if len(paths)>MAX_FILES:raise ValueError('scanner scope budget')
    return {'version':1,'mapSha256':sha(MAP.read_bytes()),'files':{p:filehash(root,p) for p in sorted(paths)},'tools':toolchain(root,flags)}
def validate(s):
    if type(s) is not dict or set(s)!={'version','mapSha256','files','tools'} or type(s['version']) is not int or s['version']!=1 or not HEX.fullmatch(str(s['mapSha256'])):raise ValueError('bad snapshot')
    fs=s['files']; ts=s['tools']
    if type(fs) is not dict or not 0<len(fs)<=MAX_FILES or any(not valid_path(k) or (v is not None and (type(v) is not str or not HEX.fullmatch(v))) for k,v in fs.items()) or len({k.casefold() for k in fs})!=len(fs):raise ValueError('bad file table')
    m=load_map()
    if type(ts) is not dict or set(ts)!=set(m['environment']) or any(type(v)is not str or not v or len(v)>128 for v in ts.values()):raise ValueError('bad tool table')
    return s
def select(before,after):
    before=validate(before);after=validate(after);m=load_map(); all_ids=list(SUITES)
    a,b=before['files'],after['files']; changes=sorted(k for k in set(a)|set(b) if k not in a or k not in b or a[k]!=b[k])
    why=[]; selected=set()
    if before['mapSha256']!=after['mapSha256'] or after['mapSha256']!=sha(MAP.read_bytes()):why.append('map-changed-or-stale')
    if before['tools']!=after['tools']:why.append('toolchain-or-flags-changed')
    if any(v=='unavailable' for v in after['tools'].values()):why.append('unavailable-dependency')
    if set(a)!=set(b) or any(v is None for v in (*a.values(),*b.values())):why.append('membership-or-deletion')
    # Missing required dependency-map members makes a narrow plan unsafe.
    known={p for s in m['suites'].values() for p in s['narrow']}
    if not known<=set(a)&set(b):why.append('incomplete-map-scope')
    for p in changes:
        hits={k for k,s in m['suites'].items() if p in s['narrow']}
        if not hits or any(p==v or v.endswith('/') and p.startswith(v) for v in m['global']):why.append('shared-or-unknown:'+p)
        else:selected|=hits
    if why:selected=set(all_ids)
    return {'version':1,'before':hash_obj(before),'after':hash_obj(after),'selected':[i for i in all_ids if i in selected],'omitted':[i for i in all_ids if i not in selected],'changes':changes,'reasons':why or ['exact-narrow-dependencies' if changes else 'identical-scope'],'releaseGates':'not-covered'}
def verify_plan(before,after,plan):
    if plan!=select(before,after): raise ValueError('stale or tampered plan')
def commands(root):
    py=[sys.executable,'-I','-S','-B']; node=['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(root/'scripts/pq-test-register.mjs').as_uri()]
    return {'python-truth':py+['scripts/test-python-evidence-truth.py'],
            'python-scope':py+['scripts/test-xxl-python-namespace-scope.py','src/lib/python-flow.py'],
            'js-admission':py+['scripts/test-xxl-js-admission.py'],
            'coordinates':node+['scripts/test-xxl-coordinates.mjs',str(root),sys.executable],
            'graph':node+['scripts/test-xxl-systems-graph.mjs',str(root),sys.executable]}
def subtests(i,raw):
    if i=='python-truth':
        rows={}
        for line in raw.decode('utf-8','strict').splitlines():
            words=line.split()
            if len(words)>=2 and words[1] in ('pass','fail','unusable'):
                if words[0] in rows:raise ValueError('duplicate truth case')
                rows[words[0]]=words[1]
    else:
        x=parse(raw); rr=x.get('results',x.get('rows'))
        if type(rr)is not list:raise ValueError('missing named tests')
        rows={}
        for r in rr:
            k=r['id'];v=r.get('state',r.get('status'))
            if type(k)is not str or not k or k in rows or v not in ('pass','fail','skip','disputed','unusable'):raise ValueError('invalid named test')
            rows[k]=v
    if not rows:raise ValueError('empty named tests')
    return rows
def run(root,snap,ids,timeout=120):
    validate(snap)
    if snap!=snapshot(root,list(snap['files']),snap['tools']['scopeFlags']): raise ValueError('snapshot does not match worker inputs')
    if any(i not in SUITES for i in ids) or len(set(ids))!=len(ids):raise ValueError('unknown/duplicate suite')
    rows=[]
    for i in ids:
        start=time.monotonic();code=None;digest=None;state='unavailable';cases={}
        try:
            # Existing bounded scanner transport enforces output cap while
            # draining, and kills only its own process group on timeout.
            bounded=runpy.run_path(str(root/'scripts/depth-inventory.py'))['bounded_process']
            raw,code=bounded(commands(root)[i],timeout=timeout,output_limit=MAX_OUT)
            digest=sha(raw)
            state='pass' if code==0 else 'skip' if code==2 else 'fail'
            try:cases=subtests(i,raw)
            except (ValueError,UnicodeError,KeyError,TypeError):state='unusable'
            if state=='pass' and any(v!='pass' for v in cases.values()):state='unusable'
        except subprocess.TimeoutExpired:state='timeout'
        except OSError:pass
        except ValueError:state='output-limit'
        rows.append({'id':i,'state':state,'exit':code,'outputSha256':digest,'subtests':cases,'ms':round((time.monotonic()-start)*1000,2)})
    if snap!=snapshot(root,list(snap['files']),snap['tools']['scopeFlags']):raise ValueError('worker inputs changed during run')
    return {'version':1,'snapshot':hash_obj(snap),'results':rows,'processCount':len(rows),'ms':round(sum(x['ms'] for x in rows),2)}
def outcomes(receipt,digest,expected):
    if type(receipt) is not dict or receipt.get('version')!=1 or receipt.get('snapshot')!=digest:raise ValueError('stale receipt')
    rows=receipt['results'];seen={}
    for row in rows:
        i=row['id'];s=row['state'];code=row['exit']
        if type(row.get('ms',0)) not in (int,float) or not math.isfinite(row.get('ms',0)) or row.get('ms',0)<0:raise ValueError('invalid elapsed time')
        if row.get('outputSha256') is not None and not HEX.fullmatch(str(row['outputSha256'])):raise ValueError('invalid output digest')
        if i in seen or i not in expected or s not in ('pass','fail','skip','timeout','unavailable','output-limit','unusable'):raise ValueError('invalid receipt membership')
        if (s=='pass' and code!=0) or (s=='skip' and code!=2) or (s=='fail' and (type(code)is not int or code in (0,2))) or (s in ('timeout','unavailable') and code is not None):raise ValueError('contradictory receipt status')
        cases=row.get('subtests');
        if type(cases)is not dict or any(type(k)is not str or v not in ('pass','fail','skip','disputed','unusable') for k,v in cases.items()):raise ValueError('invalid subtest receipt')
        if s=='pass' and (not cases or any(v!='pass' for v in cases.values())):raise ValueError('contradictory green subtests')
        seen[i]=(s,code,cases)
    if set(seen)!=set(expected) or receipt.get('processCount')!=len(seen):raise ValueError('incomplete receipt')
    if type(receipt.get('ms')) not in (int,float) or not math.isfinite(receipt['ms']) or receipt['ms']<0:raise ValueError('invalid receipt time')
    return seen
def compare(before,after,plan,old,selected,full):
    verify_plan(before,after,plan)
    a=outcomes(old,plan['before'],SUITES);b=outcomes(selected,plan['after'],plan['selected']);c=outcomes(full,plan['after'],SUITES)
    predicted={**a,**b};missed=[i for i in SUITES if predicted[i]!=c[i] or c[i][0] in ('unusable','timeout','unavailable','output-limit')]
    return {'version':1,'missedImpactedTests':missed,'selectedVsFullEqual':not missed,'selectedProcesses':selected['processCount'],'fullProcesses':full['processCount'],'savedInvocations':full['processCount']-selected['processCount'],'selectedMs':selected['ms'],'fullMs':full['ms'],'releaseGates':'not-covered','comparison':'exact suite state, exit and named subtest states; not identical raw observations'}
def get(path):return parse(Path(path).read_bytes())
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='op',required=True)
    a=sub.add_parser('snapshot');a.add_argument('--root',type=Path,required=True);a.add_argument('--paths',required=True);a.add_argument('--flags',default='offline-focused-v1')
    a=sub.add_parser('select');a.add_argument('before');a.add_argument('after')
    a=sub.add_parser('run');a.add_argument('--root',type=Path,required=True);a.add_argument('before');a.add_argument('after');a.add_argument('--full',action='store_true');a.add_argument('--timeout',type=int,default=120)
    a=sub.add_parser('compare');a.add_argument('before');a.add_argument('after');a.add_argument('plan');a.add_argument('old');a.add_argument('selected');a.add_argument('full')
    args=p.parse_args()
    try:
        if args.op=='snapshot':
            paths=get(args.paths);result=snapshot(args.root,paths,args.flags)
        elif args.op=='select':result=select(get(args.before),get(args.after))
        elif args.op=='run':
            if not 1<=args.timeout<=180:raise ValueError('timeout bounds')
            b,a=get(args.before),get(args.after);plan=select(b,a);result=run(args.root,a,list(SUITES) if args.full else plan['selected'],args.timeout)
        else:result=compare(*map(get,[args.before,args.after,args.plan,args.old,args.selected,args.full]))
        print(canon(result).decode());return 1 if result.get('missedImpactedTests') else 0
    except (ValueError,TypeError,KeyError,OSError,subprocess.TimeoutExpired) as e:
        print(json.dumps({'status':'rejected','reason':type(e).__name__}));return 2
if __name__=='__main__':raise SystemExit(main())

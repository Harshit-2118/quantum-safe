#!/usr/bin/env python3
"""Independent inert source oracle and exact native differential.

The sealed fixture is not an accuracy benchmark. A fresh scanner-owned Python
process handles each cohort; target text is never executed. Raw scanner outputs
remain in the external scratch area, while final review rows use only digests
and assertion labels. No volatile fields are removed from native payloads.
"""
import argparse
import base64
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/'tests/xxl/phase5-python-oracle.json'
FIXTURE_SHA='8047b88e3c7653f6c517daf71ee9296802c17d9b38e7e691798adcdff0997bd5'
ADJUDICATION=ROOT/'tests/xxl/phase5-python-oracle-adjudication.json'
ADJUDICATION_SHA='5a9e99a219f88f46a1c1d2b6afbbdeb6de53ebd4a52664889b3608b7a51e1b0c'
BASELINE_FLOW='7b5cc4018c829770c136ddf8248ca8adb6295c6d2b43e4180bbe0949bc17b083'
WORKERS={'worker-flow':'python-flow.py','tls':'python-tls-flow.py','pq':'python-pq-inventory.py'}

def sha(x):return hashlib.sha256(x).hexdigest()
def encode(obj):return json.dumps(obj,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def canonical(obj):return json.dumps(obj,ensure_ascii=True,separators=(',',':'),sort_keys=True,allow_nan=False).encode('ascii')
def pairs(items):
    row={}
    for key,value in items:
        if key in row:raise ValueError('duplicate JSON member')
        row[key]=value
    return row
def reject(_):raise ValueError('non-finite JSON member')
def load(data):return json.loads(data,object_pairs_hook=pairs,parse_constant=reject)
def worker_hashes(root):return {lane:sha((root/'src/lib'/worker).read_bytes()) for lane,worker in WORKERS.items()}
def fixture(path):
    b=path.read_bytes()
    if sha(b)!=FIXTURE_SHA:raise ValueError('fixture seal mismatch')
    data=load(b)
    if set(data)!={'version','seed','description','cases'} or data['version']!=1: raise ValueError('fixture schema')
    ids=set()
    for case in data['cases']:
        if set(case)!={'id','task','lane','sources','required','forbidden','notes','expectEmpty'}: raise ValueError('case schema')
        if case['id'] in ids or not re.fullmatch(r'(08|10|11|12|13|14)-(0[1-9]|1[0-2])-[PN]',case['id']):raise ValueError('case identity')
        ids.add(case['id'])
        if case['task']!=case['id'][:-2] or case['lane'] not in WORKERS:raise ValueError('case route')
        for name,text in case['sources'].items():
            if not re.fullmatch(r'(?:[A-Za-z_]+/)*[A-Za-z_]+\.py',name) or not isinstance(text,str):raise ValueError('source path or text')
    if len(ids)!=144:raise ValueError('case census')
    return data['cases']

def validated(payload,lane,multi=False):
    if type(payload) is not dict:raise ValueError('payload type')
    if lane=='worker-flow':
        keys={'calls','unresolvedCalls','interproceduralCalls','skippedCalls','limitReached','dynamicImports','dynamicDispatch','classDefinitions','methodResolution','superResolution'}
        if multi:keys|={'modules','imports','issues','files'}
        if set(payload)!=keys:raise ValueError('flow shape')
        for k in ('unresolvedCalls','interproceduralCalls'):
            if type(payload[k]) is not int or payload[k]<0:raise ValueError('flow count')
        if type(payload['limitReached']) is not bool or type(payload['skippedCalls']) is not dict:raise ValueError('flow status')
        if any(type(v) is not int or v<0 for v in payload['skippedCalls'].values()): raise ValueError('skip count')
        for k in ('calls','dynamicImports','dynamicDispatch','classDefinitions','methodResolution','superResolution'):
            if type(payload[k]) is not list or any(type(x) is not dict for x in payload[k]): raise ValueError('flow collection')
        for c in payload['calls']:
            mandatory={'path','algorithm','resolvedCallee','start','end','matchedText','evidence','conditional','callChains'}
            allowed=mandatory|{'displaySpan','aes','nacl','jwt','kdfParameters','operation','algorithmStatus','keySizeStatus','keySizeBits','passwordParameters','hmac'}
            if not mandatory<=set(c) or not set(c)<=allowed:raise ValueError('call keys')
            if type(c['conditional']) is not bool or any(type(c[k]) is not str for k in ('path','algorithm','resolvedCallee','matchedText')) or any(type(c[k]) is not list for k in ('evidence','callChains')):raise ValueError('call type')
            for span in ('start','end'):
                p=c[span]
                if type(p) is not dict or set(p)!={'line','column'} or type(p['line']) is not int or type(p['column']) is not int or p['line']<1 or p['column']<0:raise ValueError('span shape')
        if multi and (type(payload['modules']) is not int or type(payload['files']) is not dict or type(payload['imports']) is not list or type(payload['issues']) is not list):raise ValueError('graph shape')
    elif lane=='tls':
        if set(payload)!={'observations','limited'} or type(payload['limited']) is not bool or type(payload['observations']) is not list:raise ValueError('TLS shape')
    elif lane=='pq':
        if set(payload)!={'status','facts','reasons'} or payload['status'] not in ('bounded','partial','failed') or type(payload['facts']) is not list or type(payload['reasons']) is not list:raise ValueError('PQ shape')
    return payload

def selected(payload,lane):
    if lane=='worker-flow':return payload['calls']
    if lane=='pq':return [item for item in payload['facts'] if item.get('state')=='resolved']
    # The TLS wire represents settings as {name,value} rows. Adapt ONLY the
    # source-first selector vocabulary, not the raw/differential payload.
    rows=[]
    for item in payload['observations']:
        values={entry['name']:entry['value'] for entry in item['settings']}
        if len(values)!=len(item['settings']):raise ValueError('duplicate TLS setting')
        rows.append(dict(item,settings=values))
    return rows

ABSENT=object()
def field(row,key):
    for part in key.split('.'):
        if type(row) is not dict or part not in row:return ABSENT
        row=row[part]
    return row
def matches(row,selector):
    return all(type(field(row,k)) is type(v) and field(row,k)==v for k,v in selector.items())

def assertions(case,payload):
    rows=selected(payload,case['lane'])
    delta=[]
    for i,x in enumerate(case['required']):
        if sum(matches(r,x) for r in rows)!=1:delta.append('required-'+str(i+1))
    for i,x in enumerate(case['forbidden']):
        if any(matches(r,x) for r in rows):delta.append('forbidden-'+str(i+1))
    if case['expectEmpty'] and rows:delta.append('expected-empty')
    if case['lane']=='worker-flow' and payload['limitReached']:delta.append('unexpected-flow-limit')
    if case['lane']=='tls' and payload['limited']:delta.append('unexpected-tls-limit')
    if case['lane']=='pq' and payload['status']=='failed':delta.append('pq-failed')
    # Distinct high-risk, pre-result conditions, kept outside sealed
    # source-first assertions if they require inspecting non-call payload.
    supplemental=[]
    if case['task'] in ('12-10','12-11') and case['lane']=='worker-flow':
        if not payload['skippedCalls'].get('recursive-call',0):
            supplemental.append('recursive-cutoff-not-reported')
    if case['id']=='14-10-P':
        expect=[r for r in rows if r.get('algorithm') in ('SHA-384','SHA-512')]
        if len(expect)!=2 or len({r['start']['column'] for r in expect})!=2: supplemental.append('distinct-utf16-columns')
        else:
            text=next(iter(case['sources'].values())).splitlines()[1]
            starts={a:len(text[:text.index('api.'+f)].encode('utf-16-le'))//2+1 for a,f in [('SHA-384','sha384'),('SHA-512','sha512')]}
            # Flow columns are zero-based: derive exactly from original source.
            if any(item['start']['column']!=starts[item['algorithm']]-1 for item in expect):supplemental.append('utf16-column-origin')
    if case['id']=='11-09-P' and any(f.get('operation')=='key-generation' and f.get('state')=='resolved' for f in payload['facts']):supplemental.append('reference-credit')
    if case['id']=='11-10-P' and any('hybrid' in str(f.get('parameter','')).lower() for f in payload['facts']):supplemental.append('unjustified-hybrid')
    return delta,supplemental,len(rows)

def adjudication_manifest():
    raw=ADJUDICATION.read_bytes()
    if sha(raw)!=ADJUDICATION_SHA:raise ValueError('adjudication seal mismatch')
    data=load(raw)
    if data['sourceSeal']!=FIXTURE_SHA:raise ValueError('adjudication source seal')
    return data

def adjudicate(case,payload,manifest):
    check=manifest['corrections'].get(case['id'])
    if not check:return []
    failures=[]
    for k in ('required','forbidden'):
        for i,assertion in enumerate(check[k]):
            found=sum(matches(row,assertion['selector']) for row in payload[assertion['collection']])
            if (k=='required' and found!=1) or (k=='forbidden' and found):failures.append(k+'-'+str(i+1))
    if check.get('coordinateUnit'):
        # Compute starts directly from the first non-BMP fixture line.
        text=next(iter(case['sources'].values())).splitlines()[1]
        starts={a:len(text[:text.index('api.'+f)].encode('utf-16-le'))//2+1 for a,f in [('SHA-384','sha384'),('SHA-512','sha512')]}
        actual={r['algorithm']:r['start']['column'] for r in payload['calls'] if r['algorithm'] in starts}
        if actual!=starts:failures.append('coordinate-unit')
    return failures

def process_output(args,request,cwd,timeout=15):
    """Capped stdout/stderr in scratch. A timeout or signal is not evidence."""
    with tempfile.TemporaryFile() as o,tempfile.TemporaryFile() as e:
        def limit():
            if os.name=='posix':
                import resource
                resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
        p=subprocess.run(args,input=request,stdout=o,stderr=e,cwd=cwd,timeout=timeout,
                         env={'PATH':os.environ.get('PATH',''),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','TZ':'UTC'},
                         preexec_fn=limit if os.name=='posix' else None)
        if p.returncode!=0:raise RuntimeError('process-exit-'+str(p.returncode))
        if o.tell()>16*1024*1024 or e.tell()>1024*1024:raise RuntimeError('output-cap')
        o.seek(0);e.seek(0)
        raw=o.read()
        # Warnings have no effect on semantic results but any unexpected
        # stderr generation is retained as a hash in the local raw receipt.
        return raw,sha(e.read())

def capture(root,fixture_path,reverse=False):
    hashes=worker_hashes(root); cases=fixture(fixture_path)
    if reverse:cases=list(reversed(cases))
    rows=[]
    flow=runpy.run_path(str(root/'src/lib/python-flow.py'))
    with tempfile.TemporaryDirectory(prefix='qs-phase5-oracle-') as tmp:
        for case in cases:
            try:
                s=case['sources']; lane=case['lane']
                if lane=='worker-flow':
                    if len(s)>1:res=flow['ProjectFlow'](dict(s)).analyze()
                    else:
                        path,text=next(iter(s.items()))
                        res=flow['analyze_flow'](ast.parse(text),text,path)
                    raw=encode(res);stderr=sha(b'')
                else:
                    if len(s)!=1:raise ValueError('sidecar oracle expects one file')
                    path,source=next(iter(s.items()))
                    request={'source':source,'localModules':[]} if lane=='tls' else {'files':[{'path':path,'source':source,'input':1}]}
                    raw,stderr=process_output([sys.executable,'-I','-S','-B',str(root/'src/lib'/WORKERS[lane])],encode(request),tmp)
                    res=load(raw)
                validated(res,lane,len(s)>1)
                truth,supplemental,count=assertions(case,res)
                rows.append(dict(id=case['id'],lane=lane,status='accepted',sourceSha256=sha(canonical(s)),rawSha256=sha(raw),rawBase64=base64.b64encode(raw).decode('ascii'),semanticSha256=sha(canonical(res)),stderrSha256=stderr,
                                 payload=res,truth=truth,supplemental=supplemental,selectedCount=count))
            except Exception as exc:
                rows.append(dict(id=case['id'],lane=case['lane'],status='invalid',error=type(exc).__name__,reason='bounded capture or schema validation failure'))
    if worker_hashes(root)!=hashes:raise RuntimeError('worker changed during capture')
    return dict(version=1,fixtureSha256=FIXTURE_SHA,workerHashes=hashes,runtime=sys.version.split()[0],reverse=reverse,rows=rows)

def run_capture(root,fixture_path,reverse=False):
    with tempfile.TemporaryDirectory(prefix='qs-oracle-run-') as d:
        args=[sys.executable,'-I','-S','-B',str(Path(__file__).resolve()),'--capture',str(root),'--fixture',str(fixture_path)]
        if reverse:args+=['--reverse']
        raw,stderr=process_output(args,b'',d,timeout=90)
        cap=load(raw)
        if set(cap)!={'version','fixtureSha256','workerHashes','runtime','reverse','rows'} or cap['fixtureSha256']!=FIXTURE_SHA or cap['workerHashes']!=worker_hashes(root): raise ValueError('capture provenance')
        if stderr!=sha(b''):raise ValueError('unexpected capture stderr')
        return cap

def compare(base,repeat,candidate,fixture_path,reverse=False):
    expected=fixture(fixture_path)
    adj=adjudication_manifest()
    independent=runpy.run_path(str(ROOT/'scripts/phase5-differential.py'))['compare_payloads']
    all_rows=[]
    for label,artifact in [('base',base),('repeat',repeat),('candidate',candidate)]:
        ids=[c['id'] for c in expected]
        if artifact['reverse']:ids=ids[::-1]
        if [r['id'] for r in artifact['rows']]!=ids:raise ValueError('capture row order or ids')
        if artifact['runtime']!=base['runtime'] or artifact['fixtureSha256']!=FIXTURE_SHA:raise ValueError('capture binding')
        rows={r['id']:r for r in artifact['rows']}
        for c in expected:
            r=rows[c['id']]
            if r['lane']!=c['lane']:raise ValueError('lane binding')
            if r['status']=='accepted':
                raw=base64.b64decode(r['rawBase64'],validate=True)
                if (r['sourceSha256']!=sha(canonical(c['sources'])) or r['semanticSha256']!=sha(canonical(r['payload'])) or r['rawSha256']!=sha(raw) or canonical(load(raw))!=canonical(r['payload'])):raise ValueError('payload binding')
                validated(r['payload'],r['lane'],len(c['sources'])>1)
                if (r['truth'],r['supplemental'],r['selectedCount'])!=assertions(c,r['payload']):raise ValueError('forged assertion')
        all_rows.append(rows)
    a,b,c=all_rows
    records=[]
    for case in expected:
        id=case['id'];x,y,z=a[id],b[id],c[id]
        if any(r['status']!='accepted' for r in (x,y,z)):
            records.append(dict(id=id,task=case['task'],lane=case['lane'],state='invalid',reason='one or more invalid captures',captures=[dict(status=r['status'],error=r.get('error'),reason=r.get('reason')) for r in (x,y,z)]))
            continue
        raw_equal=x['rawSha256']==y['rawSha256']==z['rawSha256']
        semantic_equal=canonical(x['payload'])==canonical(y['payload'])==canonical(z['payload'])
        # Distinct baseline-repeat and baseline-candidate checks; no sorting of
        # observations, no masking fields or confidence/trace/coordinates.
        independent_equal=None
        if x['lane']=='worker-flow':
            route='worker-project' if len(case['sources'])>1 else 'worker-flow'
            independent_equal=all(independent(route,x['payload'],other['payload'],ROOT)['exit']==0 for other in (y,z))
        adj_a,adj_c=adjudicate(case,x['payload'],adj),adjudicate(case,z['payload'],adj)
        state='equal' if raw_equal and semantic_equal and independent_equal is not False else 'delta'
        records.append(dict(id=id,task=case['task'],lane=case['lane'],state=state,
            sourceSha256=x['sourceSha256'],baselineRawSha256=x['rawSha256'],repeatRawSha256=y['rawSha256'],candidateRawSha256=z['rawSha256'],
            baselineSemanticSha256=x['semanticSha256'],candidateSemanticSha256=z['semanticSha256'],truthBaseline=x['truth'],truthCandidate=z['truth'],
            supplementalBaseline=x['supplemental'],supplementalCandidate=z['supplemental'],
            baselineSelected=x['selectedCount'],candidateSelected=z['selectedCount'],
            baselineRepeatEqual=x['rawSha256']==y['rawSha256'] and canonical(x['payload'])==canonical(y['payload']),
            independentComparatorEqual=independent_equal,adjudicationBaseline=adj_a,adjudicationCandidate=adj_c,
            adjudicationCase=id in adj['corrections'],inheritedLimitation=id in adj['inheritedLimitations']))
    return records

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--fixture',type=Path,default=FIXTURE)
    p.add_argument('--capture',type=Path);p.add_argument('--reverse',action='store_true')
    p.add_argument('--baseline',type=Path);p.add_argument('--baseline-repeat',type=Path)
    p.add_argument('--candidate',type=Path,default=ROOT);p.add_argument('--output',type=Path)
    p.add_argument('--capture-baseline-only',action='store_true')
    p.add_argument('--task',help='optional single task selected from the complete capture')
    args=p.parse_args()
    if args.capture:
        sys.stdout.buffer.write(encode(capture(args.capture.resolve(),args.fixture.resolve(),args.reverse)));return 0
    if not args.output or not args.baseline or not args.baseline_repeat: p.error('baseline, baseline-repeat, output required')
    root=args.candidate.resolve(); out=args.output.resolve(); base=args.baseline.resolve();repeat=args.baseline_repeat.resolve()
    if any(out.is_relative_to(x) for x in (root,base,repeat)):p.error('output must be outside scanner roots')
    out.mkdir(parents=True,exist_ok=True)
    a=run_capture(base,args.fixture);b=run_capture(repeat,args.fixture,True)
    if a['workerHashes']['worker-flow']!=BASELINE_FLOW or b['workerHashes']!=a['workerHashes']:raise ValueError('baseline identity')
    for label,art in [('base',a),('base-repeat',b)]: (out/(label+'.local.json')).write_bytes(encode(art))
    if args.capture_baseline_only:c=b
    else:
        c=run_capture(root,args.fixture)
        (out/'candidate.local.json').write_bytes(encode(c))
    rows=compare(a,b,c,args.fixture)
    if args.task:rows=[r for r in rows if r['task']==args.task]
    (out/'receipts.jsonl').write_bytes(b''.join(encode(r)+b'\n' for r in rows))
    summary=dict(fixtureSha256=FIXTURE_SHA,runtime=a['runtime'],baselineWorkerHashes=a['workerHashes'],candidateWorkerHashes=c['workerHashes'],cases=len(rows),
        equal=sum(r['state']=='equal' for r in rows),delta=sum(r['state']=='delta' for r in rows),invalid=sum(r['state']=='invalid' for r in rows),
        adjudicationSha256=ADJUDICATION_SHA,independentComparable=sum(r.get('independentComparatorEqual') is not None for r in rows),independentEqual=sum(r.get('independentComparatorEqual') is True for r in rows),adjudicatedCases=sum(r.get('adjudicationCase',False) for r in rows),adjudicationMisses=sum(bool(r.get('adjudicationCandidate')) for r in rows),inheritedLimitations=sum(r.get('inheritedLimitation',False) for r in rows),truthMisses=sum(bool(r.get('truthCandidate')) for r in rows),supplementalMisses=sum(bool(r.get('supplementalCandidate')) for r in rows),
        allBaselineRepeatsEqual=all(r.get('baselineRepeatEqual') for r in rows),baselineOnly=args.capture_baseline_only)
    (out/'summary.json').write_bytes(encode(summary)+b'\n');print(json.dumps(summary,sort_keys=True))
    for r in rows:
        if r['state']!='equal' or r.get('truthCandidate') or r.get('supplementalCandidate') or r.get('adjudicationCandidate'):
            print(json.dumps({k:r[k] for k in ('id','state','truthCandidate','supplementalCandidate','adjudicationCandidate','reason','captures') if k in r},sort_keys=True))
    return int(any(r['state']!='equal' or r.get('adjudicationCandidate') for r in rows))
if __name__=='__main__':raise SystemExit(main())

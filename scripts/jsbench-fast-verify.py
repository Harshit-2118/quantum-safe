"""Independent standard-library consistency checker for this JSBench handoff.

This verifies a supplied development snapshot, unchanged old score assignments,
reported identities, archive integrity and a derived diagnostic receipt. It
neither imports nor executes the submitted benchmark/scanner/target code, nor
authenticates the supplied source origins. It cannot prove that a reported test
actually ran or replace independent native replay/human review.
"""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import re
import stat
import time
import unicodedata
import zipfile

PINNED_SUMS = 'ca728a1e974775d2c5abfb086b85ddff5f5d0c59c7ed586a95c7b4498b1d7869'
PINNED_TREE = 'f15f42adc50873ec9a948c49392a2baa09d1e41e6dc6ea94150ec4e0d8c2750c'
MAX_TOTAL = 128 * 1024**2
MAX_MEMBER = 24 * 1024**2
MAX_ROWS = 200_000
HASH = re.compile(r'[a-f0-9]{64}\Z')
MODES = ('project', 'isolated')
PHASES = ('base', 'final')
SPLITS = ('repair', 'replication')
FIELDS = ('operation', 'provider', 'family', 'evidenceTier')
REQUIRED = {'tasks.jsonl', 'batches.jsonl', 'metrics.jsonl', 'gates.jsonl',
            'REVIEW.md', 'REPLAY.md', 'LIMITS.md'}
DEVICES = {'CON', 'PRN', 'AUX', 'NUL'} | {n+str(i) for n in ('COM','LPT') for i in range(1,10)}
REDACTION_RULES = (
    re.compile(r'(?:^|[\s"\x27=])/(?:workspace|home|Users|mnt/[a-z]|private/var)/[^\s"\x27]+'),
    re.compile(r'(?i)\b[A-Z]:[\\/](?:Users|Documents and Settings)[\\/]'),
    re.compile(r'-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----'),
    re.compile(r'\b(?:gh[pousr]_[a-zA-Z0-9]{24,}|sk-(?:proj-)?[a-zA-Z0-9_-]{24,})\b'),
)

def need(condition, code):
    if not condition:
        raise ValueError(code)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def canonical(data):
    return json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(',',':'), allow_nan=False).encode()

def strict_object(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, 'duplicate-json-key')
        result[k] = v
    return result

def parse_constant(_):
    raise ValueError('non-finite-number')

def strict_json(data):
    v = json.loads(data.decode('utf8'), object_pairs_hook=strict_object, parse_constant=parse_constant)
    # Python's JSON decoder accepts exponent overflow and lone escaped surrogates.
    # Iterate instead of recursing with hostile nested inputs.
    pending = [v]
    count = 0
    while pending:
        u = pending.pop()
        count += 1
        need(count <= 4_000_000, 'json-node-budget')
        if isinstance(u, dict):
            pending.extend(u.keys())
            pending.extend(u.values())
        elif isinstance(u, list):
            pending.extend(u)
        elif isinstance(u, str):
            u.encode('utf8', errors='strict')
        elif isinstance(u, float):
            need(math.isfinite(u), 'non-finite-number')
    return v

def rows(data):
    need(len(data) <= MAX_MEMBER, 'jsonl-size-budget')
    result = []
    for b in data.splitlines():
        if b.strip():
            need(len(result)<MAX_ROWS, 'jsonl-row-budget')
            v=strict_json(b)
            need(type(v) is dict, 'jsonl-not-object')
            result.append(v)
    return result

def idx(values, key):
    result = {}
    for value in values:
        k = key(value)
        need(k not in result, 'duplicate-identity')
        result[k] = value
    return result

def keyname(name):
    need(isinstance(name,str) and 0 < len(name) <= 320 and not re.search(r'[\\:\x00-\x1f<>?"*|]',name),'unsafe-path')
    for part in name.split('/'):
        need(part and part not in ('.','..') and part==part.rstrip(' .') and not part.startswith(' ') and (not part.startswith('.') or part=='.gitattributes') and part.split('.')[0].upper() not in DEVICES, 'unsafe-path')
    return unicodedata.normalize('NFC',name).casefold()

def archive(path):
    result, seen = {}, set()
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
        need(len(infos)<=5000 and sum(i.file_size for i in infos)<=MAX_TOTAL, 'archive-budget')
        for i in infos:
            name = i.filename
            key = keyname(name)
            need(key not in seen and 0<=i.file_size<=MAX_MEMBER and not i.flag_bits & 1 and stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not i.is_dir(), 'archive-member')
            seen.add(key)
            data=z.read(i)
            need(len(data)==i.file_size,'archive-size')
            result[name]=data
    for key in seen:
        need(not any('/'.join(key.split('/')[:i]) in seen for i in range(1,len(key.split('/')))),'archive-prefix-collision')
    return result

def tree(files):
    return sha(canonical({k:sha(v) for k,v in files.items()}))

def check_disk(path):
    need(path.is_file() and not path.is_symlink() and all(not p.is_symlink() for p in path.parents) and path.stat().st_size<=MAX_TOTAL, 'invalid-input-file')
    return path.read_bytes()

def base_input(handoff):
    sums=check_disk(handoff/'SHA256SUMS')
    need(sha(sums)==PINNED_SUMS,'pinned-input-index')
    seen=set()
    for l in sums.decode('utf8').splitlines():
        h,n=l.split('  ',1)
        key=keyname(n)
        need(key not in seen and bool(HASH.fullmatch(h)), 'bad-input-index')
        seen.add(key)
        need(sha(check_disk(handoff/n))==h, 'changed-input')
    base=strict_json(check_disk(handoff/'base.json'))
    source=archive(handoff/'source.zip')
    need(len(source)==1025 and {k:sha(v) for k,v in source.items()}==base['files'] and tree(source)==PINNED_TREE and base['commit']=='local-'+PINNED_TREE, 'source-baseline')
    return base,source,len(seen)

def added_path(name):
    key=keyname(name)
    need(re.fullmatch(r'(?:(?:scripts|docs|schemas)/jsbench[-_]\w[\w.-]*|scripts/test-jsbench[-_]\w[\w.-]*|tests/xxl/jsbench[-_]\w[\w.-]*)\.(?:py|mjs|js|json|jsonl|md|txt|csv|yaml|yml|ts)',key) is not None,'non-benchmark-delta')
    need(not re.search(r'(?:^|[/_.-])(?:holdout|freeze|evaluation|node_modules|__pycache__)(?:$|[/_.-])',key), 'protected-path')

def reconstruct(base,old,files):
    all_members=dict(files)
    need('manifest.json' in files, 'missing-manifest')
    m=strict_json(all_members.pop('manifest.json'))
    need(type(m) is dict and set(m)=={'base','before','after','files','hashes'},'manifest-schema')
    need(m['base']==base['commit'] and m['before']==PINNED_TREE,'wrong-base')
    need({k:sha(v) for k,v in all_members.items()}==m['hashes'],'archive-member-digest')
    d=dict(old)
    original_keys={keyname(k) for k in old}
    added=set()
    need(isinstance(m['files'],list) and m['files'],'missing-additions')
    for r in m['files']:
        need(type(r) is dict and set(r)=={'path','before','after'},'delta-schema')
        n=r['path']
        added_path(n)
        k=keyname(n)
        need(k not in original_keys and k not in added and r['before'] is None and isinstance(r['after'],str) and bool(HASH.fullmatch(r['after'])), 'old-path-edit-or-duplicate')
        added.add(k)
        need('changes/'+n in all_members,'missing-delta-bytes')
        data=all_members.pop('changes/'+n)
        need(sha(data)==r['after'], 'changed-delta-bytes')
        data.decode('utf8',errors='strict')
        d[n]=data
    need(list(d)[len(old):]==sorted(list(d)[len(old):]),'unsorted-delta')
    need(REQUIRED<=set(all_members) and all(n in REQUIRED or re.fullmatch(r'detail-[A-Za-z0-9-]+\.jsonl',n) for n in all_members),'bad-evidence-members')
    need(m['after']==tree(d),'final-tree-digest')
    for n in all_members:
        # Check evidence only; synthetic fixture literals in changed test code
        # are not inherently leakage. Privacy receipt cannot prove all PII absent.
        text=all_members[n].decode('utf8',errors='strict')
        need(not any(r.search(text) for r in REDACTION_RULES),'privacy-canary')
        if n.endswith('.jsonl'):
            rows(all_members[n])
    return m,d,all_members

def exact_rows(left,right,why):
    # Multiset, not set: duplicated or omitted identical rows are failures.
    need(Counter(canonical(x) for x in left)==Counter(canonical(x) for x in right),why)

def drop(row,*fields):
    return {k:v for k,v in row.items() if k not in fields}

def maximum(ls,ps,canonical_endpoint=False):
    # Independent exact capacity computation. Full-span predictions consume
    # end-specific slots; point-only legacy rows then fill residual capacity.
    a,b=('anchorStart','anchorEnd') if canonical_endpoint else ('start','end')
    def k(r): return (r['file'],r[a],*(r[f] for f in FIELDS))
    caps=Counter((k(l),l[b]) for l in ls)
    full=Counter((k(p),p[b]) for p in ps if p[a] is not None and p.get('locationKind')!='point')
    points=Counter(k(p) for p in ps if p[a] is not None and p.get('locationKind')=='point')
    consumed=caps & full
    rest=Counter()
    for (start,end),n in (caps-consumed).items():
        rest[start]+=n
    return sum(consumed.values())+sum((rest&points).values())

def validate_pairing(ledger,labels,preds,ep):
    labs=idx(labels,lambda x:x['id'])
    pr=idx([p for p in preds if p['inclusion']=='eligible'],lambda x:x['id'])
    used_l=set();used_p=set();tp=0
    sc=Counter()
    a,b=('anchorStart','anchorEnd') if ep=='canonical' else ('start','end')
    for x in ledger:
        l,p=x['label'],x['prediction']
        need(l or p,'empty-pair')
        if l is not None:
            need(l in labs and l not in used_l and labs[l]['file']==x['file'],'label-borrowed-or-duplicated')
            used_l.add(l)
        if p is not None:
            need(p in pr and p not in used_p and pr[p]['file']==x['file'],'prediction-borrowed-or-duplicated')
            used_p.add(p)
        if l and p:
            ll,pp=labs[l],pr[p]
            need(all(ll[k]==pp[k] for k in FIELDS) and ll[a]==pp[a] and (pp.get('locationKind')=='point' or ll[b]==pp[b]),'incompatible-pair')
            tp+=1
        sc['tp' if l and p else 'fn' if l else 'fp']+=1
    need(used_l==set(labs) and used_p==set(pr),'pair-endpoint-missing')
    need(tp==maximum(labels,list(pr.values()),ep=='canonical'),'nonmaximum-pairing')
    return {k:sc[k] for k in ('tp','fp','fn')}

def endpoint_rate(t,p,n,key):
    a,b={'precision':(t,t+p),'recall':(t,t+n),'f1':(2*t,2*t+p+n)}[key]
    return a/b if b else None

def pair_groups(rr):
    return {(m,p,s):[r for r in rr if r['mode']==m and r['phase']==p and r['split']==s] for m in MODES for p in PHASES for s in SPLITS}

def known_development(h,e):
    def local(name):return rows(check_disk(h/name))
    def ev(name):return rows(e['detail-'+name+'.jsonl'])
    mf=idx(strict_json(check_disk(h/'expansion.json')),lambda r:r['id'])
    split=idx(strict_json(check_disk(h/'split.json')),lambda r:r['id'])
    need(len(mf)==31 and set(mf)==set(split) and len({r['repo'] for r in mf.values()})==6,'development-scope')
    for i,x in mf.items():
        need(sha(check_disk(h/x['path']))==x['sha256']==split[i]['sha256'] and x['repo']==split[i]['repo'] and split[i]['split'] in SPLITS and bool(check_disk(h/x['license'])),'stale-development-file')
    for name in ('v3-labels','v3-agreement','v3-transforms'):
        need(e['detail-'+name+'.jsonl']==check_disk(h/'history'/('detail-'+name+'.jsonl')),'reference-bytes-changed')
    original=ev('v3-labels')
    labs=idx(original,lambda r:r['id'])
    eligible={k:v for k,v in labs.items() if v['inclusion']=='eligible'}
    need(len(labs)==479 and len(eligible)==315 and Counter(v['inclusion'] for v in labs.values())=={'eligible':315,'unknown':94,'excluded':70}, 'reference-population')
    jsq=idx(local('js-queue.jsonl'),lambda r:r['id'])
    need(len(jsq)==123 and set(jsq)<=set(eligible),'js-queue-scope')
    for i,q in jsq.items():
        l=eligible[i]
        need(all(q[k]==l[k] for k in ('file','start','end','anchorStart','anchorEnd')) and q['sourceSha256']==mf[q['file']]['sha256'] and q['split']==split[q['file']]['split'],'reference-anchor-drift')

    scope=idx(ev('v3-files'),lambda r:r['id'])
    need(set(scope)==set(mf),'coverage-missing')
    prevscope=idx(local('prior/detail-v3-files.jsonl'),lambda r:r['id'])
    for i,r in scope.items():
        for k in ('sha256','path','repo','split','language','role'):
            need(r[k]==prevscope[i][k],'coverage-context-drift')
        need(r['base']==r['final']==prevscope[i]['final'],'coverage-status-drift')

    prev_ps=[r for r in local('prior/detail-jsproof-projected.jsonl') if r['phase']=='final']
    prev_pairs=[r for r in local('prior/detail-jsproof-pairs.jsonl') if r['phase']=='final']
    prev_raw=[r for r in local('prior/detail-jsproof-raw-product.jsonl') if r['phase']=='final']
    projected=ev('jsbench-replay-projected')
    pairs=ev('jsbench-replay-pairs')
    raw=ev('jsbench-replay-raw')
    need(len(raw)==124 and len(projected)==1680 and len(pairs)==4036,'replay-population')
    pg=pair_groups(projected)
    rg=pair_groups(pairs)
    result={}
    previous_raw=idx(prev_raw,lambda r:(r['mode'],r['file']))
    current_raw=idx(raw,lambda r:(r['mode'],r['phase'],r['file']))
    for mode in MODES:
        for phase in PHASES:
            # Coverage/facts cannot be erased, duplicated or upgraded.
            for f in mf:
                r=current_raw[mode,phase,f]
                old=previous_raw[mode,f]
                need(r['sha256']==mf[f]['sha256'] and r['split']==split[f]['split'] and r['path']==mf[f]['path'],'raw-scope-drift')
                need(all(r[k]==old[k] for k in ('facts','language','status','reasons')),'raw-native-drift')
                facts=idx(r['facts'],lambda x:x['id'])
                for v in facts.values():
                    need(v['evidenceTier']=='source-only' and v['provenance']['runtimeOwnership']=='not-established','raw-tier-upgrade')
            for cohort in SPLITS:
                k=mode,phase,cohort
                ps=pg[k]
                pp=rg[k]
                exact_rows([drop(r,'phase') for r in ps],[drop(r,'phase') for r in prev_ps if r['mode']==mode and r['split']==cohort],'projected-native-drift')
                exact_rows([drop(r,'phase') for r in pp],[drop(r,'phase') for r in prev_pairs if r['mode']==mode and r['split']==cohort],'legacy-pair-drift')
                ls=[r for r in eligible.values() if split[r['file']]['split']==cohort]
                need(all(split[r['file']]['split']==cohort for r in ps+pp),'cross-split')
                for ep in ('strict','canonical'):
                    sc=validate_pairing([r for r in pp if r['endpoint']==ep],ls,ps,ep)
                    result[(mode,phase,cohort,ep)]=sc
                expected={'repair':{'tp':26,'fp':125,'fn':144},'replication':{'tp':51,'fp':39,'fn':94}}
                need(result[(mode,phase,cohort,'strict')]==expected[cohort],'strict-score-drift')
        # Count every historical observation and partition the current JS queue.
        for p in PHASES:
            actual={r['label'] for r in pairs if r['mode']==mode and r['phase']==p and r['endpoint']=='strict' and r['label'] and r['prediction']}
            need(not set(jsq)&actual and len(actual)==77,'strict-js-or-python-drift')

    exact_rows(ev('v3'),[drop(x,'mode','split','endpoint') for x in pairs if x['mode']=='project' and x['endpoint']=='strict'],'primary-pair-ledger-drift')
    exact_rows(ev('v3-predictions'),[drop(x,'mode','split') for x in projected if x['mode']=='project'],'primary-prediction-ledger-drift')

    v2=ev('v2')
    oldv2=local('prior/detail-v2.jsonl')
    for m,expected in (('raw',{'tp':157,'fp':24,'fn':16}),('normalized',{'tp':172,'fp':9,'fn':1})):
        old=[drop(x,'phase') for x in oldv2 if x['mode']==m and x['phase']=='final']
        for p in PHASES:
            current=[drop(x,'phase') for x in v2 if x['mode']==m and x['phase']==p]
            exact_rows(current,old,'v2-identity-drift')
            sc=Counter('tp' if x['label'] and x['prediction'] else 'fn' if x['label'] else 'fp' for x in current)
            need(sc==expected,'v2-score-drift')
    need(len(v2)==758,'v2-extra-rows')
    return {'files':31,'groups':6,'originalLabels':479,'eligible':315,'javascriptEligible':123,'otherEligible':192,'rawFileModePhaseReceipts':len(raw),'strictPairingGroups':8,'canonicalPairingGroups':8,'rawFactsPerModePhase':242,'priorMatched':77,'priorUnmatched':164,'v2Rows':len(v2)},mf,split,eligible,jsq,current_raw,projected

def verify_receipts(handoff,e,d,tree_sha):
    def ev(n):return rows(e[n+'.jsonl'])
    tasks=idx(ev('tasks'),lambda r:r['id'])
    expected=idx(strict_json(check_disk(handoff/'tasks.json')),lambda r:r['id'])
    need(set(tasks)==set(expected) and len(tasks)==108,'task-population')
    batches=idx(ev('batches'),lambda r:r['id'])
    for b in batches.values():
        need(b['tree']==tree_sha and b['suite'] in d and sha(d[b['suite']])==b['suiteSha256'],'stale-suite-receipt')
        need(type(b['exit']) is int and type(b['tests']) is dict and b['tests'] and all(s in ('pass','fail','skip','disputed') for s in b['tests'].values()),'batch-schema')
        need(b['exit']!=0 or 'fail' not in b['tests'].values(),'contradictory-batch')
        need(all(isinstance(b[k],str) and bool(b[k].strip()) for k in ('runtime','environment','suite','command')),'empty-batch-field')
    links=set()
    for r in tasks.values():
        state=r['state']
        need(state in ('pass','fail','partial','blocked'),'task-state')
        if state!='pass':
            need(isinstance(r.get('reason'),str) and r['reason'].strip(),'missing-task-reason')
        if state!='blocked':
            need(all(isinstance(r.get(k),str) and r[k].strip() for k in ('first','observed','expected','mode','batch','test')),'incomplete-task-link')
            b=batches[r['batch']]
            t=r['test']
            need(t in b['tests'],'unlinked-case')
            if state=='pass':
                pair=(b['suite'],t)
                need(pair not in links and b['tests'][t]=='pass','reused-or-failed-proof')
                links.add(pair)
    gates=idx(ev('gates'),lambda r:r['id'])
    need(set('registry depth field closure javascript typescript ajv cli browser lint typecheck build privacy cbom rollback strict'.split())<=set(gates),'gate-population')
    for g in gates.values():
        need(g['tree']==tree_sha and g['status'] in ('pass','fail','skip','disputed'),'stale-gate-receipt')
        if g['status']=='pass':
            need(type(g['exit']) is int and g['exit']==0 and type(g['checks']) is int and g['checks']>0,'forged-green-gate')
        else:
            need(isinstance(g.get('reason'),str) and g['reason'].strip(),'missing-gate-reason')
    metrics=idx(ev('metrics'),lambda r:(r['language'],r['split'],r['match']))
    need(set((l,s,m) for l in ('python','javascript','typescript','java','go') for s in ('development','first','post') for m in ('raw','normalized'))<=set(metrics),'metric-population')
    for r in metrics.values():
        if r.get('unmeasured'):
            need(not any(k in r for k in ('tp','fp','fn')),'unmeasured-with-counts')
            continue
        need(all(type(r[k]) is int and r[k]>=0 for k in ('tp','fp','fn','eligible','unknown','unavailable')),'metric-count')
        t,p,n=r['tp'],r['fp'],r['fn']
        need(t+n==r['eligible'],'metric-denominator')
        for k in ('precision','recall','f1'):
            expected=endpoint_rate(t,p,n,k)
            actual=r[k]
            need(actual is None if expected is None else type(actual) in (int,float) and abs(actual-expected)<1e-9,'metric-rate')
    return {'tasks':len(tasks),'linkedPassingAssertions':len(links),'gates':len(gates),'metrics':len(metrics),'batches':len(batches)}

def candidate_disk(candidate,expected):
    need(candidate.is_dir() and not candidate.is_symlink(),'missing-candidate')
    for name,b in expected.items():
        need(check_disk(candidate/name)==b,'reconstructed-byte-drift')
    actual={}
    for name in ('src','scripts','schemas','docs','tests/xxl'):
        d=candidate/name
        if d.exists():
            for p in d.rglob('*'):
                need(not p.is_symlink(),'candidate-link')
                if p.is_file() and '__pycache__' not in p.parts and p.suffix not in ('.pyc','.tsbuildinfo'):
                    k=p.relative_to(candidate).as_posix()
                    actual[k]=True
    expected_scope={x for x in expected if any(x.startswith(i+'/') for i in ('src','scripts','schemas','docs','tests/xxl'))}
    need(set(actual)==expected_scope,'candidate-extras')

def verify(handoff,out,candidate=None,rollback=None):
    started=time.perf_counter()
    base,old,checks=base_input(handoff)
    m,d,e=reconstruct(base,old,archive(out))
    receipts=verify_receipts(handoff,e,d,m['after'])
    result,mf,split,eligible,jsq,raw,projected=known_development(handoff,e)
    diag=verify_diagnostics(handoff,d,e,mf,split,eligible,jsq,raw,projected)
    if candidate is not None:
        candidate_disk(candidate,d)
    # Reverse the submitted additive delta and independently compare all bytes.
    reverted=dict(d)
    for r in m['files']:
        del reverted[r['path']]
    need(reverted==old and tree(reverted)==PINNED_TREE,'rollback-mismatch')
    if rollback is not None:
        need(not rollback.exists() and not rollback.is_symlink(),'rollback-location-exists')
        rollback.mkdir(parents=True)
        for k,b in reverted.items():
            p=rollback/k
            p.parent.mkdir(parents=True,exist_ok=True)
            with p.open('xb') as f: f.write(b)
        need(all(check_disk(rollback/k)==b for k,b in old.items()) and len([p for p in rollback.rglob('*') if p.is_file()])==len(old),'rollback-byte-drift')
    return {'status':'pass','archiveSha256':sha(check_disk(out)),'baseTree':PINNED_TREE,'candidateTree':m['after'],'members':len(m['hashes'])+1,
            'memberHashes':len(m['hashes']),'inputHashes':checks,'changedPaths':len(m['files']),'candidateFiles':len(d),'rollbackFiles':len(reverted),
            'candidateVerified':candidate is not None,'rollbackWritten':rollback is not None,'legacy':result,'diagnostics':diag,'receipts':receipts,
            'wallMs':round((time.perf_counter()-started)*1000,2),'humanReview':'pending','claim':'consistency only'}

# Independent source-only field dictionary. These are the publicly visible
# semantic policy equivalences, not target-specific reference IDs.
ATTRS = ('operation','family','role','provider','authority','caller','configuration','reachability')
ESTATES = ('supported','abstained','disputed','unsupported','unavailable')
ECOV = ('parsed','partial','unsupported','unavailable','rejected')
ENDPOINT = {'source-operation':('operation','family','role'),'provider':('provider',),'authority':('provider','authority'),'caller':('caller',),'configuration':('configuration',)}
LEXICAL = (
    ('createHmac',('mac-create','HMAC','initialization'),('construct','HMAC','constructor'),('mac','HMAC','mac-configuration'),'public-lexical'),
    ('update',('mac-update','HMAC','update'),('update','HMAC','update'),('mac','HMAC','update'),'public-const-receiver'),
    ('digest',('mac-digest','HMAC','finalization'),('digest','HMAC','finalize'),('mac','HMAC','mac'),'public-const-receiver'),
    ('timingSafeEqual',('constant-time-compare','generic-compare','comparison'),('compare','constant-time comparison','verification-check'),('comparison','constant-time comparison','comparison'),'public-lexical'),
)
CONFIG = {
    'algorithm-allowlist':({'algorithm-policy','algorithm-allowlist-check'},'algorithm-policy-syntax'),
    'algorithm-selection':({'algorithm-policy'},'algorithm-policy-syntax'),
    'algorithm-list-mutation':({'algorithm-policy'},'algorithm-policy-syntax'),
    'membership-test':({'algorithm-policy','algorithm-allowlist-check'},'algorithm-policy-syntax'),
    'curve-allowlist':({'algorithm-policy'},'algorithm-policy-syntax'),
    'predicate-bind':({'algorithm-policy'},'algorithm-policy-syntax'),
    'algorithm-default':({'algorithm-default-expression'},'algorithm-default-syntax'),
    'key-validation':({'key-type-check','key-constraint-check','validate-key-format'},'key-validation-syntax'),
    'signature-length-check':({'key-constraint-check'},'key-constraint-syntax'),
    'curve-check':({'key-constraint-check'},'key-constraint-syntax'),
    'digest-check':({'key-constraint-check'},'key-constraint-syntax'),
    'salt-length-policy':({'key-constraint-check','salt-length-default-assignment'},'key-constraint-syntax'),
    'key-size-policy':({'key-constraint-check'},'key-constraint-syntax'),
    'modulus-size-check':({'key-constraint-check'},'key-constraint-syntax'),
}
PINNED_EVIDENCE = {
 'detail-jsbench-source-sites.jsonl':'502c7fc027a9cdb3b03a6d7fab7d915edaeb945606bfa53e789219d5da8d50b1',
 'detail-jsbench-source-seal.jsonl':'ac2870e7a87a82962083d17f0c1bb6509aba8ff7b8cda3fb11c73baaf5185bdb',
 'detail-jsbench-skeptic-first-sites.jsonl':'5812dfbb73fc5c4f2c27a1f8b7ca9fc52296597cd02e3486a97ec4a590301636',
 'detail-jsbench-skeptic-first-seal.jsonl':'45aa01a37f0ac7ba2da373ae7c9a226c3ec486d9da0f6c4c1fb63567cdee803e',
 'detail-jsbench-adapter-preregistration.jsonl':'976332a770e8f10ad1f1dd8c474e49f1413b17e418b6dc632830d97b6e0891b9',
 'detail-jsbench-contract-preregistration.jsonl':'60baf752884a69964d606c8a5ca83c82829e4a327f3e217e09bc51382ccb9b19',
}
PINNED_POLICY = {'docs/jsbench-contract.md':'c30acf633f477e2c731a3e3ab5e6dfbf4256d6d0573723c602a0e4445736babf',
                 'docs/jsbench-adapter.md':'23c43439ef056e0bf934673588652de6d01b4e6625bfac8cb95d9e8813ffaa37',
                 'docs/jsbench-contract-amendment.md':'e7e3494a5254f416cbd3c4f1d21349fd9123b486e005b7852c08a2f6b0bc5200',
                 'docs/jsbench-adapter-hardening.md':'8aa2d23ed226a052f2afde74785a75b4b5adcb1e0a4b6d8f5937f3f8e997b63a',
                 'docs/jsbench-contract-amendment-a2.md':'aaf68a8c85ebf0dd5ded0abb3fef44010024974300abcc571114943a753903b1'}

def ascii_rows(data):
    return b''.join(json.dumps(r,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')+b'\n' for r in data)

def raw_coords(r):
    return {'unit':'cp','span':[r['start'],r['end']],'selector':[r['anchorStart'],r['anchorEnd']]}

def tuple3(r):
    return tuple(r[n] for n in ATTRS[:3])

def is_interval(v,length):
    return isinstance(v,list) and len(v)==2 and all(type(i) is int for i in v) and 0<=v[0]<v[1]<=length

def field_states(state='unavailable'):
    return {k:(state,None,'none') for k in ATTRS}

def support(value,basis='source'):
    return ('supported',value,basis)

def field_check(actual,expected):
    need(set(actual)==set(ATTRS),'diagnostic-field-population')
    for k,f in actual.items():
        need(type(f) is dict and set(f)=={'state','value','basis','reason'} and isinstance(f['reason'],str) and 0<len(f['reason'])<=200,'diagnostic-field-schema')
        need((f['state'],f['value'],f['basis'])==expected[k],'diagnostic-attribute-forgery')

def check_row(r,anchor,meta,text,expected):
    need(type(r) is dict and set(r)=={'id','path','split','sourceSha256','raw','fields'},'diagnostic-row-schema')
    need(r['path']==meta['path'] and r['split']==meta['split'] and r['sourceSha256']==meta['sourceSha256'],'diagnostic-source-borrow')
    v=raw_coords(anchor)
    need(r['raw']==v and is_interval(v['span'],len(text)) and is_interval(v['selector'],len(text)) and v['span'][0]<=v['selector'][0] and v['selector'][1]<=v['span'][1],'diagnostic-coordinate-drift')
    field_check(r['fields'],expected)

def expected_ref(a,b,cov):
    # Both sealed source-first records must support the same generic
    # interpretation, not only the same spelling.
    if cov not in ('parsed','partial'):return field_states(),None
    if a is None and b is None:return field_states('unsupported'),None
    need(a is not None and b is not None,'missing-review-conjunction')
    out=field_states()
    for k in ATTRS[:3]:out[k]=('unsupported',None,'none')
    matched=None
    for token,source,skeptic,native,qual in LEXICAL:
        c=b['annotation']
        if (tuple3(a)==source and tuple3(c)==skeptic and a['exactCallSelector'] and b['exactCall']
            and a['providerAuthority']==qual and a['requestedModule']=='node:crypto'
            and (b.get('lexicalRequest') or {}).get('request')=='node:crypto'):
            need(matched is None,'ambiguous-review-claim')
            matched=token
            out.update(dict(zip(ATTRS[:3],map(support,source))))
            out['provider']=support('node:crypto')
            out['authority']=support(qual)
    if matched is None and (a.get('operation') is not None or a.get('providerAuthority') in ('public-lexical','public-const-receiver')):
        for k in ('operation','family','role','provider','authority'):out[k]=('disputed',None,'none')
    intent=a['sourceIntent']['kind']
    if a.get('configurationContext') and intent in CONFIG and b['annotation']['operation'] in CONFIG[intent][0] and a['identifierBoundary'] and b['exactNode']:
        out['configuration']=support(CONFIG[intent][1])
    return out,matched

def expected_prediction(nf,proof,text,facts):
    out=field_states()
    for k in ATTRS[:3]:
        out[k]=support(nf[k],'native') if nf[k] not in ('unknown',None) else ('abstained',None,'none')
    need(type(proof) is dict and set(proof)=={'api','constructorApi','definition','lexicalBindingSha256','origin','qualification','reason','receiverDefinition','requestedModule','runtimeAuthority'},'proof-schema')
    need(proof['runtimeAuthority']=='not-established' and nf['evidenceTier']=='source-only','authority-upgrade')
    qual=proof['qualification']
    if qual=='unresolved':
        need(all(proof[k] is None for k in ('requestedModule','definition','receiverDefinition','api','constructorApi','lexicalBindingSha256')),'unresolved-proof-asserted-origin')
        return out,None
    need(qual in ('public-lexical','public-const-receiver') and proof['requestedModule']=='node:crypto'==nf['provider'],'invalid-public-proof')
    span=proof['definition']
    need(type(span) is dict and set(span)=={'start','end'} and is_interval([span['start'],span['end']],len(text)) and span['end']<=nf['start'],'invalid-public-definition')
    # Literal evidence plus selector coordinates are necessary but not
    # sufficient for lexical ownership; a fresh native proof replay is separate.
    need(re.search(r"""['"](?:node:)?crypto['"]""",text[span['start']:span['end']]) is not None,'missing-module-literal')
    need(isinstance(proof['lexicalBindingSha256'],str) and bool(HASH.fullmatch(proof['lexicalBindingSha256'])),'invalid-binding-digest')
    rd=proof['receiverDefinition']
    if qual=='public-const-receiver':
        need(type(rd) is dict and set(rd)=={'start','end'} and is_interval([rd['start'],rd['end']],len(text)) and span['end']<=rd['start']<rd['end']<=nf['start'],'invalid-receiver-proof')
        constructors=[v for v in facts if [v['start'],v['end']]==[rd['start'],rd['end']] and v['provider']=='node:crypto']
        need(len(constructors)==1,'ambiguous-receiver-proof')
    else:need(rd is None,'lexical-proof-receiver-conflict')
    token=proof['api']
    need(isinstance(token,str) and text[nf['anchorStart']:nf['anchorEnd']]==token,'public-selector-proof')
    out['provider']=support('node:crypto')
    out['authority']=support(qual)
    for api,source,skeptic,native,expected_qual in LEXICAL:
        if token==api and tuple3(nf)==native and qual==expected_qual and (qual!='public-const-receiver' or proof['constructorApi']=='createHmac'):
            out.update(dict(zip(ATTRS[:3],map(support,source))))
            return out,api
    return out,None

def combined_state(r,names):
    states={r['fields'][k]['state'] for k in names}
    return next((x for x in ('disputed','unsupported','unavailable','abstained') if x in states),'supported')

def eqsite(r):
    return (r['path'],r['split'],r['sourceSha256'],tuple(r['raw']['span']),tuple(r['raw']['selector']))

def fields_value(r,names):
    return tuple(r['fields'][k]['value'] for k in names)

def independent_endpoint(refs,preds,name,names,jsfull):
    # Unlike the submitted alternating-path matcher, these real exact-value
    # rows partition into complete bipartite equivalence classes. Intersection
    # capacity and sorted IDs give an independent cardinality and tie witness.
    refs=sorted(refs,key=lambda x:x['id']);preds=sorted(preds,key=lambda x:x['id'])
    a=defaultdict(list);b=defaultdict(list)
    ref_states=Counter();pred_states=Counter()
    for r in refs:
        state=combined_state(r,names);ref_states[state]+=1
        if state=='supported':a[(eqsite(r),fields_value(r,names))].append(r['id'])
    for p in preds:
        state=combined_state(p,names);pred_states[state]+=1
        if state=='supported':b[(eqsite(p),fields_value(p,names))].append(p['id'])
    matches=sorted([{'label':i,'prediction':j} for k in a for i,j in zip(a[k],b.get(k,[]))],key=lambda x:x['label'])
    used_r={x['label'] for x in matches};used_p={x['prediction'] for x in matches}
    considered={k[0] for k in a}
    missing=sorted(r for ids in a.values() for r in ids if r not in used_r)
    fp=[];unadjudicated=[];withheld=[]
    for r in preds:
        if r['id'] in used_p:continue
        if combined_state(r,names)!='supported':withheld.append(r['id'])
        elif eqsite(r) in considered:fp.append(r['id'])
        else:unadjudicated.append(r['id'])
    tp,fpn,fn=len(matches),len(fp),len(missing)
    full,evaluable=len(refs),sum(map(len,a.values()))
    need(tp+fn==evaluable and len(preds)==tp+fpn+len(unadjudicated)+len(withheld),'endpoint-partition')
    rates={k:endpoint_rate(tp,fpn,fn,k) for k in ('precision','recall','f1')}
    return {'name':name,'requiredFields':list(names),'full':full,'evaluable':evaluable,'availability':evaluable/full if full else None,'availabilityReason':None if full else 'zero-denominator',
            'tp':tp,'fp':fpn,'fn':fn,**rates,'undefined':{k:'zero-denominator' for k,v in rates.items() if v is None},
            'abstentions':ref_states['abstained'],'disputed':ref_states['disputed'],'unsupported':ref_states['unsupported'],'unavailable':ref_states['unavailable'],
            'predictionAbstentions':pred_states['abstained'],'predictionDisputed':pred_states['disputed'],'predictionUnsupported':pred_states['unsupported'],'predictionUnavailable':pred_states['unavailable'],
            'referenceStates':{k:ref_states[k] for k in ESTATES},'predictionStates':{k:pred_states[k] for k in ESTATES},'assignments':matches,
            'missingReferences':missing,'referenceWithheld':{k:[r['id'] for r in refs if combined_state(r,names)==k] for k in ESTATES if k!='supported'},
            'knownFalsePredictions':fp,'unadjudicatedPredictions':unadjudicated,'withheldPredictions':withheld,'observationCount':len(preds),'censusComplete':False,
            'jsFull':jsfull,'jsAvailability':evaluable/jsfull if jsfull else None}

def independent_uncertainty(refs,preds,files):
    return {'name':'uncertainty','full':len(refs),'observationCount':len(preds),'metrics':None,'reason':'status-and-coverage-not-classification',
            'coverage':{k:sum(f['coverage']==k for f in files) for k in ECOV},
            'referenceFields':{k:{s:sum(r['fields'][k]['state']==s for r in refs) for s in ESTATES} for k in ATTRS},
            'predictionFields':{k:{s:sum(r['fields'][k]['state']==s for r in preds) for s in ESTATES} for k in ATTRS}}

def verify_diagnostics(h,d,e,mf,split,eligible,jsq,raw,projected,phase='final'):
    def ev(name):return rows(e['detail-jsbench-'+name+'.jsonl'])
    need(all(n in e and sha(e[n])==v for n,v in PINNED_EVIDENCE.items()),'source-first-or-preregistration-seal-drift')
    need(all(n in d and sha(d[n])==v for n,v in PINNED_POLICY.items()),'policy-seal-drift')
    seal=ev('source-seal')
    skseal=ev('skeptic-first-seal')
    need(len(seal)==len(skseal)==1,'source-seal-population')
    need(all(n in e and sha(e[n])==digest for n,digest in seal[0]['members'].items()),'source-census-seal-drift')
    for key,name in [('siteHash','skeptic-first-sites'),('censusHash','skeptic-first-census'),('reportHash','skeptic-first-files')]:
        need(skseal[0][key]==sha(e['detail-jsbench-'+name+'.jsonl']),'skeptic-census-seal-drift')
    first=idx(ev('source-sites'),lambda x:x['id'])
    skeptic=idx(ev('skeptic-first-sites'),lambda x:x['id'])
    need(set(first)==set(skeptic)==set(jsq),'reviewed-source-site-population')
    source_text={i:check_disk(h/f['path']).decode('utf8') for i,f in mf.items()}
    public=[]
    for i,q in jsq.items():
        a,b=first[i],skeptic[i]
        for r in (a,b):
            need(all(r[k]==q[k] for k in ('file','split','sourceSha256','start','end','anchorStart','anchorEnd')),'source-review-site-drift')
        t=source_text[q['file']]
        selector=t[q['anchorStart']:q['anchorEnd']]
        need(sha(selector.encode())==a['selectorTokenSha256']==b['selectorHash'],'source-selector-digest')
        f,api=expected_ref(a,b,'parsed')
        if api is not None:public.append(i)
    need(len(public)==4,'public-reference-conjunction')
    census=idx(ev('source-census'),lambda x:x['id'])
    calls=0;unlisted=0
    for r in census.values():
        i=r['file'];t=source_text[i]
        need(r['sourceSha256']==mf[i]['sha256'] and r['split']==split[i]['split'] and r['admittedPath']==mf[i]['path'] and is_interval(r['span'],len(t)),'source-census-coordinate')
        if r['selectorSpan'] is not None:
            a,b=r['selectorSpan']
            need(0<=a<=b<=len(t) and sha(t[a:b].encode())==r['selectorTokenSha256'],'source-census-selector')
        need(set(r['queueIds'])<=set(jsq),'source-census-borrow')
        if r['category']=='call-or-construction':
            calls+=1;unlisted+=not r['queueIds']
    need(calls==1103 and unlisted==1001,'source-census-population')
    sc=idx(ev('skeptic-first-census'),lambda x:x['id'])
    byfile=Counter(x['file'] for x in sc.values() if x['record']=='call')
    need(sum(byfile.values())==1103,'skeptic-call-census-population')

    required=('contract-inputs','site-ledger','prediction-ledger','endpoints','summary','contract-reports','digest-index')
    need(all('detail-jsbench-'+n+'.jsonl' in e for n in required),'missing-diagnostic-receipt')
    inputs=idx(ev('contract-inputs'),lambda r:r['mode'])
    canonical_reports=idx(ev('contract-reports'),lambda r:r['mode'])
    reports=idx(ev('endpoints'),lambda r:(r['mode'],r['split']))
    summary=idx(ev('summary'),lambda r:(r['mode'],r['split']))
    site=idx(ev('site-ledger'),lambda r:(r['mode'],r['reference']['id']))
    ledger=idx(ev('prediction-ledger'),lambda r:(r['mode'],r['id']))
    need(set(inputs)==set(canonical_reports)==set(MODES) and len(site)==630 and len(ledger)==852 and set(reports)==set(summary)=={(m,s) for m in MODES for s in (*SPLITS,'combined')},'diagnostic-ledger-population')
    dig=ev('digest-index')
    need(len(dig)==1 and dig[0]['phase']==phase and dig[0]['version']==1,'diagnostic-digest-index')
    dig=dig[0]
    expected_index={'detail-jsbench-'+n+'.jsonl' for n in required if n!='digest-index'}
    need(set(dig['digests'])==expected_index and all(sha(e[n])==v for n,v in dig['digests'].items()),'diagnostic-receipt-digest')
    origins=dig['inputs']
    need(set(origins)=={'originalLabels','sourceReview','skepticReview','raw','projected','legacyPairs','authority','contract','adapter','preregistration','integrationPolicy','contractAmendment','adapterHardening','contractA2'},'diagnostic-origin-schema')
    for k,name in [('originalLabels','detail-v3-labels.jsonl'),('sourceReview','detail-jsbench-source-sites.jsonl'),('skepticReview','detail-jsbench-skeptic-first-sites.jsonl')]:
        need(origins[k]==sha(e[name]),'diagnostic-origin-digest')
    for k,name in [('contract','scripts/jsbench_contract.py'),('adapter','scripts/jsbench-dual.py'),('preregistration','docs/jsbench-contract.md'),('integrationPolicy','docs/jsbench-adapter.md'),('contractAmendment','docs/jsbench-contract-amendment.md'),('adapterHardening','docs/jsbench-adapter-hardening.md'),('contractA2','docs/jsbench-contract-amendment-a2.md')]:
        need(origins[k]==sha(d[name]),'diagnostic-code-digest')
    for k,name in [('raw','raw'),('projected','projected'),('legacyPairs','pairs')]:
        subset=[r for r in ev('replay-'+name) if r['phase']==phase]
        need(origins[k]==sha(ascii_rows(subset)),'diagnostic-raw-input-digest')

    authority_rows=ev('authority-proofs') if phase=='final' else [r for r in ev('replay-authority') if r['phase']==phase]
    authority_rows=[r for r in authority_rows if r['phase']==phase]
    need(origins['authority']==sha(ascii_rows(authority_rows)),'diagnostic-proof-input-digest')
    exact_rows(authority_rows,[r for r in ev('replay-authority') if r['phase']==phase],'authority-replay-index-drift')
    proofs=idx(authority_rows,lambda r:(r['mode'],r['file'],r['nativeId']))
    need(len(proofs)==484,'authority-proof-population')
    legacy_pairs=[r for r in ev('replay-pairs') if r['phase']==phase and r['endpoint']=='strict']
    files_evidence=idx([r for r in ev('replay-files') if r['phase']==phase],lambda r:(r['mode'],r['id']))
    needed={(m,f,q['id']) for m in MODES for f in mf for q in raw[m,phase,f]['facts']}
    need(set(proofs)==needed,'authority-proof-native-identity')
    def sig(f):
        return tuple(f[k] for k in ('start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier'))
    old_proofs=idx(rows(check_disk(h/'prior/detail-jsproof-authority-native-proof.jsonl')),lambda x:(x['mode'],x['file'],sig(x['fact'])))
    need(len(old_proofs)==len(proofs),'prior-authority-proof-population')
    for m,f,n in needed:
        p=proofs[m,f,n];nf=next(x for x in raw[m,phase,f]['facts'] if x['id']==n)
        prior=old_proofs[m,f,sig(nf)]
        bp=prior['bindingProof'];recv=bp['receiver'];lex=bp['lexicalBinding']
        expected={'qualification':bp['qualification'],'requestedModule':bp['canonicalModuleSpecifier'],'definition':bp['definition'],'receiverDefinition':recv and recv['definition'],
                  'runtimeAuthority':bp['authenticatedAuthority'],'lexicalBindingSha256':sha(lex.encode()) if lex else None,'reason':bp['invalidationReason'],'origin':bp['origin'],'api':bp['api'],'constructorApi':recv and recv['constructorApi']}
        need(expected==p['proof'] and prior['sourceSha256']==p['sourceSha256'],'prior-native-proof-drift')
        need(p['sourceSha256']==mf[f]['sha256'] and p['path']==mf[f]['path'] and p['split']==split[f]['split'] and p['fact']=={k:nf[k] for k in p['fact']} and set(p['fact'])=={'anchorEnd','anchorStart','end','evidenceTier','family','operation','origin','provider','role','start'},'authority-proof-stale-fact')
        expected_prediction(nf,p['proof'],source_text[f],raw[m,phase,f]['facts'])

    checked_fields=0;report_counts=[]
    for m in MODES:
        bundle=inputs[m]
        need(type(bundle) is dict and set(bundle)=={'version','mode','files','references','predictions','legacyStrict'} and bundle['version']==1 and bundle['legacyStrict']=={'tp':77,'fp':164,'fn':238},'contract-input-schema')
        ff=idx(bundle['files'],lambda f:f['path'])
        need(set(ff)=={x['path'] for x in mf.values()},'contract-admission')
        meta={i:{'path':x['path'],'sourceSha256':x['sha256'],'split':split[i]['split'],'coverage':files_evidence[m,i]['status']} for i,x in mf.items()}
        need(all(ff[x['path']]==x for x in meta.values()),'contract-file-drift')
        refs=idx(bundle['references'],lambda r:r['id'])
        preds=idx(bundle['predictions'],lambda r:r['id'])
        need(set(refs)==set(eligible) and len(preds)==236,'contract-row-population')
        projected_mode=idx([r for r in projected if r['mode']==m and r['phase']==phase],lambda r:r['id'])
        paired=idx([r for r in legacy_pairs if r['mode']==m and r['prediction'] is not None],lambda r:r['prediction'])
        need(len(projected_mode)==420 and len(paired)==241,'projected-ledger-population')
        for i,l in eligible.items():
            f=l['file'];r=refs[i]
            ex,api=expected_ref(first.get(i),skeptic.get(i),meta[f]['coverage'])
            check_row(r,l,meta[f],source_text[f],ex)
            checked_fields+=len(ATTRS)
            v=site[m,i]
            need(v['reference']==r and v['lexicalAPI']==api and v['file']==f and v['languageScope']==('javascript' if i in jsq else 'other') and v['approval']=='pending-human-review' and v['original']=={k:l[k] for k in ('id','file','start','end','anchorStart','anchorEnd','operation','family','role','provider','inclusion','evidenceTier')},'original-site-ledger-drift')
        diagnostic=set();native_seen=set()
        for pid,p in projected_mode.items():
            f=p['file'];q=ledger[m,pid];native=p.get('productId')
            need(q['file']==f and q['split']==split[f]['split'] and q['sourceSha256']==mf[f]['sha256'] and q['legacyTier']==p['evidenceTier'] and q['legacyInclusion']==p['inclusion'] and q['legacyMatch']==paired.get(pid,{}).get('label') and q['legacyDisposition']==(('matched' if paired.get(pid,{}).get('label') else 'unmatched') if pid in paired else 'excluded'),'legacy-prediction-ledger-drift')
            need(q['projected']=={k:p.get(k) for k in ('start','end','anchorStart','anchorEnd','provider','operation','family','role','locationKind','productId')},'projected-prediction-ledger-drift')
            if native is None:
                need(q['diagnostic'] is None and q['disposition']=='legacy-point-no-exact-span' and q['lexicalAPI'] is None,'point-upgraded-to-span')
                continue
            diagnostic.add(pid)
            facts=raw[m,phase,f]['facts']
            nf=next(x for x in facts if x['id']==native)
            need((f,native) not in native_seen,'raw-fact-double-counted')
            native_seen.add((f,native))
            proof=proofs[m,f,native]['proof']
            ex,api=expected_prediction(nf,proof,source_text[f],facts)
            check_row(preds[pid],nf,meta[f],source_text[f],ex)
            checked_fields+=len(ATTRS)
            need(q['diagnostic']==preds[pid] and q['lexicalAPI']==api and q['proof']==proof and q['disposition']=='exact-native-span' and q['native']=={k:nf[k] for k in ('id','start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier')},'native-prediction-ledger-drift')
        need(diagnostic==set(preds),'prediction-denominator-drift')
        allnative={(f,x['id']) for f in mf for x in raw[m,phase,f]['facts']}
        suppressed=allnative-native_seen
        need(len(suppressed)==6,'suppressed-companion-population')
        for f,n in suppressed:
            q=ledger[m,n];nf=next(x for x in raw[m,phase,f]['facts'] if x['id']==n)
            need(q['file']==f and q['sourceSha256']==mf[f]['sha256'] and q['split']==split[f]['split'] and q['legacyDisposition']=='suppressed-companion' and q['disposition']=='raw-suppressed-not-double-counted' and q['diagnostic'] is None and q['projected'] is None and q['legacyMatch'] is None and q['native']=={k:nf[k] for k in ('id','start','end','anchorStart','anchorEnd','provider','operation','family','role','origin','evidenceTier')} and q['proof']==proofs[m,f,n]['proof'],'suppressed-companion-upgrade')
        for cohort in (*SPLITS,'combined'):
            subset=lambda r:cohort=='combined' or r['split']==cohort
            rr=[x for x in refs.values() if subset(x)]
            pp=[x for x in preds.values() if subset(x)]
            ff2=sorted([x for x in ff.values() if subset(x)],key=lambda x:x['path'])
            lp=[x for x in legacy_pairs if x['mode']==m and subset(x)]
            t,p,n=sum(x['label'] is not None and x['prediction'] is not None for x in lp),sum(x['label'] is None for x in lp),sum(x['prediction'] is None for x in lp)
            counts={'tp':t,'fp':p,'fn':n}
            rates={k:endpoint_rate(t,p,n,k) for k in ('precision','recall','f1')}
            old={**counts,**rates,'undefined':{k:'zero-denominator' for k,v in rates.items() if v is None}}
            jsfull=sum(x['id'] in jsq for x in rr)
            eps=[independent_endpoint(rr,pp,name,names,jsfull) for name,names in ENDPOINT.items()]
            want={'version':1,'mode':m,'legacyStrict':old,'endpoints':eps,'uncertainty':independent_uncertainty(rr,pp,ff2),'files':ff2,
                  'split':cohort,'phase':phase,'jsFull':jsfull,'otherFull':len(rr)-jsfull,'legacyProjectedCount':sum(subset(x) for x in projected_mode.values()),
                  'legacyUnmatched':p,'diagnosticRawCount':len(pp),'legacyPointCount':sum(subset(x) and not x.get('productId') for x in projected_mode.values()),
                  'rawSuppressedCount':sum(cohort=='combined' or split[f]['split']==cohort for f,n in suppressed),'detectorGain':0}
            actual=reports[m,cohort]
            need(actual==want,'diagnostic-report-arithmetic-or-assignment')
            if cohort=='combined':
                normalize=lambda rs:[{**x,'canonical':x['raw'], 'coverage':ff[x['path']]['coverage']} for x in sorted(rs,key=lambda a:a['id'])]
                clean_eps=[drop(x,'jsFull','jsAvailability') for x in eps]
                canonical_want={'version':1,'mode':m,'legacyStrict':old,'endpoints':clean_eps,'uncertainty':want['uncertainty'],'files':ff2,'references':normalize(rr),'predictions':normalize(pp)}
                need(canonical_reports[m]==canonical_want,'canonical-report-schema-or-identity')
            expected_summary={'mode':m,'split':cohort,'legacyStrict':old,'jsFull':jsfull,'otherFull':len(rr)-jsfull,'detectorGain':0,'endpoints':[{k:x[k] for k in ('name','full','evaluable','jsFull','tp','fp','fn','availability','jsAvailability','abstentions','unsupported','disputed','unavailable','precision','recall','f1','undefined')} for x in eps]}
            need(summary[m,cohort]==expected_summary,'diagnostic-summary-drift')
            report_counts.append({'mode':m,'split':cohort,'endpoints':[{k:x[k] for k in ('name','full','evaluable','tp','fp','fn')} for x in eps]})

    # Each previously added JS operation remains individually visible. Exact
    # ID set, not count-only, from immutable prior receipts.
    added={(r['file'],i) for r in rows(check_disk(h/'prior/detail-jsproof-raw-delta.jsonl')) if r['mode']=='project' for i in r['added'] if raw['project',phase,r['file']]['language']=='javascript'}
    review34=idx(ev('skeptic-raw34'),lambda x:(x['file'],x['id']))
    need(len(added)==34 and set(review34)==added and all(r['eligibleStrictGain'] is False and r['pendingHumanReview'] is True for r in review34.values()),'new-js-audit-population')
    return {'sourceFirstSites':len(first),'independentlyReviewedCalls':calls,'unlistedCalls':unlisted,'publicLexicalReferences':len(public),'siteModeRows':len(site),'predictionModeRows':len(ledger),'proofModeRows':len(proofs),'fieldAssertions':checked_fields,'reports':report_counts,'reviewedNewJsFacts':len(review34)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--handoff',type=Path,required=True)
    parser.add_argument('--archive',type=Path,required=True)
    parser.add_argument('--candidate',type=Path)
    parser.add_argument('--rollback',type=Path)
    parser.add_argument('--json',type=Path)
    a=parser.parse_args()
    try:
        result=verify(a.handoff,a.archive,a.candidate,a.rollback)
    except (ValueError,KeyError,TypeError,IndexError,OSError,zipfile.BadZipFile,RecursionError,RuntimeError,OverflowError) as x:
        # Never echo archive payloads or machine paths.
        reason=str(x)
        safe=reason if re.fullmatch(r'[a-z][a-z-]{1,80}',reason) else type(x).__name__
        print(json.dumps({'status':'fail','reason':safe},sort_keys=True))
        return 1
    if a.json:
        need(not a.json.exists(),'receipt-location-exists')
        with a.json.open('x',encoding='utf8') as out:
            out.write(json.dumps(result,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))
    return 0

if __name__=='__main__':
    raise SystemExit(main())

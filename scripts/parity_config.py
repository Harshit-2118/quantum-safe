#!/usr/bin/env python3
"""Phase 3: offline configuration-proof reconciliation and challenge recount.

Does not feed labels to scanner, execute fixtures, modify the product or claim
runtime/authentication. Existing sealed source-review and synthetic author
contracts are immutable. Use a fresh output directory disjoint from candidate
and handoff. Only explicit development inputs are admitted.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

MODES = ('isolated','project')
SPLITS = ('repair','replication')
GEO = ('start','end','anchorStart','anchorEnd')
FIELDS = ('id',*GEO,'configStart','configEnd','operation','operationKind','relation','category','basis','completeness')
HISTORY = ('detail-configproof-source-a-sealed.jsonl','detail-configproof-projection.jsonl',
           'detail-configproof-challenge-final-delta.jsonl','detail-configproof-challenge-post.jsonl',
           'ph-replay-isolated.json','ph-replay-project.json','ph-sk.log','detail-v3-labels.jsonl')
SIGNED = ('expansion.json','split.json','configuration-queue.jsonl',*(f'history/{x}' for x in HISTORY))
PLAN_SHA = '90aac7ade6e196a81d30c65eac608f989825e9fad6b95007666803094dfc73b2'

def need(p, why):
    if not p: raise ValueError(why)

def unique(pairs):
    d={}
    for k,v in pairs:
        need(k not in d,'duplicate JSON key'); d[k]=v
    return d

def decode(b):
    def bad(_): raise ValueError('nonfinite JSON')
    return json.loads(b,object_pairs_hook=unique,parse_constant=bad)

def read(p): return decode(p.read_bytes())
def rows(p): return [decode(x) for x in p.read_bytes().splitlines() if x.strip()]
def sha(b): return sha256(b).hexdigest()
def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def output(p,items):
    with p.open('xb') as f:
        for x in items: f.write(canon(x)+b'\n')
def idx(a,key):
    d={}
    for x in a:
        k=key(x);need(k not in d,'duplicate identity');d[k]=x
    return d
def explicit(root, rel):
    p=PurePosixPath(rel)
    need(not p.is_absolute() and str(p)==rel and all(x not in ('','.','..') and not x.startswith('.') for x in p.parts) and not any(c in rel for c in '\\:\x00'), 'unsafe path')
    dest=root.joinpath(*p.parts)
    need(dest.resolve(strict=True)==dest and dest.is_file() and not dest.is_symlink(),'linked/missing input')
    return dest

def verified_inputs(h):
    sums={}
    for line in (h/'SHA256SUMS').read_text(encoding='utf-8').splitlines():
        digest,name=line.split('  ',1)
        need(name not in sums and re.fullmatch('[a-f0-9]{64}',digest),'bad checksum list');sums[name]=digest
    for n in SIGNED:
        need(sha(explicit(h,n).read_bytes())==sums.get(n),'stale signed input')
    entries=idx(read(h/'expansion.json'),lambda x:x['id'])
    split=idx(read(h/'split.json'),lambda x:x['id'])
    need(set(entries)==set(split)=={f'R{i:02}' for i in range(1,32)},'admission mismatch')
    data={}
    for k,e in entries.items():
        need(e['path'].startswith('expansion/') and e['role'] in ('source','declaration'),'non-source')
        p=explicit(h,e['path'])
        b=p.read_bytes()
        need(sha(b)==e['sha256']==split[k]['sha256']==sums.get(e['path']) and e['repo']==split[k]['repo'] and split[k]['split'] in SPLITS,'source/split mismatch')
        need(sha1blob(b)==e['blob'],'blob mismatch')
        if p.suffix in ('.js','.mjs','.cjs','.jsx','.ts','.mts','.cts','.tsx'):
            lang='javascript' if p.suffix in ('.js','.mjs','.cjs','.jsx') else 'typescript'
            data[k]={**e,'split':split[k]['split'],'language':lang,'bytes':b,'points':len(b.decode('utf8'))}
    need(len(data)==19 and len({x['sha256'] for x in data.values()})==len({x['path'].casefold() for x in data.values()})==19,'invalid JS/TS admission')
    return data
def sha1blob(b):
    from hashlib import sha1
    return sha1(f'blob {len(b)}\0'.encode()+b).hexdigest()

# Reader threads continuously drain bounded pipes; kill the child if a budget
# is exceeded. Bytes from stderr/stdout never leave receipts except hashes and
# parsed, closed native configuration structures.
def run(args, cwd, timeout=60, limits=(16*1024**2,64*1024)):
    env={'PATH':os.environ.get('PATH',''),'HOME':str(cwd),'TMPDIR':str(cwd),'TEMP':str(cwd),'TMP':str(cwd),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','npm_config_offline':'true','PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1','GOPROXY':'off','GOSUMDB':'off'}
    if 'SystemRoot' in os.environ: env['SystemRoot']=os.environ['SystemRoot']
    p=subprocess.Popen([str(x) for x in args],cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env)
    bufs=[bytearray(),bytearray()]; exceeded=[False,False];start=time.monotonic()
    def drain(i,s):
        while True:
            b=s.read(8192)
            if not b: break
            if len(bufs[i])+len(b)>limits[i]:
                exceeded[i]=True
                try:p.kill()
                except ProcessLookupError:pass
                break
            bufs[i].extend(b)
        s.close()
    tt=[threading.Thread(target=drain,args=(i,s),daemon=True) for i,s in enumerate((p.stdout,p.stderr))]
    for t in tt:t.start()
    expired=False
    try: code=p.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        expired=True;p.kill();code=p.wait()
    for t in tt:t.join(timeout=5)
    need(not expired and not any(exceeded) and not any(t.is_alive() for t in tt),'bounded command failed')
    b,e=map(bytes,bufs)
    return code,b,e,{'exit':code,'elapsedMs':round((time.monotonic()-start)*1000,2),'stdoutSha256':sha(b),'stderrSha256':sha(e),'stdoutBytes':len(b),'stderrBytes':len(e),'timeout':False}

# Exactly the documented previous ConfigProof crosswalk. Source A and B
# determine representability, before predictions are collected.
def crosswalk(a,b):
    cats={('algorithm-allowlist','algorithm-allowlist'):'jwt-algorithm-allowlist',
          ('curve','algorithm-curve-map'):'curve',('salt-length','salt-length'):'salt-length'}
    rels={('membership-check','membership-check'):'validation',('declaration','declaration'):'declaration',
          ('mutation','conditional-mutation'):'mutation',('default-assignment','conditional-default'):'default-assignment'}
    c=cats.get((a['category'],b['category']));r=rels.get((a['relation'],b['relation']))
    reason='unresolved-helper-or-category' if not c else 'unresolved-relation' if not r else None
    return c,r,reason

def reference(h,adm,bfile):
    a=idx(rows(h/'history/detail-configproof-source-a-sealed.jsonl'),lambda x:x['id'])
    b=idx(rows(bfile),lambda x:x['id']);q=idx(rows(h/'configuration-queue.jsonl'),lambda x:x['id'])
    labels=idx(rows(h/'history/detail-v3-labels.jsonl'),lambda x:x['id'])
    need(set(a)==set(b)==set(q) and len(a)==26,'reference identity mismatch')
    out=[]
    for k,z in sorted(q.items()):
        l=labels[k]; aa,bb=a[k],b[k];e=adm[z['file']]
        need(z['sourceSha256']==e['sha256'] and z['split']==e['split'] and z['language']==e['language'],'reference admission mismatch')
        need(l['operation']=='configuration' and l['inclusion']=='eligible' and l['evidenceTier']=='source-only' and l['file']==z['file'] and l['provenance']['sha256']==z['sourceSha256'],'reference scope')
        need(all(x[f]==z[f] for x in (aa,bb) for f in ('file','split','sourceSha256',*GEO)) and all(l[f]==z[f] for f in GEO),'reference geometry mismatch')
        source=e['bytes'].decode('utf8')
        need(0<=z['start']<=z['anchorStart']<z['anchorEnd']<=z['end']<=len(source),'reference span')
        need(sha(source[z['start']:z['end']].encode())==aa['spanSha256'] and sha(source[z['anchorStart']:z['anchorEnd']].encode())==aa['selectorSha256'],'stale source seal')
        c,r,reason=crosswalk(aa,bb)
        out.append({**z,'operation':'configuration','category':c,'relation':r,'evaluable':reason is None,'reason':reason,
                    'sourceACategory':aa['category'],'sourceARelation':aa['relation'],'sourceBCategory':bb['category'],'sourceBRelation':bb['relation'],
                    'runtime':'not-established','authenticatedAuthority':'not-established'})
    return out

def parse_report(d,adm,mode):
    need(set(d)=={'version','mode','scope','authenticatedAuthority','runtime','enrollment','files'} and d['version']==1 and d['scope']=='local-configuration-proof' and d['mode']==mode and d['runtime']==d['authenticatedAuthority']=='not-established' and d['enrollment']=='not-supplied','wrong report contract')
    by_sha=idx(d['files'],lambda x:x['sourceSha256']);need(set(by_sha)=={x['sha256'] for x in adm.values()},'wrong report population')
    result=[];file_rows=[]
    for k,e in sorted(adm.items()):
        f=by_sha[e['sha256']]
        need(set(f)=={'id','sourceSha256','language','status','reasons','facts'} and f['language']==e['language'],'wrong report file')
        need(re.fullmatch(r'cfgfile-[a-f0-9]{40}',f['id']) is not None,'noncanonical file ID')
        for z in f['facts']:
            need(set(z)==set(FIELDS) and re.fullmatch(r'cfg1-[a-f0-9]{40}',z['id']) is not None,'invalid fact shape')
            need(all(type(z[n]) is int for n in (*GEO,'configStart','configEnd')) and 0<=z['start']<=z['anchorStart']<z['anchorEnd']<=z['end']<=e['points'] and 0<=z['configStart']<z['configEnd']<=e['points'],'native geometry')
            need(all(isinstance(z[n],str) and re.fullmatch(r'[a-z][a-z0-9-]{0,60}',z[n]) for n in ('operation','operationKind','category','relation','basis','completeness')),'nonclosed native fact')
            result.append({'mode':mode,'file':k,'split':e['split'],'sourceSha256':e['sha256'],**z})
        file_rows.append({'mode':mode,'file':k,'split':e['split'],'sourceSha256':e['sha256'],'language':e['language'],'status':f['status'],'reasons':f['reasons'],'count':len(f['facts']),'bytes':len(e['bytes'])})
    vals=idx(result,lambda x:(x['mode'],x['file'],x['id']))
    return result,file_rows

def projected(x): return x['operation']=='configuration' and x['completeness'] in ('explicit','default-syntax')
def key(x): return tuple(x[k] for k in ('file','split','sourceSha256',*GEO,'operation','relation','category'))
def assignment(refs,preds):
    rr=defaultdict(list);pp=defaultdict(list)
    for x in refs:
        if x['evaluable']:rr[key(x)].append(x)
    for x in preds: pp[key(x)].append(x)
    pairs={}
    for k in sorted(rr.keys()&pp.keys()):
        for a,b in zip(sorted(rr[k],key=lambda x:x['id']),sorted(pp[k],key=lambda x:x['id'])):pairs[a['id']]=b['id']
    return pairs

def classify_miss(x):
    feat=x['feature']; observed=x['observation']['facts']
    if feat.split(':')[0] in ('spread-before-v-after','duplicate-before-v-after'):
        return 'evidence-insufficiency','Unknown algorithm name; literal field syntax alone does not prove applicability.'
    if feat in ('encrypt:length','encrypt:counter','sign:hash','verify:hash','createHmac:slot-0','createSecretKey:slot-1','deriveBits:salt'):
        return 'dispute','Historical category or applicability differs; preserve original expectation.'
    if any(f['category']==x['target']['category'] and f['completeness']=='uncertain' for f in observed):
        return 'evidence-insufficiency','Syntax observed but value or effective option unavailable.'
    if feat=='optional-public-call':
        return 'evidence-insufficiency','Optional receiver/call can short-circuit; authority or execution unestablished.'
    return 'observed-limitation','Target category/geometry not emitted for this explicit development call.'

def challenge(h,out):
    old=idx(rows(h/'history/detail-configproof-challenge-final-delta.jsonl'),lambda x:x['id'])
    post=idx(rows(h/'history/detail-configproof-challenge-post.jsonl'),lambda x:x['id'])
    now=idx(rows(out/'challenge/detail-configproof-challenge-post.jsonl'),lambda x:x['id'])
    need(set(old)==set(post)==set(now) and len(now)==670,'challenge population mismatch')
    rr=[];totals=Counter();trans=Counter()
    for k,x in sorted(now.items()):
        p=post[k];o=old[k]
        need(all(x[s]==p[s]==o[s] for s in ('mode','expectation','family','feature','sourceSha256')) and x['target']==p['target'],'oracle drift')
        lane='positive' if x['expectation']=='visible' else 'ambiguity' if x['kind']=='ambiguous' else 'negative'
        need(type(x['exact']) is bool and x['coordinate'] and x['privacy'] and not x['error'],'invalid current challenge receipt')
        # Independent recount from closed geometry and actual fact rows; do
        # not simply copy the analyzer harness's exact/semantic booleans.
        t=x['target']; fs=x['observation']['facts']
        same=[f for f in fs if [f['start'],f['end']]==t['call'] and [f['anchorStart'],f['anchorEnd']]==t['sel']
              and f['category']==t['category'] and f['relation']==t['relation'] and f['completeness']=='explicit']
        exact=[f for f in same if [f['configStart'],f['configEnd']]==t['config']]
        observed_exact=len(exact)==1 if lane=='positive' else not same
        observed_semantic=len(same)==1 if lane=='positive' else not same
        need(observed_exact==x['exact'] and observed_semantic==x['semantic'],'challenge native boolean mismatch')
        if lane!='positive':
            ov=[f for f in fs if f['start']<t['call'][1] and t['call'][0]<f['end'] and f['category']==t['category'] and f['relation']==t['relation'] and f['completeness']=='explicit']
            need(x['overlapNegative']==(not ov) and not ov,'negative overlapping target emitted')
        need(type(o['postExact']) is bool and type(p['exact']) is bool,'invalid historical exact state')
        totals[lane]+=1;totals[lane+'Matched']+=x['exact'];trans[(lane,o['firstExact'],o['postExact'],p['exact'],x['exact'])]+=1
        if not x['exact']:
            state,reason=classify_miss(x)
        else: state,reason='agrees','Original exact target fulfilled; not runtime evidence.'
        rr.append({'id':k,'mode':x['mode'],'family':x['family'],'feature':x['feature'],'sourceSha256':x['sourceSha256'],'lane':lane,
                   'expectation':x['expectation'],'firstExact':o['firstExact'],'submittedExact':o['postExact'],'integratedHistoricalExact':p['exact'],'currentExact':x['exact'],
                   'target':x['target'],'facts':x['observation']['facts'],'status':x['status'],'classification':state,'reason':reason})
    return rr,dict(totals),[{'lane':k[0],'old':k[1],'submitted':k[2],'integratedHistorical':k[3],'current':k[4],'count':v} for k,v in sorted(trans.items())]

def main(h,c,out,timeout):
    need(not out.exists() and all(not out.is_relative_to(x) and not x.is_relative_to(out) for x in (h,c)),'output must be fresh and disjoint')
    adm=verified_inputs(h);out.mkdir(mode=0o700,parents=True)
    node=shutil.which('node');need(node is not None,'Node unavailable')
    evidence=[];checks=[]
    def check(i,expected,observed,mode='measurement',ok=True,state=None,reason=None):
        z={'id':i,'state':state or ('pass' if ok else 'fail'),'first':str(observed),'expected':expected,'observed':str(observed),'mode':mode,'batch':'B-CONFIG','test':i}
        if z['state']!='pass': z['reason']=reason or 'Assertion failed'
        checks.append(z)
    def invoke(name,args,accepted=(0,),limit=timeout):
        code,b,e,meta=run(args,out,limit)
        def safe_arg(a):
            a=str(a)
            if a==node:return 'node'
            if a==sys.executable:return 'python3'
            for root,label in ((c,'CANDIDATE'),(h,'HANDOFF'),(out,'OUTPUT')):
                if a==str(root):return label
                if a.startswith(str(root)+os.sep):
                    rel=Path(a).relative_to(root).as_posix()
                    if label=='OUTPUT' and rel.startswith('config-stage-'): return 'STAGED_ROOT'
                    return label+'/'+rel
            need(not a.startswith(('/', '\\')),'unredactable argument')
            return a
        evidence.append({'id':name,**meta,'argv':[safe_arg(a) for a in args],'timeoutSeconds':limit})
        need(code in accepted,'unexpected command exit '+name);return code,b
    _,b=invoke('node-version',[node,'--version'])
    version=b.decode().strip()
    # Reproduce independent source-only B before inspecting predictions.
    invoke('source-review-b',[node,c/'scripts/configproof-skeptic.mjs',h,out/'source-b'])
    refs=reference(h,adm,out/'source-b/detail-configproof-skeptic-source.jsonl')
    output(out/'detail-config-reference.jsonl',refs)
    need(sum(x['evaluable'] for x in refs)==17,'historical crosswalk drift')
    check('09-01','26 exact unique configuration reference identities trace to labels and source seals',len(refs),'review')
    check('09-02','7 repair identities',sum(x['split']=='repair' for x in refs),ok=sum(x['split']=='repair' for x in refs)==7)
    check('09-03','19 replication identities',sum(x['split']=='replication' for x in refs),ok=sum(x['split']=='replication' for x in refs)==19)
    check('09-04','17 representable under frozen A/B category and relation crosswalk',Counter((x['split'],x['evaluable']) for x in refs))
    hist_projection=rows(h/'history/detail-configproof-projection.jsonl')
    allfiles=[];allclaims=[];allsites=[];summary=[]
    with tempfile.TemporaryDirectory(prefix='config-stage-',dir=out) as tmp:
        stage=Path(tmp)
        for x in adm.values():
            path=stage/x['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(x['bytes'])
        for mode in MODES:
            args=[node,c/'scripts/recovery-inventory.mjs','--root',stage,'--mode',mode,'--config-proof']
            for x in adm.values():args+=['--file',x['path']]
            code,b=invoke('config-cli-'+mode,args,(0,2))
            raw,files=parse_report(decode(b),adm,mode);allfiles+=files
            # Exact byte identities (same admitted relative paths): prior full native
            # report and projected rows are compared independently, not just counts.
            prior,pfiles=parse_report(read(h/f'history/ph-replay-{mode}.json'),adm,mode)
            fkey=lambda x:canon(x)
            oldraw=Counter(map(fkey,prior));currraw=Counter(map(fkey,raw))
            pp=[x for x in raw if projected(x)]
            hp=[x for x in hist_projection if x['mode']==mode]
            proj_equal=Counter(map(fkey,pp))==Counter(map(fkey,hp))
            pairs=assignment(refs,pp);oldpairs=assignment(refs,hp)
            used=set(pairs.values())
            need(len(used)==len(pairs),'noninjective assignment')
            for f in raw:
                disposition='paired' if f['id'] in used else 'unassessed-projected' if projected(f) else 'withheld-operation' if f['operation']!='configuration' else 'withheld-completeness'
                allclaims.append({**f,'disposition':disposition,'authority':'not-established','runtime':'not-established'})
            for x in refs:
                at=[f['id'] for f in raw if f['file']==x['file'] and all(f[k]==x[k] for k in GEO)]
                allsites.append({'mode':mode,'id':x['id'],'file':x['file'],'split':x['split'],'evaluable':x['evaluable'],'freshMatch':pairs.get(x['id']),'historicalMatch':oldpairs.get(x['id']),
                                 'nativeAtExactGeometry':at,'residual':'matched' if x['id'] in pairs else x['reason'] or ('no-native-exact-site' if not at else 'relation-category-completeness-mismatch')})
            summary.append({'mode':mode,'exit':code,'files':len(files),'raw':len(raw),'projection':len(pp),'matched':len(pairs),'historicalMatched':len(oldpairs),
                'historicalRawEqual':oldraw==currraw,'historicalProjectionEqual':proj_equal,'roles':dict(Counter(x['role'] for x in adm.values())),'languages':dict(Counter(x['language'] for x in adm.values())),'withheldByOperationCompleteness':[(list(k),v) for k,v in sorted(Counter((f['operation'],f['completeness']) for f in raw if not projected(f)).items())],'scope':'19 explicitly admitted JS/TS files; source-only config sidecar, exact geometry','samePairs':pairs==oldpairs,'historicalFileStatesEqual':files==pfiles,
                'dispositions':dict(Counter(x['disposition'] for x in allclaims if x['mode']==mode)),
                'split':{s:{'population':sum(x['split']==s for x in refs),'evaluable':sum(x['split']==s and x['evaluable'] for x in refs),'matches':sum(x['split']==s and x['id'] in pairs for x in refs)} for s in SPLITS},
                'precision':None,'f1':None,'precisionReason':'No independent complete prediction census; unassessed extras are not false predictions.'})
        for x in adm.values():need((stage/x['path']).read_bytes()==x['bytes'],'staged bytes changed')
    output(out/'detail-config-files.jsonl',allfiles);output(out/'detail-config-claims.jsonl',allclaims);output(out/'detail-config-sites.jsonl',allsites)
    output(out/'detail-config-summary.jsonl',summary)
    check('09-05','12 exact historical reference assignments each mode; same label and prediction identity in fresh CLI',[(x['mode'],x['matched'],x['samePairs']) for x in summary],'native',all(x['matched']==12 and x['samePairs'] for x in summary))
    check('09-06','46 explicit projected unassessed extras each mode, no false-positive or precision claim',[(x['mode'],x['dispositions']) for x in summary],'measurement',all(x['dispositions'].get('unassessed-projected')==46 and x['precision'] is None for x in summary))
    check('09-07','58 projected rows each mode, historical projection byte-field identical',[(x['mode'],x['projection'],x['historicalProjectionEqual']) for x in summary],'measurement',all(x['projection']==58 and x['historicalProjectionEqual'] for x in summary))
    check('09-08','87 full raw configuration-proof facts per mode; exact historical identity + semantics',[(x['mode'],x['raw'],x['historicalRawEqual'],x['dispositions']) for x in summary],'native',all(x['raw']==87 and x['historicalRawEqual'] for x in summary))
    invoke('challenge-author',[sys.executable,'-I','-B',c/'scripts/configproof-challenge-author.py',out/'plan.json'])
    need(sha((out/'plan.json').read_bytes())==PLAN_SHA,'challenge seal mismatch')
    code,_=invoke('challenge-native',[node,c/'scripts/configproof-challenge-native.mjs',c,out/'plan.json',out/'challenge','post'],(0,1))
    rr,totals,transition=challenge(h,out)
    output(out/'detail-config-challenge.jsonl',rr)
    output(out/'detail-config-challenge-summary.jsonl',[{'totals':totals,'transition':transition,'nativeExit':code,'planSha256':PLAN_SHA}])
    check('09-09','670 placement identity and unchanged oracle, 217/289 current exact positives recounted',f"{totals['positiveMatched']}/{totals['positive']}; child exit {code}; submitted vs integrated historical distinct, 60 exact gains",'native',totals['positiveMatched']==217 and totals['positive']==289 and sum(x['count'] for x in transition if x['lane']=='positive' and x['old'])==241 and sum(x['count'] for x in transition if x['lane']=='positive' and x['submitted'])==157 and sum(x['count'] for x in transition if x['lane']=='positive' and x['integratedHistorical'])==217 and sum(x['count'] for x in transition if x['lane']=='positive' and not x['submitted'] and x['current'])==60)
    check('09-10','295/295 exact negative target controls including three isolated project-only positives',f"{totals['negativeMatched']}/{totals['negative']}",'native',totals['negativeMatched']==totals['negative']==295)
    check('09-11','86/86 ambiguity controls preserve withholding',f"{totals['ambiguityMatched']}/{totals['ambiguity']}",'native',totals['ambiguityMatched']==totals['ambiguity']==86)
    miss=[x for x in rr if x['lane']=='positive' and not x['currentExact']]
    check('09-12','72 distinct residual positive misses accounted for (historical oracle unchanged)',f"{len(miss)}: "+str(Counter(x['classification'] for x in miss)),'review',len(miss)==72)
    _,b=invoke('skeptic-probes',[node,c/'scripts/configproof-skeptic-probes.mjs'],(0,1))
    sk=read(h/'history/ph-sk.log');sknow=decode(b)
    need(sk['planSha256']==sknow['planSha256'] and len(sknow['tests'])==174,'skeptic oracle mismatch')
    before=idx(sk['tests'],lambda x:(x['id'],x['mode']));after=idx(sknow['tests'],lambda x:(x['id'],x['mode']))
    need(set(before)==set(after),'skeptic identity drift')
    skrows=[{**after[k],'historicStatus':before[k]['status'],'historicEvidenceEqual':before[k].get('reportSha256')==after[k].get('reportSha256')} for k in sorted(after)]
    output(out/'detail-config-skeptic.jsonl',skrows)
    _,b=invoke('policy-context',[node,c/'scripts/test-configproof-policy-context.mjs'])
    pol=decode(b)['tests'];output(out/'detail-config-policy.jsonl',pol)
    def skeptic(id): return [x for x in skrows if x['id'].startswith(id)]
    def context(id): return [x for x in pol if x['id'].startswith(id)]
    for tid,case in [('10-01','SP-57-'),('10-02','SP-60-')]:
        actual=skeptic(case)
        check(tid,'Reproduce original skeptic discrepancy in both modes without assuming JOSE authority',[(x['mode'],x['status'],x.get('selected')) for x in actual],'review',len(actual)==2 and all(x['status']=='fail' and not x.get('selected') for x in actual))
    for tid,case in [('10-03','PC02-'),('10-04','PC06-'),('10-05','PC09-')]:
        actual=context(case)
        corroboration=[z for key_ in (('SP-66-','SP-71-') if tid=='10-04' else ()) for z in skeptic(key_)]
        check(tid,'Both independent policy-context modes match declared expectation',[(x['mode'],x['expectExplicit'],x['explicit'],x['status']) for x in actual]+[(x['id'],x['mode'],x['status']) for x in corroboration],'native',len(actual)==2 and all(x['status']=='pass' for x in actual) and (tid!='10-04' or len(corroboration)==4 and all(x['status']=='pass' for x in corroboration)))
    # New inert counterexamples are authored in a separate source-only test
    # script; these use the actual public CLI in isolated and project modes.
    _,b=invoke('configuration-contrasts',[node,c/'scripts/parity-config-contrasts.mjs',c,out/'contrasts'])
    contrast=decode(b);output(out/'detail-config-contrasts.jsonl',contrast['tests'])
    for tid,name in [('10-06','opaque-pre-spread'),('10-07','computed-name'),('10-08','dynamic-selector'),('10-09','ctr-length'),('10-10','hmac-sign-fields'),('10-11','hmac-verify-fields')]:
        actual=[x for x in contrast['tests'] if x['group']==name]
        check(tid,'Controlled contrast distinguishes visible syntax and applicable configuration without runtime claims',[(x['id'],x['mode'],x['observed'],x['status']) for x in actual],'native',len(actual)>=4 and all(x['status']=='pass' for x in actual))
    packet=[]
    for n,x in enumerate(miss,1):
        packet.append({'adjudicationId':f'Q{n:03}','caseId':x['id'],'mode':x['mode'],'feature':x['feature'],'originalExpectation':x['expectation'],'observation':x['classification'],'reason':x['reason'],'sourceSha256':x['sourceSha256'],'humanDecision':None})
    for n,x in enumerate([x for x in skrows if x['status']=='fail'],len(packet)+1):
        packet.append({'adjudicationId':f'Q{n:03}','caseId':x['id'],'mode':x['mode'],'originalExpectation':'explicit JWT allowlist','observation':'dispute','reason':'Generic property and membership without lexical JOSE sink. Compare PC02 with PC06/PC09 and SP66/SP71.','humanDecision':None})
    output(out/'detail-config-adjudication.jsonl',packet)
    check('10-12','76 neutral source-independent decision IDs, blank decisions, untouched original expectations',len(packet),'review',len(packet)==76 and all(x['humanDecision'] is None for x in packet))
    output(out/'detail-config-receipts.jsonl',[{'runtime':version,'typescript':read(c/'node_modules/typescript/package.json')['version'],'ajv':read(c/'node_modules/ajv/package.json')['version'],'evidenceTier':'native-node-typescript-kit','commands':evidence}])
    output(out/'detail-config-tasks.jsonl',checks)
    print(json.dumps({'tests':{x['id']:x['state'] for x in checks},'summary':summary,'challenge':totals,'skeptic':sknow['counts'],'runtime':version},sort_keys=True))
    return 0 if all(x['state']=='pass' for x in checks) else 1

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--handoff',required=True,type=Path);p.add_argument('--candidate',required=True,type=Path);p.add_argument('--output',required=True,type=Path);p.add_argument('--timeout',type=int,default=60)
    a=p.parse_args()
    try:
        need(1<=a.timeout<=300,'timeout range')
        sys.exit(main(a.handoff.resolve(strict=True),a.candidate.resolve(strict=True),a.output.resolve(),a.timeout))
    except (ValueError,OSError,KeyError,TypeError,IndexError,subprocess.SubprocessError) as e:
        print('Configuration parity rejected: '+(str(e) if isinstance(e,ValueError) and re.fullmatch(r'[A-Za-z][A-Za-z0-9 _-]{0,140}',str(e)) else type(e).__name__),file=sys.stderr);sys.exit(2)

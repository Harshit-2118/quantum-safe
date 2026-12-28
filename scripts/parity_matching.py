#!/usr/bin/env python3
"""Development-only command parity, not a replacement for the V3 strict scorer."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

HERE = Path(__file__).resolve().parent
CROSSWALK_PATH = HERE / 'parity-crosswalk-v1.json'
CROSSWALK_SHA = '0e2394bef90651f413e6d591e378236980ffb1e4bf349dfeacfa16160bd62e07'
COMMANDS = ('default-scan', 'default-python-syntax', 'source-inventory')
MODES = ('isolated', 'project')
STATUSES = ('complete', 'partial', 'unavailable', 'error', 'omitted')
LANGUAGES = ('python', 'javascript', 'typescript')
UNKNOWN = {'unknown', 'unavailable', 'not-applicable', 'ambiguous', 'dynamic', None}
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}\Z')
HEX = re.compile(r'[a-f0-9]{64}\Z')
INPUT_PINS={
 'expansion.json':'871b15f6812ae4699bcef19489536fa9c26d73828bbaf2715508bea8a951674f',
 'split.json':'158f713fc5b8c7e6325ced27ac5c66ad2e2967be5200b8b7f347432ec9f450bf',
 'history/detail-v3-labels.jsonl':'b11493dea9f1670d093e762498b038de33bd8d51f82e795df6b71c27d5fbcc8b',
 'history/detail-v3-files.jsonl':'70c558c5e030d87dd56a3c40bb507a8061d8efd46c6b0301f0e7e0446b3bfeeb',
 'history/detail-jsproof-pairs.jsonl':'0f49cfe57af4f5f0d9905596a511c5db0e53dcf667e5b5f91f011a18e60d42b1'}

def need(ok, reason):
    if not ok:
        raise ValueError(reason)

def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique_pairs(pairs):
    result = {}
    for k,v in pairs:
        need(k not in result, 'duplicate JSON field')
        result[k] = v
    return result

def decode(data):
    x = json.loads(data, object_pairs_hook=unique_pairs, parse_constant=lambda _: need(False,'nonfinite JSON'))
    canonical(x)
    return x

def jsonl(data):
    return [decode(line) for line in data.splitlines() if line.strip()]

def rows(path):
    return jsonl(path.read_bytes())

def pinned_bytes(root,name):
    need(name in INPUT_PINS,'unrecognized pinned input')
    cur=Path(root)
    for part in name.split('/'):
        cur/=part
        need(not cur.is_symlink(),'linked pinned input')
    need(cur.is_file(),'missing pinned input')
    data=cur.read_bytes()
    need(sha(data)==INPUT_PINS[name],'stale pinned input')
    return data

def load_crosswalk():
    raw = CROSSWALK_PATH.read_bytes()
    need(sha(raw) == CROSSWALK_SHA, 'crosswalk seal mismatch')
    x = decode(raw)
    catalog = decode((HERE.parent/'src/lib/rule-identifiers.json').read_bytes())
    x['defaultFamilyVocab'] = sorted({r[0] for r in catalog} | {'SHA-384','HMAC-SHA256','HMAC-SHA512','AES API'})
    return x

def index(rows_, field):
    out = {}
    for r in rows_:
        k = r.get(field)
        need(isinstance(k,str) and ID.fullmatch(k) and k not in out,'duplicate or invalid row ID')
        out[k] = r
    return out

def read_expansion_file(root, relative):
    need(isinstance(relative,str) and '\\' not in relative and ':' not in relative and relative.startswith('expansion/'),'bad expansion path')
    p = PurePosixPath(relative)
    need(p.as_posix()==relative and not p.is_absolute() and all(q not in ('.','..','') for q in relative.split('/')),'unsafe expansion path')
    cur=root
    for part in p.parts:
        cur=cur/part
        need(not cur.is_symlink(),'linked expansion path')
    need(cur.is_file(),'expansion file missing')
    return cur.read_bytes()

def valid_span(r,length):
    s,e,a,b=(r.get(k) for k in ('start','end','anchorStart','anchorEnd'))
    return all(type(v) is int for v in (s,e,a,b)) and 0<=s<=a<b<=e<=length

def point_offset(text,line,column):
    """Exact LF/CRLF 1-based UTF-16 -> codepoint point; reject surrogate split."""
    if type(line) is not int or type(column) is not int or line<1 or column<1:
        return None
    if re.search(r'\r(?!\n)|[\u2028\u2029]',text):
        return None
    # Default CLI's TextDecoder strips leading BOM; offsets stay in original text.
    bom=int(text.startswith('\ufeff'))
    segments=text[bom:].split('\n')
    if line>len(segments):
        return None
    before=bom+sum(len(s)+1 for s in segments[:line-1])
    segment=segments[line-1]
    if line<len(segments) and segment.endswith('\r'):
        segment=segment[:-1]
    remaining=column-1
    for i,ch in enumerate(segment):
        if not remaining:return before+i
        remaining-=2 if ord(ch)>0xffff else 1
        if remaining<0:return None
    return before+len(segment) if remaining==0 else None

def eligible_identity(label):
    return tuple(label[a] for a in ('file','start','end','operation','family','provider','evidenceTier'))

def ensure_unique_eligible(labels):
    ids=[eligible_identity(l) for l in labels if l['inclusion']=='eligible']
    need(len(ids)==len(set(ids)),'duplicate eligible reference site')

def load_population(handoff):
    """Sealed historical labels and exact approved bytes; never discover a directory."""
    root=Path(handoff).resolve(strict=True)
    expansion=index(decode(pinned_bytes(root,'expansion.json')),'id')
    splits=index(decode(pinned_bytes(root,'split.json')),'id')
    fs=index(jsonl(pinned_bytes(root,'history/detail-v3-files.jsonl')),'id')
    ls=index(jsonl(pinned_bytes(root,'history/detail-v3-labels.jsonl')),'id')
    need(len(expansion)==31 and set(expansion)==set(splits)==set(fs),'population file identities drift')
    need(len({r['repo'] for r in fs.values()})==6,'repository cohort drift')
    seen_paths=set(); identities=set(); text={}
    for k,m in expansion.items():
        f,sp=fs[k],splits[k]
        need(all(f.get(a)==m.get(a) for a in ('path','repo','role','sha256')) and all(f.get(a)==sp.get(a) for a in ('repo','sha256','split')),'inconsistent file identity')
        need(m['path'].casefold() not in seen_paths,'path alias')
        seen_paths.add(m['path'].casefold())
        b=read_expansion_file(root,m['path'])
        need(sha(b)==m['sha256'] and hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==m['blob'],'stale source')
        s=b.decode('utf-8')
        need(len(s)==f['length'],'source length mismatch')
        f['bytes']=len(b);text[k]=s
        need(f['language'] in LANGUAGES and f['split'] in ('repair','replication'),'invalid language/split')
    for label in ls.values():
        file=label.get('file')
        need(file in fs and valid_span(label,fs[file]['length']),'invalid reference geometry')
        m=expansion[file]
        need(all(label['provenance'].get(a)==m[a] for a in ('repo','sha256','blob','commit')),'reference provenance drift')
        need(label['inclusion'] in ('eligible','unknown','excluded'),'unknown reference inclusion')
        if label['inclusion']=='eligible':
            ident=tuple(label[a] for a in ('file','start','end','operation','family','provider','evidenceTier'))
            need(ident not in identities,'duplicate eligible reference site')
            identities.add(ident)
            need(fs[file]['role']=='source' and label['evidenceTier'] in ('source-only','bound-static'),'reference role/tier incompatible')
            need(all(label[a] not in UNKNOWN for a in ('operation','family','provider')),'eligible label has unknown primary attributes')
    ensure_unique_eligible(ls.values())
    need(Counter(l['inclusion'] for l in ls.values())=={'eligible':315,'unknown':94,'excluded':70},'reference inclusion population drift')
    need(not any(l['inclusion']=='eligible' and fs[l['file']]['language']=='typescript' for l in ls.values()),'TypeScript denominator drift')
    return fs,ls,text

def historical_recount(handoff,files,labels):
    """Recount supplied old pair rows; never relabel them as fresh command results."""
    history=pinned_bytes(handoff,'history/detail-jsproof-pairs.jsonl')
    bins=defaultdict(list)
    for r in jsonl(history):
        if r.get('endpoint')=='strict':
            bins[r['phase'],r['mode']].append(r)
    result=[]
    for (phase,mode),hist in sorted(bins.items()):
        seen_l=set();seen_p=set();groups=defaultdict(Counter)
        for r in hist:
            f=files[r['file']]
            l,p=r['label'],r['prediction']
            need(r['split']==f['split'] and (l is not None or p is not None),'historical pair scope drift')
            if l:
                need(l not in seen_l and labels[l]['file']==r['file'] and labels[l]['inclusion']=='eligible','historical label double-spend')
                seen_l.add(l)
            if p:
                need(p not in seen_p,'historical prediction double-spend')
                seen_p.add(p)
            outcome='tp' if l and p else 'fp' if p else 'fn'
            for dim in ('overall','repo','language','split','final'):
                groups[dim, f[dim] if dim!='overall' else 'all'][outcome]+=1
        need(seen_l=={k for k,v in labels.items() if v['inclusion']=='eligible'},'historical eligible reference omissions')
        strata=[dict(dimension=d,key=k,**{n:c[n] for n in ('tp','fp','fn')},recall=ratio(c['tp'],c['tp']+c['fn']),precision=ratio(c['tp'],c['tp']+c['fp'])) for (d,k),c in sorted(groups.items())]
        result.append({'phase':phase,'mode':mode,'endpoint':'historical-v3-strict','rows':len(hist),'strata':strata})
    return {'freshEvidence':False,'pairReceiptSha256':sha(history),'historicalPopulation':'all 31 historical files partial; not complete-only accuracy','runs':result}

def ratio(n,d):
    return n/d if d else None

def known_provider(callee,policy):
    if not isinstance(callee,str):
        return None
    for p in policy['providerPrefixes']:
        if callee.startswith(p+'.'):
            return 'node:crypto' if p=='crypto' else p
    return None

def normalized_source(raw,policy,length):
    need(valid_span(raw,length),'malformed source-inventory span')
    op,fam=raw.get('operation'),raw.get('family')
    if op not in policy['operations']:op=None
    if fam not in policy['families']:fam=None
    fam=policy['familyAliases'].get(fam,fam)
    op=policy['operationAliases'].get(op,op)
    if op=='comparison' and fam=='constant-time-compare':op='constant-time-compare'
    # The runner redacts to the product closed provider vocabulary; no callee inference.
    provider=raw.get('provider')
    if not isinstance(provider,str) or not ID.fullmatch(provider):provider=None
    if provider=='OpenSSL.SSL' and op=='tls-policy' and fam=='TLS' and raw.get('origin') in ('call','configuration'):
        provider='OpenSSL'
    tier='source-only' if raw.get('evidenceTier')=='source-only' else None
    native_op=raw.get('operation') if raw.get('operation') in policy['operations'] else None
    native_fam=raw.get('family') if raw.get('family') in policy['families'] else None
    origin=raw.get('origin') if raw.get('origin') in ('call','configuration','declaration') else None
    return {'locationKind':'span',**{k:raw[k] for k in ('start','end','anchorStart','anchorEnd')},
            'operation':op,'family':fam,'provider':provider,'evidenceTier':tier,'origin':origin,
            'mapping': 'closed-native-source-fields','nativeOperation':native_op,'nativeFamily':native_fam,'nativeProvider':raw.get('provider') if provider is not None else None,
            'usable':tier=='source-only' and origin in ('call','configuration') and op is not None and fam not in UNKNOWN}

def normalized_default(raw,policy,families,length,source):
    """Only native bound dataFlow can supply semantic attributes."""
    d=raw.get('dataFlow')
    d=d if isinstance(d,dict) else {}
    # The receipt runner retains native fields only, either under dataFlow or
    # as explicitly named redacted convenience fields.
    callee=d.get('resolvedCallee',raw.get('callee'))
    typed=d.get('operation',raw.get('operation'))
    algorithm=d.get('algorithm',raw.get('flowAlgorithm',raw.get('algorithm')))
    algorithm_status=d.get('algorithmStatus',raw.get('algorithmStatus'))
    rule=raw.get('family')
    method=d.get('method',raw.get('bindingMethod',raw.get('method')))
    point=raw.get('point')
    if point is None and raw.get('start')==raw.get('end'):
        point=raw.get('start')
    native_point=point
    if raw.get('line') is not None or raw.get('column') is not None:
        expected=point_offset(source,raw.get('line'),raw.get('column'))
        unsupported_breaks=bool(re.search(r'\r(?!\n)|[\u2028\u2029]',source))
        if unsupported_breaks:
            # Text findings can preserve native line conventions incompatible
            # with parser semantics; never project those into semantic geometry.
            point=None
        else:need(point==expected,'stale UTF-16 point')
    need(point is None or type(point) is int and 0<=point<=length,'invalid default finding point')
    if point==length:point=None
    selector=raw.get('selectorPoint')
    if selector is not None:
        need(type(selector) is int and 0<=selector<length and type(raw.get('selectorLine')) is int and type(raw.get('selectorColumn')) is int and selector==point_offset(source,raw['selectorLine'],raw['selectorColumn']),'invalid separately native selector')
    provider=known_provider(callee,policy)
    bound=(raw.get('evidenceTier')=='bound-static' and raw.get('evidenceScope')=='source-bound'
           and provider is not None and isinstance(method,str) and method!='unknown'
           and raw.get('sourceContextKind') not in ('comment','string','import','type-reference'))
    op=None;family=None;mapping='not-semantic'
    if bound:
        if typed in policy['typedOperations']:
            op=policy['operationAliases'].get(typed,typed)
            mapping='typed-native-operation'
            if typed=='signature-configuration' and callee in ('node:crypto.createSign','crypto.createSign'):op='signing-configuration'
            if typed=='aead-configuration':
                if callee in ('node:crypto.createCipheriv','crypto.createCipheriv'):op='encryption'
                elif callee in ('node:crypto.createDecipheriv','crypto.createDecipheriv'):op='decryption'
        elif typed in UNKNOWN:
            op=policy['exactBoundCallees'].get(callee)
            if op:mapping='exact-bound-provider-api'
        if rule in families and algorithm==rule and algorithm_status!='unresolved-key-type':
            family=rule
            alias=policy['familyAliasesByExactCallee'].get(callee)
            if alias and op=='kdf' and family==alias[0]:
                family=alias[1];mapping+=';closed-family-alias'
    return {'locationKind':'point','point':point,'selectorPoint':selector,'operation':op,
            'family':family,'provider':provider if bound else None,'evidenceTier':'bound-static' if bound else 'metadata-only' if raw.get('evidenceTier')=='metadata-only' else 'text',
            'origin':None,'mapping':mapping,'nativePoint':native_point,'nativeRule':rule if rule in families else None,'nativeAlgorithm':algorithm if algorithm in families else None,'nativeOperation':typed if typed in policy['typedOperations'] else None,'usable':bound and point is not None and op is not None and family not in UNKNOWN}

def representable(label,file,command,cw):
    """Field-contract capability, not proof detector implements every API."""
    if file['role']!='source':return False,'declaration-execution-negative'
    if command=='source-inventory':
        p=cw['sourceInventory']
        ops={p['operationAliases'].get(x,x) for x in p['operations']}
        fams={p['familyAliases'].get(x,x) for x in p['families']}
    else:
        p=cw['defaultScan']
        if file['language']=='python' and command=='default-scan':
            return False,'automatic-python-regex-only'
        ops={p['operationAliases'].get(x,x) for x in p['typedOperations']}|set(p['exactBoundCallees'].values())|{'signing-configuration'}
        fams=set(cw['defaultFamilyVocab'])|{v[1] for v in p['familyAliasesByExactCallee'].values()}
    if label['operation'] not in ops:return False,'operation-not-expressible'
    if label['family'] not in fams:return False,'family-not-expressible'
    return True,'schema-field-capable'

def geometry(label,pred):
    if label['file']!=pred['file']:return False
    if pred['locationKind']=='span':
        return ((label['start'],label['end'])==(pred['start'],pred['end'])
            or (label['anchorStart'],label['anchorEnd'])==(pred['anchorStart'],pred['anchorEnd']))
    if pred['locationKind']=='point':
        return label['start']==pred['point'] or pred.get('selectorPoint')==label['anchorStart']
    return False

def field_differences(label,pred):
    return [k for k in ('operation','family','provider','evidenceTier') if label[k]!=pred.get(k)]

def assign_graph(graph):
    """Maximum cardinality; deterministic traversal independent of JSON order."""
    neighbors={k:sorted(set(v)) for k,v in graph.items()}
    owner={}
    def augment(l,seen):
        for p in neighbors[l]:
            if p in seen:continue
            seen.add(p)
            if p not in owner or augment(owner[p],seen):
                owner[p]=l
                return True
        return False
    for l in sorted(neighbors,key=lambda k:(len(neighbors[k]),k)):
        augment(l,set())
    return {l:p for p,l in sorted(owner.items())}

def assignments(labels,predictions):
    graph={l:[] for l in labels}
    byfile=defaultdict(list)
    for p,x in predictions.items():
        if x['usable']:byfile[x['file']].append(p)
    for l,label in labels.items():
        graph[l]=sorted(p for p in byfile[label['file']] if geometry(label,predictions[p]) and label['operation']==predictions[p]['operation'] and label['family']==predictions[p]['family'])
    return graph,assign_graph(graph)

def attribute_rows(label,pred):
    return {
      'operation':'exact' if label['operation']==pred['operation'] else 'different',
      'family':'exact' if label['family']==pred['family'] else 'different',
      'provider':'unassessed' if pred['provider'] is None else 'exact' if label['provider']==pred['provider'] else 'different',
      'authority':'same-tier' if label['evidenceTier']==pred['evidenceTier'] else 'incomparable-tier',
      'invocation':('exact-point' if pred['point']==label['start'] else 'exact-native-selector-point') if pred['locationKind']=='point' else 'exact-invocation-span' if (pred['start'],pred['end'])==(label['start'],label['end']) else 'exact-selector-span',
      'configuration':'syntax-only' if pred.get('origin')=='configuration' else 'unassessed',
      'context':'unassessed',
      'execution':'unassessed'}

def build_run(command,mode,records,files,labels,sources,cw):
    raw_files=index([f for r in records for f in r['files']],'fileId')
    need(set(raw_files)==set(files),'missing/duplicate file receipt')
    predictions={}
    eligible={k:l for k,l in labels.items() if l['inclusion']=='eligible'}
    file_metadata={}
    for f,meta in sorted(files.items()):
        r=raw_files[f]
        need(r.get('sha256')==meta['sha256'] and r.get('bytes')==meta['bytes'],'receipt source digest/byte mismatch')
        status=r.get('status')
        need(status in STATUSES,'unknown receipt status')
        seen=r.get('seenBytes')
        need(seen is None or type(seen) is int and 0<=seen<=meta['bytes'],'invalid seen byte count')
        file_metadata[f]={k:meta[k] for k in ('repo','language','split','role','bytes','sha256')}
        file_metadata[f].update({'status':status,'seenBytes':seen})
        parser=r.get('parserStatus')
        reasons=r.get('reasons',[])
        need(isinstance(reasons,list) and all(isinstance(x,str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,119}',x) for x in reasons),'unsafe receipt reason')
        need(parser is None or isinstance(parser,str) and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,119}',parser),'unsafe parser status')
        file_metadata[f].update(parserStatus=parser,reasons=sorted(set(reasons)))
        for raw in r.get('predictions',[]):
            pid=raw.get('id')
            need(isinstance(pid,str) and ID.fullmatch(pid),'invalid prediction ID')
            # Finding IDs may coincide across command/mode or files; local composite unique.
            key=f+':'+pid
            need(key not in predictions,'duplicate prediction identity')
            if command=='source-inventory':
                row=normalized_source(raw,cw['sourceInventory'],meta['length'])
            else:
                row=normalized_default(raw,cw['defaultScan'],cw['defaultFamilyVocab'],meta['length'],sources[f])
            row.update({'id':key,'nativeId':pid,'file':f})
            if status not in ('complete','partial'):row['usable']=False
            predictions[key]=row
        # File-level semantic capability is separate from byte admission.
        file_metadata[f]['semanticAvailable']=status in ('complete','partial') and not (
            parser in ('unavailable','other-withheld','parser-unavailable','unsupported','unsupported-language','regex-only','lexical-only','omitted','not-requested','missing','not-reported','withheld','parser-failed','parse-error','worker-failed','line-length-limit','syntax-line-break-mismatch')
            or any(reason in ('metadata-only-report','python-worker-timeout','python-worker-failed','python-worker-invalid-json','source-worker-contract-rejected','native-typescript-parser-unavailable-or-failed') for reason in reasons)
            or (command=='default-scan' and meta['language']=='python'))
        if not file_metadata[f]['semanticAvailable']:
            for p in predictions.values():
                if p['file']==f:p['usable']=False
    site_rows=[]
    candidate_labels={}
    for lid,l in sorted(eligible.items()):
        fm=file_metadata[l['file']]
        represent,reason=representable(l,files[l['file']],command,cw)
        eval_=represent and fm['semanticAvailable']
        if eval_:candidate_labels[lid]=l
        base={'id':lid,'file':l['file'],'operation':l['operation'],'family':l['family'],'provider':l['provider'],
              'referenceTier':l['evidenceTier'],'referenceRole':l['role'],'representable':represent,'evaluated':eval_,
              'state':'unmatched' if eval_ else 'unavailable' if represent else 'incomparable',
              'reason':'no-exact-comparable-row' if eval_ else 'analysis-unavailable-or-omitted' if represent else reason,
              'prediction':None,'ambiguous':False,'attributes':None,
              'related':[]}
        site_rows.append(base)
    graph,pairs=assignments(candidate_labels,predictions)
    reverse=Counter(p for ps in graph.values() for p in ps)
    predicted_owners={p:l for l,p in pairs.items()}
    byfile=defaultdict(list)
    for p,pr in predictions.items():byfile[pr['file']].append(p)
    for out in site_rows:
        lid=out['id'];l=eligible[lid]
        if lid in graph:
            out['ambiguous']=len(graph[lid])>1 or any(reverse[p]>1 for p in graph[lid])
        nearby=sorted(p for p in byfile[l['file']] if geometry(l,predictions[p]))
        # Every listed relation is exact geometry only; no fuzzy matches.
        out['related']=[{'prediction':p,'differences':field_differences(l,predictions[p]),'usable':predictions[p]['usable']} for p in nearby]
        if lid in pairs:
            p=pairs[lid];out.update(state='exact',reason='exact-operation-family-geometry',prediction=p,attributes=attribute_rows(l,predictions[p]))
        elif out['evaluated']:
            if graph[lid]:out['reason']='one-to-one-capacity'
            elif any(predictions[p]['usable'] for p in nearby):out['reason']='attribute-disagreement'
            elif nearby:out['reason']='unassessed-native-text-or-unknown'
            else:out['reason']='no-native-comparable-geometry'
    prediction_rows=[]
    all_byfile=defaultdict(list)
    for l in labels.values():all_byfile[l['file']].append(l)
    for p,pr in sorted(predictions.items()):
        l=predicted_owners.get(p)
        geometry_labels=sorted(r['id'] for r in all_byfile[pr['file']] if geometry(r,pr))
        if l:
            status='matched';reason='exact-operation-family-geometry'
        elif not pr['usable']:
            status='unassessed';reason='text-unknown-or-unavailable'
        elif any(r in eligible for r in geometry_labels):
            status='unmatched';reason='capacity-or-attribute-or-incompatible-contract'
        elif geometry_labels:
            status='unassessed';reason='only-unknown-or-excluded-reference-geometry'
        else:
            status='unassessed';reason='no-adjudicable-reference-geometry'
        prediction_rows.append({**pr,'state':status,'reason':reason,'label':l,'relatedLabels':geometry_labels})
    unattributed=[];unreported=[]
    for r in records:
        summary=r.get('summary',{})
        n=summary.get('unattributedPredictions')
        reported=summary.get('reportedFindings')
        if n is None or reported is None:
            need(n is None and reported is None and r.get('failure') is not None,'invalid unknown prediction count')
            unreported.append(sorted(f['fileId'] for f in r['files']))
            continue
        need(type(n) is int and n>=0,'invalid unattributed prediction count')
        disclosed=sum(len(f.get('predictions',[])) for f in r['files'])
        if reported is not None:need(type(reported) is int and reported==disclosed+n,'native finding accounting mismatch')
        if n:
            file_ids=sorted(f['fileId'] for f in r['files']); scope=[files[f] for f in file_ids]
            one=lambda attr: next(iter({f[attr] for f in scope})) if len({f[attr] for f in scope})==1 else 'mixed-unallocated'
            unattributed.append({'fileIds':file_ids,'count':n,'repo':one('repo'),'split':one('split'),'language':one('language'),'reason':'source-attribution-withheld'})
    run={'command':command,'mode':mode,'files':[{'id':k,**v} for k,v in sorted(file_metadata.items())],
         'sites':site_rows,'predictions':prediction_rows,'unattributed':sorted(unattributed,key=lambda r:r['fileIds']),'unreportedPredictionInvocations':sorted(unreported)}
    native_scope={}
    for k in ('reportedFiles','reportedBytes','reportedFindings','unattributedPredictions'):
        values=[r.get('summary',{}).get(k) for r in records]
        need(all(v is None or type(v) is int and v>=0 for v in values),'invalid native summary')
        known=[v for v in values if v is not None]
        native_scope[k]={'total':sum(known) if len(known)==len(values) else None,'knownSubtotal':sum(known),'knownInvocations':len(known),'unknownInvocations':len(values)-len(known)}
    run['nativeScope']=native_scope
    run['fileScope']={'admittedFiles':len(files),'admittedBytes':sum(f['bytes'] for f in files.values()),'statuses':dict(sorted(Counter(f['status'] for f in run['files']).items())),'seenBytesWithFileAttribution':sum(f['seenBytes'] or 0 for f in run['files']),'unknownSeenByteFiles':sum(f['seenBytes'] is None for f in run['files'])}
    run['summaries']=summaries(run,labels,files)
    return run

def summaries(run,labels,files):
    fm={f['id']:f for f in run['files']}
    sites=run['sites'];preds=run['predictions']
    opaque=run.get('unattributed',[])
    dimensions={'overall':['all'],'language':list(LANGUAGES)+['mixed-unallocated'],
      'repo':sorted({m['repo'] for m in files.values()}),'family':sorted({l['family'] for l in labels.values() if l['inclusion']=='eligible'}|{p['family'] or 'unknown' for p in preds}|{'unknown'}),
      'split':['repair','replication'],'coverage':list(STATUSES),
      'confidence':['source-only','bound-static','text','metadata-only','unknown']}
    strata=[]
    for dim,keys in dimensions.items():
        for key in keys:
            def label_belongs(l):
                if dim=='overall':return True
                if dim=='family':return l['family']==key
                if dim=='confidence':return l['evidenceTier']==key
                return fm[l['file']]['status' if dim=='coverage' else dim]==key
            def pred_belongs(p):
                if dim=='overall':return True
                if dim=='family':return (p['family'] or 'unknown')==key
                if dim=='confidence':return (p['evidenceTier'] or 'unknown')==key
                return fm[p['file']]['status' if dim=='coverage' else dim]==key
            lrows=[l for l in labels.values() if label_belongs(l)]
            ss=[s for s in sites if label_belongs(labels[s['id']])]
            pp=[p for p in preds if pred_belongs(p)]
            e=len(ss);r=sum(s['representable'] for s in ss);v=sum(s['evaluated'] for s in ss)
            c=Counter(s['state'] for s in ss)
            need(e==r+c['incomparable'] and r==v+c['unavailable'] and v==c['exact']+c['unmatched'],'impossible site partition')
            n=Counter(p['state'] for p in pp)
            opaque_count=sum(o['count'] for o in opaque if dim=='overall' or dim in ('repo','language','split') and o[dim]==key or dim in ('family','confidence') and key=='unknown' or dim=='coverage' and key=='unavailable')
            attributes={name:dict(sorted(Counter(s['attributes'][name] for s in ss if s['attributes'] is not None).items())) for name in ('operation','family','provider','authority','invocation','configuration','context','execution')}
            strata.append({'dimension':dim,'key':key,'eligible':e,'representable':r,'evaluated':v,
              'exact':c['exact'],'unmatched':c['unmatched'],'ambiguous':sum(s['ambiguous'] for s in ss),
              'unavailable':c['unavailable'],'incomparable':c['incomparable'],
              'unknown':sum(l['inclusion']=='unknown' for l in lrows),'excluded':sum(l['inclusion']=='excluded' for l in lrows),
              'predictions':len(pp)+opaque_count,'predictionCountScope':'known subtotal; no count for failed invocations' if run.get('unreportedPredictionInvocations') else 'all reported predictions','attributedPredictions':len(pp),'unattributedPredictions':opaque_count,'matchedPredictions':n['matched'],'unmatchedPredictions':n['unmatched'],'unassessedPredictions':n['unassessed']+opaque_count,
              'endToEndEligibleSiteReach':ratio(c['exact'],e),'conditionalAgreement':ratio(c['exact'],v),
              'precision':None,'precisionReason':'no complete adjudicable prediction census','attributeAgreement':attributes})
    repos=[s for s in strata if s['dimension']=='repo']
    def macro(field):
        values=[r[field] for r in repos if r[field] is not None]
        return {'value':sum(values)/len(values) if values else None,'repositories':len(values),'weighting':'equal weight per nonempty repository denominator'}
    return {'strata':strata,'repositoryMacro':{'endToEndEligibleSiteReach':macro('endToEndEligibleSiteReach'),'conditionalAgreement':macro('conditionalAgreement')},
      'scopeWarning':'Exposed development material; six dependent repositories; no holdout or human accuracy claim.'}

def classify_factorial(*, same_contract, native_before, native_after, old_old, new_old, old_new, new_new):
    """Four observed projection cells on identified raw operation sets.

    This helper is for controlled future version comparisons, NOT cross-command
    causality. Missing cells never receive attribution credit.
    """
    if not same_contract:return 'incompatible-contracts'
    if native_before is None or native_after is None or any(type(v) is not bool for v in (old_old,new_old,old_new,new_new)):
        return 'unresolved-evidence'
    if native_before and not native_after and old_old and not new_new:return 'lost-native-fact'
    if not old_old and new_new:
        if new_old and old_new:return 'multiple-sufficient-causes'
        if new_old:return 'detector-only-gain' if native_before!=native_after else 'unresolved-evidence'
        if old_new:return 'adapter-only-gain'
        return 'joint-gain' if native_before!=native_after else 'unresolved-evidence'
    if old_old and not new_new:
        if not new_old and not old_new:return 'multiple-loss-causes'
        if not new_old:return 'detector-loss' if native_before!=native_after else 'unresolved-evidence'
        if not old_new:return 'adapter-loss'
        return 'joint-loss'
    return 'no-match-state-change'

def compare_runs(runs):
    by={(r['command'],r['mode']):r for r in runs};out=[]
    for mode in MODES:
        inv=by.get(('source-inventory',mode))
        if not inv:continue
        for command in COMMANDS[:2]:
            default=by.get((command,mode))
            if not default:continue
            ds={s['id']:s for s in default['sites']};ss={s['id']:s for s in inv['sites']}
            a={l for l,s in ds.items() if s['state']=='exact'};b={l for l,s in ss.items() if s['state']=='exact'}
            out.append({'mode':mode,'defaultCommand':command,'optionalCommand':'source-inventory',
                'both':sorted(a&b),
                'defaultOnly':[{'site':l,'prediction':ds[l]['prediction'],'otherState':ss[l]['state'],'otherReason':ss[l]['reason']} for l in sorted(a-b)],
                'optionalOnly':[{'site':l,'prediction':ss[l]['prediction'],'otherState':ds[l]['state'],'otherReason':ds[l]['reason']} for l in sorted(b-a)],
                'neither':sorted(set(ds)-(a|b)),
                'attribution':'different command contracts on identical source, not detector change or regression','detectorChange':'not-measured','mappingChange':'not-measured','factorialAttribution':'incompatible-contracts'})
    return out

def build_report(handoff,receipts):
    """Report only supplied complete cohorts; no file discovery or target execution.

    The public development-parity command validates lane, tree and receipt seals
    before calling this accounting layer. This function also independently pins
    population inputs but is not a freshness or receipt authentication service.
    """
    handoff=Path(handoff)
    cw=load_crosswalk();files,labels,sources=load_population(handoff)
    groups=defaultdict(list)
    for r in receipts:
        need(r.get('version')==1 and r.get('command') in COMMANDS and r.get('mode') in MODES and isinstance(r.get('files'),list) and bool(r['files']),'unknown receipt identity')
        groups[r['command'],r['mode']].append(r)
    modes={m for c,m in groups}
    need(bool(modes) and set(groups)==set((c,m) for c in COMMANDS for m in modes),'missing command/mode cohort')
    runs=[build_run(c,m,records,files,labels,sources,cw) for (c,m),records in sorted(groups.items())]
    return {'version':1,'endpoint':cw['endpoint'],'crosswalkSha256':CROSSWALK_SHA,
       'labelsSha256':INPUT_PINS['history/detail-v3-labels.jsonl'],
       'receiptSha256':sha(canonical(sorted(receipts,key=lambda r:(r['command'],r['mode'],tuple(sorted(f['fileId'] for f in r['files'])))))),
       'population':dict(Counter(l['inclusion'] for l in labels.values())),
       'history':historical_recount(handoff,files,labels),'runs':runs,'comparison':compare_runs(runs),
       'scope':'development-only observed operation/family agreement, not protection, execution, or vulnerability'}

def report_sections(analysis):
    """Operator-ready tables; no source excerpts or inferred runtime claims."""
    runs=analysis['runs']
    columns=['Command','Mode','Group','Eligible','Representable','Evaluated','Exact','Missed comparable','Incomparable','Unavailable','Reach','Conditional agreement','Unassessed predictions']
    def display(v):
        return 'n/a' if v is None else f'{100*v:.2f}%'
    def table(dim):
        return [[r['command'],r['mode'],s['key'],s['eligible'],s['representable'],s['evaluated'],s['exact'],s['unmatched'],s['incomparable'],s['unavailable'],display(s['endToEndEligibleSiteReach']),display(s['conditionalAgreement']),s['unassessedPredictions']]
            for r in runs for s in r['summaries']['strata'] if s['dimension']==dim]
    sections=[{'title':'New command-specific operation/family agreement','note':'Exact source geometry and operation/family only. Reach = exact/all eligible; conditional = exact/evaluated; provider and authority differ separately; precision null. Exposed development cohort. Not V3 strict.', 'columns':columns,'rows':table('overall')},
      {'title':'Per-language agreement','note':'TypeScript has no eligible reference population; pooled JS/TS estimates are deliberately not fabricated. Mixed-unallocated concerns only anonymous predictions.','columns':columns,'rows':table('language')},
      {'title':'Per-repository agreement','columns':columns,'rows':table('repo')},
      {'title':'Coverage strata','note':'Complete, partial and unavailable remain distinct. Partial never means all relevant code inspected.','columns':columns,'rows':table('coverage')},
      {'title':'Equal-weight repository macro','columns':['Command','Mode','Reach','Repository count','Conditional agreement','Repository count'],
       'rows':[[r['command'],r['mode'],display((m:=r['summaries']['repositoryMacro'])['endToEndEligibleSiteReach']['value']),m['endToEndEligibleSiteReach']['repositories'],display(m['conditionalAgreement']['value']),m['conditionalAgreement']['repositories']] for r in runs]},
      {'title':'Matched-site attribute limits','note':'A same-tier label records source or bound-static evidence; neither is runtime execution. Provider disagreements never silently become agreement.',
       'columns':['Command','Mode','Exact','Same tier','Different tier','Same provider','Different provider','Provider unassessed'],
       'rows':[[r['command'],r['mode'],o['exact'],a['authority'].get('same-tier',0),a['authority'].get('incomparable-tier',0),a['provider'].get('exact',0),a['provider'].get('different',0),a['provider'].get('unassessed',0)] for r in runs for o in r['summaries']['strata'] if o['dimension']=='overall' for a in [o['attributeAgreement']]]}]
    return sections

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--handoff',type=Path,required=True)
    p.add_argument('--receipts',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    report=build_report(args.handoff,rows(args.receipts))
    with args.output.open('xb') as f:f.write(canonical(report)+b'\n')

if __name__=='__main__':main()

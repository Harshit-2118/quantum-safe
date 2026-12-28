#!/usr/bin/env python3
"""Independent Phase 3 receipt recount. Does not import the measuring or matching modules.

Only named development handoff manifests and JSONL evidence are read. The
historical strict endpoint is a recount, not an independent detector run.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import zipfile
import re
from fractions import Fraction

class Invalid(ValueError): pass

def require(ok, code):
    if not ok:
        raise Invalid(code)

def strict_pairs(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, 'duplicate-json-key')
        obj[key] = value
    return obj

def no_constant(_):
    raise Invalid('nonfinite-json')

def decode(raw):
    return json.loads(raw, object_pairs_hook=strict_pairs, parse_constant=no_constant)

def read_json(path):
    return decode(Path(path).read_bytes())

def read_jsonl(path):
    return [decode(line) for line in Path(path).read_bytes().splitlines() if line.strip()]

def index(rows, key):
    result = {}
    for row in rows:
        identifier = row[key]
        require(isinstance(identifier, str) and bool(identifier), 'invalid-id')
        require(identifier not in result, 'duplicate-id')
        result[identifier] = row
    return result

def canonical(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def triple(counter):
    return {k: counter[k] for k in ('tp', 'fp', 'fn')}

def rate(num, den):
    return float(Fraction(num, den)) if den else None

def historical(handoff):
    """Independently count strict and canonical records; each label and prediction used once."""
    handoff = Path(handoff)
    history = handoff / 'history'
    manifest = index(read_json(handoff / 'expansion.json'), 'id')
    split = index(read_json(handoff / 'split.json'), 'id')
    labels = index(read_jsonl(history / 'detail-v3-labels.jsonl'), 'id')
    files = index(read_jsonl(history / 'detail-v3-files.jsonl'), 'id')
    require(set(files) == set(manifest) == set(split), 'historical-file-population')
    for key, f in files.items():
        m, s = manifest[key], split[key]
        require(f['sha256'] == m['sha256'] == s['sha256'] and f['path'] == m['path']
                and f['repo'] == m['repo'] == s['repo'] and f['split'] == s['split']
                and f['role'] == m['role'], 'historical-file-identity')
    eligible = set()
    population = collections.Counter()
    bylang = collections.defaultdict(collections.Counter)
    for key, row in labels.items():
        fid = row['file']
        require(fid in files, 'historical-label-file')
        require(row['inclusion'] in ('eligible', 'unknown', 'excluded'), 'inclusion')
        provenance = row['provenance']
        require(all(provenance[field] == manifest[fid][field] for field in ('repo','commit','blob','sha256')),
                'historical-label-provenance')
        require(type(row['start']) is int and type(row['end']) is int and
                0 <= row['start'] <= row['anchorStart'] < row['anchorEnd'] <= row['end'] <= files[fid]['length'],
                'historical-span')
        population[row['inclusion']] += 1
        bylang[files[fid]['language']][row['inclusion']] += 1
        if row['inclusion'] == 'eligible':
            eligible.add(key)
    groups = collections.defaultdict(list)
    for pair in read_jsonl(history / 'detail-jsproof-pairs.jsonl'):
        require(pair['endpoint'] in ('strict','canonical') and pair['phase'] in ('base','final') and
                pair['mode'] in ('isolated','project'), 'historical-lane')
        groups[pair['endpoint'],pair['phase'],pair['mode']].append(pair)
    require(len(groups) == 8, 'missing-historical-lane')
    result = []
    unmatched_sets = {}
    for (endpoint,phase,mode), rows in sorted(groups.items()):
        seen_labels, seen_preds = set(), set()
        totals = collections.Counter()
        dimensions = {name: collections.defaultdict(collections.Counter)
                      for name in ('repo','split','language','coverage')}
        for f in files.values():
            for dim in ('repo','split','language'):
                dimensions[dim][f[dim]]
            dimensions['coverage'][f[phase]]
        fp = set()
        for pair in rows:
            fid, label, pred = pair['file'],pair['label'],pair['prediction']
            require(fid in files and pair['split'] == files[fid]['split'], 'pair-file-split')
            require(label is not None or pred is not None, 'empty-pair')
            if label is not None:
                require(label in eligible and labels[label]['file'] == fid and label not in seen_labels,
                        'duplicate-ineligible-or-foreign-label')
                seen_labels.add(label)
            if pred is not None:
                pk = (fid,pred)
                require(pk not in seen_preds, 'duplicate-prediction')
                seen_preds.add(pk)
            category = 'tp' if label is not None and pred is not None else ('fp' if pred is not None else 'fn')
            if category == 'fp':
                fp.add((fid,pred))
            totals[category] += 1
            f = files[fid]
            for dim in ('repo','split','language'):
                dimensions[dim][f[dim]][category] += 1
            dimensions['coverage'][f[phase]][category] += 1
        require(seen_labels == eligible, 'unaccounted-historical-label')
        unmatched_sets[(endpoint,phase,mode)] = fp
        repo_rates = [Fraction(c['tp'],c['tp']+c['fn']) for c in dimensions['repo'].values()
                      if c['tp']+c['fn']]
        result.append({
            'endpoint': endpoint, 'phase': phase, 'mode': mode, 'totals':triple(totals),
            'microRecall':rate(totals['tp'],totals['tp']+totals['fn']),
            'strictAgreementPrecision':rate(totals['tp'],totals['tp']+totals['fp']),
            'repoMacroRecall':float(sum(repo_rates)/len(repo_rates)) if repo_rates else None,
            'repoMacroWeight':'equal weight among repositories with eligible labels',
            'dimensions':{d:{k:triple(c) for k,c in sorted(v.items())} for d,v in dimensions.items()}})
    reasons = collections.defaultdict(collections.Counter)
    seen = collections.defaultdict(set)
    for row in read_jsonl(history / 'detail-jsproof-unmatched.jsonl'):
        lane = ('strict',row['phase'],row['mode'])
        key = (row['file'],row['prediction'])
        require(key in unmatched_sets.get(lane,set()) and key not in seen[lane], 'unknown-or-repeated-unmatched')
        seen[lane].add(key)
        reasons[lane][row['reason']] += 1
        require(row['semanticFalsePositive']=='not-proven-by-matching-disagreement','historical-overclaim')
        require(all(l in labels for l in row['relatedLabelIds']), 'unknown-related-label')
    for lane, keys in seen.items():
        require(keys == unmatched_sets[lane], 'unmatched-population')
    require(set(seen) == {lane for lane in unmatched_sets if lane[0]=='strict'},'missing-unmatched-lane')
    return {'version':1,'scope':'historical-development-recount','population':dict(population),
            'populationByLanguage':{k:dict(v) for k,v in sorted(bylang.items())},
            'fileStatuses':{p:dict(collections.Counter(f[p] for f in files.values())) for p in ('base','final')},
            'lanes':result,'unmatchedReasons':[{'phase':p,'mode':m,'counts':dict(c)}
                for (_,p,m),c in sorted(reasons.items())],
            'limitations':['prior-exposure','strict-disagreement-is-not-confirmed-security-defect',
                           'no-independent-source-labeling','typescript-zero-eligible-is-undefined']}

def cardinality(edges):
    """Independent augmenting-path cardinality oracle (not assignment producer).
    Edges map each label id to prediction ids. Verify every supplied assignment
    separately; a tie at equal cardinality is not an accuracy change.
    """
    owner={}
    def augment(label, visited):
        for pred in edges[label]:
            if pred in visited:
                continue
            visited.add(pred)
            if pred not in owner or augment(owner[pred],visited):
                owner[pred]=label
                return True
        return False
    for label in edges:
        augment(label,set())
    return len(owner)

def exhaustive_cardinality(edges):
    """Small-instance assignment search independent of the augmenting oracle."""
    keys=list(edges)
    require(len(keys)<=8 and len(set(p for ps in edges.values() for p in ps))<=8,
            'exhaustive-check-budget')
    def search(i, used):
        if i==len(keys):
            return 0
        result=search(i+1,used)
        for p in edges[keys[i]]:
            if p not in used:
                result=max(result,1+search(i+1,used|{p}))
        return result
    return search(0,set())

PINNED_TOOL='5ff9aca4b1fb0c34c42c1e0a623c5f5f277ab142d3c3a810416ddc6fa86874fe'
PINNED_SUMS='ffabfd4c0742278c391b32ed24f2843c0ec0fe3fcaad039cafd6a7be0e475eb0'
COMMANDS={'default-scan','default-python-syntax','source-inventory'}

def checked_tree(handoff, root):
    require(digest((Path(handoff)/'tools'/'parity.py').read_bytes())==PINNED_TOOL
            and digest((Path(handoff)/'SHA256SUMS').read_bytes())==PINNED_SUMS,'untrusted-handoff-tree-tool')
    cmd=[sys.executable,'-I','-B',str(Path(handoff)/'tools'/'parity.py'),'tree',str(root)]
    run=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=120,check=False)
    value=run.stdout.decode('ascii',errors='replace').strip()
    require(run.returncode==0 and bool(re.fullmatch('[0-9a-f]{64}',value)),'trusted-tree-failed')
    return value

def verify_envelope(handoff, root, report, receipt_bytes):
    handoff=Path(handoff)
    require(report['schemaVersion']==1,'report-version')
    require(report['sourceTree']==checked_tree(handoff,root),'stale-tree')
    base=read_json(handoff/'base.json')
    require(report['handoffBase']==base['commit'],'wrong-base')
    for name,file in [('manifestDigest','expansion.json'),('splitDigest','split.json'),('handoffDigest','SHA256SUMS')]:
        require(report[name]==digest((handoff/file).read_bytes()),'stale-handoff-'+name)
    require(report['receiptDigest']==digest(receipt_bytes),'stale-receipt-digest')
    modes=report['scanModes']
    require(modes in [['isolated'],['project'],['isolated','project']],'bad-report-mode')
    require(len(report['commands'])==3 and set(report['commands'])==COMMANDS,'bad-report-command')
    require(0<len(receipt_bytes)<=24*1024*1024,'receipt-size')
    rows=[decode(line) for line in receipt_bytes.splitlines()]
    installed = any(row.get('evidenceTier')=='installed-tsx' for row in rows)
    for row in rows:
        if row['command'] != 'source-inventory':
            require((row['evidenceTier']=='installed-tsx') == installed, 'mixed-runtime-evidence')
        if installed:
            require(row['runtime'].get('tsx') == read_json(root/'node_modules/tsx/package.json')['version']
                    and row['runtime'].get('tsxLoaderSha256') == digest((root/'node_modules/tsx/dist/loader.mjs').read_bytes()),
                    'tsx-runtime-drift')
    by_id=index(rows,'runId')
    invocations=index(report['invocations'],'id')
    require(set(invocations)==set(by_id),'wrong-invocation-ids')
    for id,row in by_id.items():
        require(row['command'] in COMMANDS and row['mode'] in modes,'invalid-receipt-lane')
        require(invocations[id]['command']==row['command'] and invocations[id]['mode']==row['mode'],'renamed-invocation')
    return rows

def verify_source_receipts(handoff, root, report, rows):
    # Independently reconstruct source identities and the per-invocation stage plan.
    handoff=Path(handoff); root=Path(root)
    raw_exp=read_json(handoff/'expansion.json')
    split=index(read_json(handoff/'split.json'),'id')
    file_history=index(read_jsonl(handoff/'history'/'detail-v3-files.jsonl'),'id')
    manifest={}
    for r in raw_exp:
        path=handoff/r['path']; data=path.read_bytes(); source=data.decode('utf-8')
        require(digest(data)==r['sha256'],'stale-source-bytes')
        crlf=source.count('\r\n')
        ends={'crlf':crlf,'lf':source.count('\n')-crlf,'bareCr':source.count('\r')-crlf,
              'otherBreak':sum(source.count(ch) for ch in ('\x0b','\x0c','\x85','\u2028','\u2029')),
              'astral':sum(ord(ch)>0xffff for ch in source)}
        manifest[r['id']]={**r,'split':split[r['id']]['split'],'language':file_history[r['id']]['language'],
                           'bytes':len(data),'codepoints':len(source),'lineEndings':ends,
                           'licenseSha256':digest((handoff/r['license']).read_bytes())}
    manifest_digest=digest(canonical([manifest[k] for k in sorted(manifest)]))
    kit_hash=digest((handoff/'parser-kit.zip').read_bytes())
    loader_hash=digest((root/'scripts'/'test-phase1-writer-loader.mjs').read_bytes())
    allowed_groups={(c,m,g) for c in COMMANDS for m in report['scanModes']
                    for g in (manifest if m=='isolated' else {r['repo'] for r in manifest.values()})}
    seen_groups=set(); raw_lanes=collections.defaultdict(dict)
    receipt_fields={'version','runId','command','mode','group','manifestSha256','benchmarkTree','sourceDigestBefore',
        'sourceDigestAfter','runtime','evidenceTier','argv','staging','exit','timedOut','overflow','artifactVersion',
        'stdoutSha256','stderrSha256','stdoutBytes','stderrBytes','timingMs','failure','summary','files'}
    file_fields={'fileId','sha256','bytes','status','reasons','seenBytes','parserStatus','predictions','coverage'}
    default_pred={'id','family','ruleCategory','evidenceTier','evidenceScope','line','column','point','coordinateStatus',
        'sourceContextKind','callee','operation','flowAlgorithm','bindingMethod','conditional','algorithmStatus','invocationPoint',
        'selectorPoint','selectorLine','selectorColumn'}
    source_pred={'id','start','end','anchorStart','anchorEnd','provider','family','operation','role','evidenceTier','origin','uncertainty'}
    for row in rows:
        require(set(row)==receipt_fields,'unknown-or-missing-receipt-fields')
        c,m,g=row['command'],row['mode'],row['group']
        require((c,m,g) in allowed_groups-seen_groups,'wrong-or-repeated-admission-group')
        seen_groups.add((c,m,g))
        require(row['version']==1 and row['manifestSha256']==manifest_digest and row['benchmarkTree']==report['sourceTree'],
                'stale-receipt-source-tree-or-manifest')
        admitted=index(row['files'],'fileId')
        cohort={k for k,r in manifest.items() if (k==g if m=='isolated' else r['repo']==g)}
        require(set(admitted)==cohort,'admission-population')
        stages=[]
        for fid in sorted(cohort):
            r,f=manifest[fid],admitted[fid]
            require(set(f)==file_fields,'unknown-or-missing-file-fields')
            require(f['sha256']==r['sha256'] and f['bytes']==r['bytes'],'stale-source-receipt')
            require(f['status'] in ('complete','partial','unavailable','error','omitted'),'unknown-file-status')
            require(f['seenBytes'] is None or type(f['seenBytes']) is int and 0<=f['seenBytes']<=r['bytes'],'invalid-seen-bytes')
            stage=Path(r['path']).name if m=='isolated' else r['path'].split('/',2)[2]
            stages.append([fid,stage,r['sha256'],r['bytes']])
            require(fid not in raw_lanes[c,m],'duplicate-file-across-receipts')
            raw_lanes[c,m][fid]=f
            preds=index(f['predictions'],'id')
            for pred in preds.values():
                require(set(pred)<= (source_pred if c=='source-inventory' else default_pred),'unknown-prediction-field')
                if c=='source-inventory':
                    require(re.fullmatch(r'rec1-[a-f0-9]{40}',pred['id']) and pred['evidenceTier']=='source-only','bad-source-tier')
                    a,b,u,v=(pred[k] for k in ('start','end','anchorStart','anchorEnd'))
                    require(0<=a<=u<v<=b<=r['codepoints'],'reversed-or-outside-span')
                else:
                    require(re.fullmatch(r'qs1-[a-f0-9]{64}',pred['id']),'bad-default-id')
                    for field in ('point','invocationPoint'):
                        value=pred.get(field)
                        require(value is None or type(value) is int and 0<=value<=r['codepoints'],'bad-default-point')
        expected=digest(canonical(stages))
        require(row['sourceDigestBefore']==row['sourceDigestAfter']==expected,'stage-byte-plan-drift')
        tiers={'native-node-entrypoint-supplied-kit','node-source-kit-resolver-adapter'} if c=='source-inventory' else {'node-type-stripping-adapter','installed-tsx'}
        if report.get('schemaVersion') is None and c=='source-inventory':tiers.add('native-node-entrypoint-kit-resolver')
        require(row['evidenceTier'] in tiers,'misstated-evidence-tier')
        if row['evidenceTier']=='installed-tsx':
            require(row['argv'][:3]==['node','--import','./node_modules/tsx/dist/loader.mjs']
                    and row['runtime']['tsxLoaderSha256']==digest((root/'node_modules/tsx/dist/loader.mjs').read_bytes())
                    and row['runtime']['tsx']==read_json(root/'node_modules/tsx/package.json')['version'],'tsx-runtime-drift')
        if report.get('schemaVersion')==1:
            require(row['runtime']['kitSha256']==kit_hash
                    and row['runtime']['loaderSha256']==loader_hash,
                    'runtime-kit-or-loader-drift')
        if report.get('schemaVersion')==1:
            expected_id=digest(canonical([c,m,g,expected,manifest_digest,report['sourceTree'],row['runtime'],row['evidenceTier'],[],True]))[:24]
            require(row['runId']==expected_id,'stale-invocation-identity')
        require(row['exit'] is None or type(row['exit']) is int,'invalid-process-exit')
        require(all(re.fullmatch('[a-f0-9]{64}',row[k]) for k in ('stdoutSha256','stderrSha256')),'bad-output-digest')
        count=row['summary'].get('reportedFindings')
        unallocated=row['summary'].get('unattributedPredictions')
        if count is not None:
            require(count==sum(len(f['predictions']) for f in admitted.values())+unallocated,'unaccounted-native-findings')
    require(seen_groups==allowed_groups,'missing-invocation-group')
    return manifest, raw_lanes

def verify_accounting(handoff, root, report, rows):
    manifest,raw_lanes=verify_source_receipts(handoff,root,report,rows)
    sources={fid:(Path(handoff)/r['path']).read_bytes().decode('utf-8') for fid,r in manifest.items()}
    labels=index(read_jsonl(Path(handoff)/'history'/'detail-v3-labels.jsonl'),'id')
    eligible={k:v for k,v in labels.items() if v['inclusion']=='eligible'}
    a=report['analysis']
    require(a['population']==dict(collections.Counter(l['inclusion'] for l in labels.values())),'invented-population')
    require(a['labelsSha256']==digest((Path(handoff)/'history'/'detail-v3-labels.jsonl').read_bytes()),'historical-label-drift')
    cw_path=Path(root)/'scripts'/'parity-crosswalk-v1.json'
    require(a['crosswalkSha256']==digest(cw_path.read_bytes()),'wrong-crosswalk')
    cw=read_json(cw_path)
    src_policy=cw['sourceInventory']; default_policy=cw['defaultScan']
    families={x[0] for x in read_json(Path(root)/'src'/'lib'/'rule-identifiers.json')}|{'SHA-384','HMAC-SHA256','HMAC-SHA512','AES API'}
    unknown={None,'unknown','unavailable','not-applicable','ambiguous','dynamic'}
    h=historical(handoff)
    old={(r['phase'],r['mode']):r for r in h['lanes'] if r['endpoint']=='strict'}
    reported_history={(q['phase'],q['mode']):q for q in a['history']['runs']}
    require(set(old)==set(reported_history) and a['history']['freshEvidence'] is False,'historical-lane-overclaim')
    for key,q in reported_history.items():
        overall=next(s for s in q['strata'] if s['dimension']=='overall')
        require(all(overall[k]==old[key]['totals'][k] for k in ('tp','fp','fn')),'historical-aggregate-drift')
    lanes={(r['command'],r['mode']):r for r in a['runs']}
    require(len(lanes)==len(a['runs']) and set(lanes)==set(raw_lanes),'duplicate-or-missing-analysis-lane')
    outcome={}
    run_receipts=collections.defaultdict(list)
    for rr in rows:run_receipts[rr['command'],rr['mode']].append(rr)
    if 'coverage' in report:
        cov={(c['command'],c['mode']):c for c in report['coverage']}
        require(len(cov)==len(report['coverage']) and set(cov)==set(lanes),'coverage-lane-drift')
        for lane,c in cov.items():
            files=raw_lanes[lane].values()
            expected={'command':lane[0],'mode':lane[1],'plannedFiles':len(files),
                'plannedBytes':sum(f['bytes'] for f in files),'fileStatus':dict(collections.Counter(f['status'] for f in files)),
                'perFileSeenBytesKnown':sum(f['seenBytes'] or 0 for f in files),'perFileSeenBytesUnknownFiles':sum(f['seenBytes'] is None for f in files)}
            for field in ('reportedFiles','reportedBytes','reportedFindings','unattributedPredictions'):
                v=[x['summary'].get(field) for x in run_receipts[lane]]
                known=sum(q for q in v if q is not None); unknown_count=sum(q is None for q in v)
                expected[field]=None if unknown_count else known
                expected[field+'Known']=known;expected[field+'UnknownInvocations']=unknown_count
            require(c==expected,'coverage-total-drift')
    for lane,r in lanes.items():
        raw=raw_lanes[lane]; fm=index(r['files'],'id')
        require(set(fm)==set(raw),'wrong-report-file-population')
        for fid,f in fm.items():
            for key in ('status','seenBytes','bytes','sha256'):
                require(f[key]==raw[fid][key],'file-receipt-drift')
            for key in ('repo','language','split','role'):
                require(f[key]==manifest[fid][key],'file-manifest-drift')
            not_semantic={'unavailable','other-withheld','parser-unavailable','unsupported','unsupported-language','regex-only','lexical-only','omitted','not-requested','missing','not-reported','withheld','parser-failed','parse-error','worker-failed','line-length-limit','syntax-line-break-mismatch'}
            semantic_failure={'metadata-only-report','python-worker-timeout','python-worker-failed','python-worker-invalid-json','source-worker-contract-rejected','native-typescript-parser-unavailable-or-failed'}
            semantic=(f['status'] in ('complete','partial') and raw[fid]['parserStatus'] not in not_semantic
                      and not(set(raw[fid]['reasons'])&semantic_failure)
                      and not(lane[0]=='default-scan' and f['language']=='python'))
            require(f['semanticAvailable']==semantic,'semantic-availability-drift')
        sites=index(r['sites'],'id'); preds=index(r['predictions'],'id')
        require(set(sites)==set(eligible),'invented-eligible-sites')
        natives={fid+':'+p['id']:p for fid,f in raw.items() for p in f['predictions']}
        require(set(preds)==set(natives),'prediction-population-drift')
        for pid,p in preds.items():
            orig=natives[pid]
            require(pid==p['file']+':'+p['nativeId'] and p['nativeId']==orig['id'],'prediction-identity')
            if lane[0]=='source-inventory':
                require(all(p[k]==orig[k] for k in ('start','end','anchorStart','anchorEnd')),'invented-source-span')
                require(p['evidenceTier']=='source-only','source-tier-promotion')
                op=orig['operation'] if orig['operation'] in src_policy['operations'] else None
                fam=orig['family'] if orig['family'] in src_policy['families'] else None
                op=src_policy['operationAliases'].get(op,op); fam=src_policy['familyAliases'].get(fam,fam)
                if op=='comparison' and fam=='constant-time-compare':op='constant-time-compare'
                use=orig['origin'] in ('call','configuration') and op is not None and fam not in unknown
                require(p['operation']==op and p['family']==fam,'invented-source-normalized-fields')
                require(p['usable']==(use and fm[p['file']]['semanticAvailable']),'source-usable-drift')
            else:
                source=sources[p['file']]
                expected=orig['point']
                if re.search(r'\r(?!\n)|[\u2028\u2029]',source) or expected==len(source):expected=None
                require(p['point']==expected and p.get('nativePoint')==orig['point'],'invented-default-point')
                require(p.get('selectorPoint')==orig.get('selectorPoint'),'invented-selector')
                require(not p['usable'] or orig['evidenceTier']=='bound-static','lexical-upgrade')
                callee=orig.get('callee') or ''; typed=orig.get('operation'); rule=orig.get('family')
                prov=next((prefix for prefix in default_policy['providerPrefixes'] if callee.startswith(prefix+'.')),None)
                bound=orig['evidenceTier']=='bound-static' and orig['evidenceScope']=='source-bound' and prov is not None and isinstance(orig.get('bindingMethod'),str) and orig['bindingMethod']!='unknown' and orig.get('sourceContextKind') not in ('comment','string','import','type-reference')
                op=fam=None
                if bound:
                    if typed in default_policy['typedOperations']:
                        op=default_policy['operationAliases'].get(typed,typed)
                        if typed=='signature-configuration' and callee in ('node:crypto.createSign','crypto.createSign'):op='signing-configuration'
                        if typed=='aead-configuration':
                            if callee in ('node:crypto.createCipheriv','crypto.createCipheriv'):op='encryption'
                            if callee in ('node:crypto.createDecipheriv','crypto.createDecipheriv'):op='decryption'
                    elif typed in unknown:op=default_policy['exactBoundCallees'].get(callee)
                    if rule in families and orig.get('flowAlgorithm')==rule and orig.get('algorithmStatus')!='unresolved-key-type':
                        fam=rule
                        alias=default_policy['familyAliasesByExactCallee'].get(callee)
                        if alias and op=='kdf' and fam==alias[0]:fam=alias[1]
                use=bound and expected is not None and op is not None and fam not in unknown
                require(p['operation']==op and p['family']==fam,'invented-default-normalized-fields')
                require(p['usable']==(use and fm[p['file']]['semanticAvailable']),'default-usable-drift')
                require(p['evidenceTier']==('bound-static' if bound else 'metadata-only' if orig['evidenceTier']=='metadata-only' else 'text'),'default-tier-drift')
        def geometry(l,p):
            if l['file']!=p['file']:return False
            if p['locationKind']=='span':
                return (l['start'],l['end'])==(p['start'],p['end']) or (l['anchorStart'],l['anchorEnd'])==(p['anchorStart'],p['anchorEnd'])
            return l['start']==p['point'] or p.get('selectorPoint')==l['anchorStart']
        used=set(); edges={}; exact=set()
        for sid,s in sites.items():
            l=eligible[sid]
            require(s['file']==l['file'] and s['family']==l['family'] and s['operation']==l['operation'],'label-contract-drift')
            require(type(s['representable']) is bool and type(s['evaluated']) is bool,'invalid-availability')
            require(not s['evaluated'] or s['representable'] and fm[l['file']]['semanticAvailable'],'invented-evaluation')
            if lane[0]=='source-inventory':
                allowed_ops={src_policy['operationAliases'].get(q,q) for q in src_policy['operations']}
                allowed_fams={src_policy['familyAliases'].get(q,q) for q in src_policy['families']}
            else:
                allowed_ops={default_policy['operationAliases'].get(q,q) for q in default_policy['typedOperations']}|set(default_policy['exactBoundCallees'].values())|{'signing-configuration'}
                allowed_fams=families|{q[1] for q in default_policy['familyAliasesByExactCallee'].values()}
            rep=(fm[l['file']]['role']=='source' and l['operation'] in allowed_ops and l['family'] in allowed_fams
                 and not(lane[0]=='default-scan' and fm[l['file']]['language']=='python'))
            require(s['representable']==rep,'invented-representable-denominator')
            require(s['evaluated']==(rep and fm[l['file']]['semanticAvailable']),'invented-evaluated-denominator')
            require(s['state'] in ('exact','unmatched','unavailable','incomparable'),'invalid-site-state')
            require((s['state'] in ('exact','unmatched'))==s['evaluated'],'evaluated-state-mismatch')
            if s['evaluated']:
                edges[sid]=[pid for pid,p in preds.items() if p['usable'] and geometry(l,p) and p['family']==l['family'] and p['operation']==l['operation']]
            if s['state']=='exact':
                pid=s['prediction']
                require(pid in edges[sid] and pid not in used and preds[pid]['label']==sid and preds[pid]['state']=='matched','invalid-or-repeated-assignment')
                p=preds[pid]; attr=s['attributes']
                require(attr['operation']==attr['family']=='exact' and attr['context']==attr['execution']=='unassessed','matched-attribute-overclaim')
                authority='same-tier' if p['evidenceTier']==l['evidenceTier'] else 'incomparable-tier'
                provider='unassessed' if p['provider'] is None else 'exact' if p['provider']==l['provider'] else 'different'
                require(attr['authority']==authority and attr['provider']==provider,'matched-attribute-drift')
                used.add(pid); exact.add(sid)
            else:
                require(s['prediction'] is None,'unexpected-assignment')
        candidate_use=collections.Counter(pid for ps in edges.values() for pid in ps)
        for sid,s in sites.items():
            expected_ambiguous=sid in edges and (len(edges[sid])>1 or any(candidate_use[pid]>1 for pid in edges[sid]))
            require(s['ambiguous']==expected_ambiguous,'ambiguity-count-drift')
        require(cardinality(edges)==len(exact),'nonmaximum-assignment')
        require(used=={pid for pid,p in preds.items() if p['state']=='matched'},'prediction-assignment-drift')
        opaque=[]
        for rr in run_receipts[lane]:
            count=rr['summary'].get('unattributedPredictions') or 0
            if not count:continue
            fids=sorted(f['fileId'] for f in rr['files'])
            item={'fileIds':fids,'count':count,'reason':'source-attribution-withheld'}
            for field in ('repo','split','language'):
                vals={manifest[f][field] for f in fids}
                item[field]=vals.pop() if len(vals)==1 else 'mixed-unallocated'
            opaque.append(item)
        require(r.get('unattributed',[])==sorted(opaque,key=lambda item:item['fileIds']),'opaque-attribution-drift')
        strata={(s['dimension'],s['key']):s for s in r['summaries']['strata']}
        require(len(strata)==len(r['summaries']['strata']),'duplicate-summary')
        require(('overall','all') in strata,'missing-overall-summary')
        for (dim,key),stratum in strata.items():
            def in_group(row, pred=False):
                if dim=='overall':return key=='all'
                if dim=='family':return (row['family'] or 'unknown')==key if pred else row['family']==key
                if dim=='confidence':return (row['evidenceTier'] or 'unknown')==key if pred else row['evidenceTier']==key
                return fm[row['file']]['status' if dim=='coverage' else dim]==key
            ls=[l for l in labels.values() if in_group(l)]
            ss=[v for sid,v in sites.items() if in_group(eligible[sid])]
            pp=[v for v in preds.values() if in_group(v,True)]
            c=collections.Counter(s['state'] for s in ss); n=collections.Counter(p['state'] for p in pp)
            opaque_n=0
            for item in opaque:
                if dim=='overall' or dim in ('repo','split','language') and item[dim]==key or dim in ('family','confidence') and key=='unknown' or dim=='coverage' and key=='unavailable':
                    opaque_n+=item['count']
            wanted={'eligible':len(ss),'representable':sum(s['representable'] for s in ss),
                'evaluated':sum(s['evaluated'] for s in ss),'exact':c['exact'],'unmatched':c['unmatched'],
                'ambiguous':sum(s['ambiguous'] for s in ss),'unavailable':c['unavailable'],'incomparable':c['incomparable'],
                'unknown':sum(l['inclusion']=='unknown' for l in ls),'excluded':sum(l['inclusion']=='excluded' for l in ls),
                'predictions':len(pp)+opaque_n,'attributedPredictions':len(pp),'unattributedPredictions':opaque_n,'matchedPredictions':n['matched'],'unmatchedPredictions':n['unmatched'],'unassessedPredictions':n['unassessed']+opaque_n}
            for k,v in wanted.items():
                require(type(stratum[k]) is int and stratum[k]==v,'invented-aggregate-'+k)
            require(stratum['endToEndEligibleSiteReach']==rate(wanted['exact'],wanted['eligible']) and
                    stratum['conditionalAgreement']==rate(wanted['exact'],wanted['evaluated']) and stratum['precision'] is None,'invented-rate')
        for k in ('endToEndEligibleSiteReach','conditionalAgreement'):
            macro=r['summaries']['repositoryMacro'][k]
            values=[s[k] for (d,_),s in strata.items() if d=='repo' and s[k] is not None]
            require(macro['repositories']==len(values) and macro['value']==(sum(values)/len(values) if values else None),'invented-repo-macro')
        outcome[lane]=exact
    for comp in a['comparison']:
        mode=comp['mode']; x=outcome[comp['defaultCommand'],mode]; y=outcome['source-inventory',mode]
        require(set(comp['both'])==x&y and {r['site'] for r in comp['defaultOnly']}==x-y and
                {r['site'] for r in comp['optionalOnly']}==y-x and set(comp['neither'])==set(eligible)-(x|y),'incompatible-parity-partition')
    return {'version':1,'scope':'independent-accounting-and-maximum-cardinality','invocations':len(rows),
            'lanes':[{'command':c,'mode':m,'eligible':len(eligible),'exact':len(s)} for (c,m),s in sorted(outcome.items())]}

def archive_verify(handoff, archive, rebuilt):
    """Validate packed path deltas and independent full-file restoration in memory.

    The original handoff review tool must already have reconstructed rebuilt.
    Read only the explicit base or manifest listed files, never broad discovery.
    """
    handoff, rebuilt = Path(handoff), Path(rebuilt)
    base=read_json(handoff/'base.json')
    with zipfile.ZipFile(archive) as z, zipfile.ZipFile(handoff/'source.zip') as b:
        manifest=decode(z.read('manifest.json'))
        required=base['files']
        require(manifest['base']==base['commit'],'wrong-package-base')
        delta={r['path']:r for r in manifest['files']}
        require(len(delta)==len(manifest['files']),'duplicate-packed-path')
        for path,row in delta.items():
            require(re.fullmatch(r'(scripts/|schemas/|docs/|tests/xxl/).+|package\.json',path) is not None,
                    'out-of-scope-delta')
            require('..' not in Path(path).parts and not path.startswith('/') and '\\' not in path,
                    'unsafe-delta-path')
            require(row['before']==required.get(path),'wrong-before-hash')
            require(row['before'] is None or path=='package.json','unexpected-existing-file-change')
            require(row['after'] is not None,'unexpected-removal')
        restored={}
        for path,expected in required.items():
            original=b.read(path)
            require(digest(original)==expected,'base-byte-drift')
            target=rebuilt/path
            require(target.is_file() and not target.is_symlink(),'reconstructed-missing-file')
            content=target.read_bytes()
            require(digest(content)==(delta[path]['after'] if path in delta else expected),'reconstructed-byte-drift')
            restored[path]=original if path in delta else content
        for path,row in delta.items():
            if path not in required:
                require(digest((rebuilt/path).read_bytes())==row['after'],'reconstructed-new-file-drift')
        require(dict((k,digest(v)) for k,v in restored.items())==required,'rollback-byte-drift')
        require(checked_tree(handoff, rebuilt)==manifest['after'],'reconstructed-tree-drift')
        require(digest(canonical(dict((k,digest(v)) for k,v in restored.items())))==manifest['before'],
                'rollback-tree-drift')
        return {'version':1,'scope':'independent-in-memory-rollback-from-clean-reconstruction',
                'baselineFiles':len(required),'candidateFiles':len(required)+sum(k not in required for k in delta),
                'changedPaths':len(delta),'baseTree':manifest['before'],'candidateTree':manifest['after']}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--handoff',type=Path,required=True)
    parser.add_argument('--archive',type=Path)
    parser.add_argument('--candidate-root',type=Path)
    parser.add_argument('--report',type=Path)
    parser.add_argument('--receipts',type=Path)
    parser.add_argument('--rebuilt',type=Path)
    args = parser.parse_args()
    try:
        require(bool(args.archive)==bool(args.rebuilt),'archive-and-rebuilt-required-together')
        require(not args.report or (args.receipts and args.candidate_root),'report-needs-receipts-and-root')
        if args.report:
            report=read_json(args.report)
            rows=verify_envelope(args.handoff,args.candidate_root,report,args.receipts.read_bytes())
            result=verify_accounting(args.handoff,args.candidate_root,report,rows)
        else:
            result = archive_verify(args.handoff,args.archive,args.rebuilt) if args.archive else historical(args.handoff)
        print(canonical(result).decode())
    except (Invalid, OSError, KeyError, TypeError, json.JSONDecodeError) as e:
        # No target or local path text in diagnostics.
        print('STOP '+ (str(e) if isinstance(e,Invalid) else type(e).__name__), file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    sys.exit(main())

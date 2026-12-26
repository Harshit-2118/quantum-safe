"""Independent final reviewer, no production score imports; only compact rows and source hash/coordinate verification."""
import argparse, collections, hashlib, json, math, pathlib

def need(test, message):
    if not test: raise AssertionError(message)

def no_duplicate(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,'duplicate JSON property');out[k]=v
    return out

def loads(value):return json.loads(value,object_pairs_hook=no_duplicate,parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x)))
def rows(p):return [loads(x) for x in p.read_text(encoding='utf-8').splitlines()]
def indexed(rs):
    d={r['id']:r for r in rs};need(len(d)==len(rs),'duplicate row IDs');return d

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def equal(left,right):return left==right or left is not None and right is not None and isinstance(left,float) and isinstance(right,float) and math.isclose(left,right,rel_tol=1e-12,abs_tol=1e-12)

def source_offset(src,line,col):
    # Match scanner positions using UTF-16 code units, without normalizing BOM/CRLF.
    if type(line)!=int or type(col)!=int or line<1 or col<1:return None
    if '\u2028' in src[:-1] or '\u2029' in src[:-1] or any(c=='\r' and n+1<len(src) and src[n+1]!='\n' for n,c in enumerate(src)):return None
    parts=src.split('\n');
    if line>len(parts):return None
    s=parts[line-1];
    if line<len(parts) and s.endswith('\r'):s=s[:-1]
    offset=sum(len(x)+1 for x in parts[:line-1]);units=0
    for n,c in enumerate(s):
        if units==col-1:return offset+n
        units+=1+(ord(c)>0xffff)
        if units>col-1:return None
    return offset+len(s) if units==col-1 else None

def edges(l,p,endpoint):
    if l['file']!=p['file']:return False
    point=p.get('locationKind')=='point'
    canonical=endpoint!='strict'
    s,e=('anchorStart','anchorEnd') if canonical else ('start','end')
    positional=p[s] is not None and p[s]==l[s] and (point or p[e]==l[e])
    return positional and (endpoint=='semanticLocation' or all(l[key]==p[key] for key in ('operation','provider','family','evidenceTier')))

def max_match(labels,preds,endpoint):
    # Repeated shortest augmenting paths with explicit residual graph; independent
    # implementation of maximum cardinality, no production scorer import.
    adj={l:[p for p in preds if edges(labels[l],preds[p],endpoint)] for l in labels}
    matchl={};matchp={}
    while True:
        q=collections.deque(l for l in labels if l not in matchl);parent={};seen=set(q);tail=None
        while q and tail is None:
            l=q.popleft()
            for p in adj[l]:
                if p==matchl.get(l) or p in parent:continue
                parent[p]=l
                if p not in matchp:tail=p;break
                nxt=matchp[p]
                if nxt not in seen:seen.add(nxt);q.append(nxt)
        if tail is None:return len(matchl)
        while tail is not None:
            l=parent[tail];old=matchl.get(l);matchl[l]=tail;matchp[tail]=l;tail=old

def check_replay(d,source):
    files=indexed(rows(d/'files.jsonl'));all_labels=indexed(rows(d/'labels.jsonl')); labels={k:r for k,r in all_labels.items() if r['inclusion']=='eligible'}
    source_data={}
    for f in files.values():
        p=source/f['path'];need(p.resolve().is_relative_to(source.resolve()) and p.is_file(),'unsafe file');need(sha(p)==f['sha256'],'source hash');text=p.read_bytes().decode('utf-8');need(len(text)==f['length'],'source length');source_data[f['id']]=text
    result={};paired_labels={}
    for phase in ('base','final'):
        all_preds=indexed(rows(d/(phase+'-predictions.jsonl')));preds={k:r for k,r in all_preds.items() if r['inclusion']=='eligible'};s=loads((d/(phase+'-score.json')).read_bytes());need(s['phase']==phase,'phase');
        for name,path in [('manifest','files.jsonl'),('labels','labels.jsonl'),('predictions',phase+'-predictions.jsonl')]:need(s['rawInputSha256'][name]==sha(d/path),'stale score input '+name)
        raw_checks=0;raw_conflicts=[]
        for pid,p in all_preds.items():
            need(p['file'] in files,'prediction membership'); raw=p.get('raw',{})
            if raw.get('coordinateSystem')=='one-based-utf16':
                text=source_data[p['file']]
                expected=source_offset(text,raw.get('line'),raw.get('column'))
                canonical=source_offset(text,raw.get('anchorLine'),raw.get('anchorColumn'))
                if p['start']!=expected:raw_conflicts.append([pid,'raw'])
                if p['anchorStart'] is not None and p['anchorStart']!=canonical:raw_conflicts.append([pid,'anchor'])
                raw_checks+=1
        for endpoint in ('strict','canonical','semanticLocation'):
            ledger=s['rows'][endpoint];seen_l=set();seen_p=set();counts=[0,0,0]
            for r in ledger:
                l,p=r['label'],r['prediction'];need(l is not None or p is not None,'empty row');need(r['phase']==phase,'ledger phase')
                if l is not None:
                    need(l in labels and l not in seen_l and labels[l]['file']==r['file'],'invalid/reused label');seen_l.add(l)
                if p is not None:
                    need(p in preds and p not in seen_p and preds[p]['file']==r['file'],'invalid/reused prediction');seen_p.add(p)
                if l is not None and p is not None:
                    need(edges(labels[l],preds[p],endpoint),'forged pair');counts[0]+=1
                elif p is not None:counts[1]+=1
                else:counts[2]+=1
            need(seen_l==set(labels) and seen_p==set(preds),'incomplete endpoints');need(max_match(labels,preds,endpoint)==counts[0],'nonmaximum ledger');
            summary=s['waterfall']['semanticLocationPairs'] if endpoint=='semanticLocation' else s[endpoint]
            tp,fp,fn=counts
            for k,n in [('tp',tp),('fp',fp),('fn',fn),('eligible',tp+fn),('precision',tp/(tp+fp) if tp+fp else None),('recall',tp/(tp+fn) if tp+fn else None),('f1',2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None)]:need(equal(summary[k],n),'metric mismatch '+k)
            if endpoint=='strict':paired_labels[phase]={r['label'] for r in ledger if r['label'] and r['prediction']}
            result[phase+'-'+endpoint]=dict(tp=tp,fp=fp,fn=fn,ledgerRows=len(ledger))
        need(set(s['noneligibleLabels'])==set(all_labels)-set(labels),'noneligible label mismatch');need(set(s['noneligiblePredictions'])==set(all_preds)-set(preds),'noneligible prediction mismatch')
        result[phase+'-raw']={'audited':raw_checks,'conflicts':raw_conflicts,'labels':len(all_labels),'predictions':len(all_preds)}
    c=loads((d/'compare.json').read_bytes());need(c['lostCorrectLabels']==sorted(paired_labels['base']-paired_labels['final']),'lost mismatch');need(c['recoveredLabels']==sorted(paired_labels['final']-paired_labels['base']),'recovered mismatch');need(c['errorReduction']==sum(result['base-strict'][k]-result['final-strict'][k] for k in ('fp','fn')),'error reduction');result['files']=len(files);result['lost']=len(c['lostCorrectLabels']);result['recovered']=len(c['recoveredLabels']);return result

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('replays',type=pathlib.Path,nargs='+');a=p.parse_args();print(json.dumps({d.name:check_replay(d,a.source) for d in a.replays},sort_keys=True))

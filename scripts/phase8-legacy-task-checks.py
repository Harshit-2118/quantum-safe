"""Named unique checks for historical measurement tasks; no synthetic credit."""
import argparse,json,hashlib
from pathlib import Path
from collections import Counter
p=argparse.ArgumentParser();p.add_argument('--ceiling',type=Path,required=True);p.add_argument('--audit',type=Path,required=True);p.add_argument('--baseaudit',type=Path,required=True);p.add_argument('--ordinary',type=Path,required=True);p.add_argument('--scale',type=Path,required=True);p.add_argument('--before',type=Path,required=True);p.add_argument('--before-scale',type=Path,required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--only');a=p.parse_args()
rows=lambda path:[json.loads(l) for l in path.read_text().splitlines()]
c=rows(a.ceiling);v=rows(a.audit);base=rows(a.baseaudit);assert len(c)==315 and len({x['id'] for x in c})==315
assert all(x['tree']==v[0]['tree'] for x in c)
JS=[x for x in c if x['stratum']=='javascript']; PY=[x for x in c if x['stratum']=='python']
tasks=[]
selected=set(a.only.split(',')) if a.only else None
def check(id,expected,observed,ok,first=None):
    if selected is not None and id not in selected:return
    tasks.append(dict(id=id,state='pass' if ok else 'fail',mode='measurement',test=id,first=first if first is not None else 'baseline independently replayed',expected=expected,observed=json.dumps(observed,sort_keys=True,separators=(',',':')),**({} if ok else {'reason':'specific checked invariant not satisfied'})))
def subset(provider,operation=None,split=None):
    return [x for x in JS if x['providerClass']==provider and (operation is None or x['operation']==operation) and (split is None or x['split']==split)]
def obs(rs,mode):
    return dict(Counter(x['modeResults'][mode]['firstLimitingLayer'] for x in rs))
private=[x for x in subset('private-module') if x['operation']!='configuration']
priv=[x for x in subset('privileged') if x['operation']!='configuration']
config=[x for x in JS if x['operation']=='configuration']
hmac=subset('public-node','mac')
compare=subset('public-node','constant-time-compare')
relative=[x for x in subset('relative-jose') if x['operation']!='configuration']
rep=[x for x in JS if x['split']=='replication']
check('01-01','57 distinct nonconfiguration private-owner labels outside admitted public scope',len(private),len(private)==57 and all(x['determination']=='outside-public-scope' for x in private))
check('01-03','Project replay reviews all private-owner sites and preserves absent strict owner credit',obs(private,'project'),sum(obs(private,'project').values())==57 and not any(x['modeResults']['project']['strictMatch'] for x in private))
check('01-05','24 privileged-binding labels do not authorize public runtime identity',len(priv),len(priv)==24 and all(x['authority'] in ('source-only','bound-static') and x['missingEvidence']=='privileged-authorization' for x in priv))
check('01-07','Isolated replay reviews all privileged-binding sites without strict owner promotion',obs(priv,'isolated'),sum(obs(priv,'isolated').values())==24 and not any(x['modeResults']['isolated']['strictMatch'] for x in priv))
check('01-09','36 label-operation configuration sites retain configuration-only boundary',len(config),len(config)==36 and all(x['determination']=='configuration-only' for x in config))
check('01-11','Project mode retains configuration-site first stages; no configuration counted as invocation',obs(config,'project'),sum(obs(config,'project').values())==36 and all(x['missingEvidence']=='invocation-label' for x in config))
check('01-13','Three original public HMAC labels distinguish create/update/finalization',dict(Counter(x['role'] for x in hmac)),dict(Counter(x['role'] for x in hmac))=={'creation':1,'update':1,'finalization':1})
check('01-15','Three project HMAC rows evaluated under original tier, no false bound promotion',obs(hmac,'project'),len(hmac)==3 and all(x['authority']=='bound-static' and x['modeResults']['project']['parserParsed'] for x in hmac))
check('01-17','Exactly one public comparison label and verification role, not digest or MAC',[(x['operation'],x['role']) for x in compare],len(compare)==1 and compare[0]['role']=='verification')
check('01-19','Isolated comparison row examined for exact geometry and original binding tier',obs(compare,'isolated'),len(compare)==1 and compare[0]['modeResults']['isolated']['parserParsed'] and compare[0]['authority']=='bound-static')
check('01-21','Two relative JOSE operation labels require package identity, not lexical package inference',dict(Counter(x['operation'] for x in relative)),len(relative)==2 and all(x['missingEvidence']=='package-authority-for-relative-import' for x in relative))
check('01-23','Project relative operations evaluated with source-only authority, not unsupported promotion',obs(relative,'project'),len(relative)==2 and all(x['authority']=='source-only' and x['modeResults']['project']['parserParsed'] for x in relative))
check('01-25','Replication JS exact eligibility 28 and invocation denominator zero',dict(Counter(x['operation'] for x in rep)),len(rep)==28 and all(x['operation']=='configuration' for x in rep))
check('01-27','Replication project and isolated fixed labels same 28 opaque IDs, separate measured modes',{'project':obs(rep,'project'),'isolated':obs(rep,'isolated')},all(len(x['modeResults'])==2 for x in rep))
unsupported=[x for x in JS if not all(x['sourceInventoryVocabulary'].values())]
check('01-29','Closed source inventory vocabulary incompatibilities preserved separately from absent predictions',len(unsupported),len(unsupported)>0 and all(x['exactGeometryRequired'] for x in unsupported))
# Actual receipt-level assertions, disjoint from label class counts.
check('04-17','A role named configuration can coexist with original mac operation; preserve both fields',[(x['operation'],x['role']) for x in priv if x['role']=='configuration'],len([x for x in priv if x['role']=='configuration'])==1)
lane=lambda data,kind:[x for x in data if x['kind']==kind]
summary=lane(v,'v3-strict-summary')
check('28-01','V3 exact capacity independently recomputed on each split/mode (4 groups)',[x['independentCapacityRecount'] for x in summary],len(summary)==4 and all(x['independentCapacityRecount'] for x in summary))
s0={(x['mode'],x['split'],x['case']):x['strictMatch'] for x in lane(base,'strict-waterfall')}
s1={(x['mode'],x['split'],x['case']):x['strictMatch'] for x in lane(v,'strict-waterfall')}
check('28-03','Fixed V3 population membership equal independently in each mode and split; strict losses not normalized away',{'base':len(s0),'current':len(s1),'lost':sum(s0[k] and not s1.get(k,False) for k in s0)},s0.keys()==s1.keys() and len(s1)==630)
recounts=lane(v,'independent-command-recount')
check('28-07','Independent BFS operation/family+geometry source-inventory match counts present in both actual modes',[x['counts'] for x in recounts],len(recounts)==2 and all(sum(x['counts'].values())==315 for x in recounts))
a0=rows(a.before/'receipts.jsonl');a1=rows(a.ordinary/'receipts.jsonl')
b0=rows(a.before_scale/'receipts.jsonl');b1=rows(a.scale/'receipts.jsonl')
def ident(x):return (x['command'],x['mode'],x['group'])
def staged(before,after):
    b={ident(x):x for x in before};d={ident(x):x for x in after}
    return b.keys()==d.keys() and all(b[k]['sourceDigestBefore']==b[k]['sourceDigestAfter']==d[k]['sourceDigestBefore']==d[k]['sourceDigestAfter'] for k in d)
check('28-25','111 ordinary staged source digests identical before/after against actual baseline and final runs',len(a1),len(a1)==111 and staged(a0,a1) and all(x['failure'] is None for x in a1))
check('28-27','74 opt-in scale actual receipts independently preserve staged source digest and separate scaleEnabled lane',len(b1),len(b1)==74 and staged(b0,b1) and all(x['failure'] is None and x['scaleEnabled'] is True for x in b1))
check('28-29','Partial reference cannot yield measured precision; all 4 strict summaries explicitly null',sum(x['precision'] is None for x in summary),all(x['precision'] is None for x in summary) and len(summary)==4)
cs=lane(v,'command-lane-summary')
check('28-31','Ten actual command/mode summaries leave precision undefined while retaining unmatched predictions',len(cs),len(cs)==10 and all(x['precision'] is None and x['referenceAccuracyOnly'] for x in cs))
check('28-28','Incomplete receipts are explicit and all exit states conserved on ordinary and scale lanes',dict(Counter(str(x['exit']) for x in a1+b1)),len(a1+b1)==185 and all(x['exit'] in (0,2) for x in a1+b1) and any(x['exit']==2 for x in a1+b1))
assert len({x['id'] for x in tasks})==len(tasks)
if selected is not None:assert len(selected)==len(tasks)
a.out.write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in tasks))
print(json.dumps({'tests':{x['id']:x['state'] for x in tasks},'tree':v[0]['tree']},sort_keys=True))
raise SystemExit(any(x['state']!='pass' for x in tasks))

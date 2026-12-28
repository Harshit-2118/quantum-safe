#!/usr/bin/env python3
"""Recount exact gate dispositions and named failed-row receipts from local runs.

This is a reviewer of scanner-owned development gates, not a substitute for
them. A zero exit means the compared receipt predicates hold, not release
readiness; inherited red/skipped items remain red/skipped.
"""
from pathlib import Path
from collections import Counter
import argparse, hashlib, json, re, runpy, sys

R=Path(__file__).resolve().parents[1]
parse=runpy.run_path(str(R/'scripts/test-phase5-qualification.py'))['summarize']
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):
    def pairs(v):
        d=dict(v)
        if len(d)!=len(v):raise ValueError('duplicate key')
        return d
    return json.loads(p.read_bytes(),object_pairs_hook=pairs)
def keyed(rows,f):
    d={f(r):r for r in rows}
    if len(d)!=len(rows):raise ValueError('duplicate suite')
    return d
def compare(a,b,project):
    return [k for k in sorted(set(a)|set(b)) if k not in a or k not in b or project(a[k])!=project(b[k])]
def summary_lanes(d):
    x=load(d/'summary.json')
    y=keyed(x['results'],lambda r:r['lane']+'/'+r['suite'])
    assert x['count']==len(y) and len(y)>0
    assert x['failures']==[r['suite'] for r in x['results'] if r['exit']]
    for r in x['results']:
        log=d/(r['lane']+'-'+Path(r['suite']).name+'.log')
        assert sha(log.read_bytes())==r['sha256']
    return y
def nested_release(d):
    x=load(d/'installed.json')
    assert x['version']==1 and x['results']
    return keyed(x['results'],lambda r:r['id'])
def nested_depth(d):
    x=load(d/'depth/summary.json')
    assert x['version']==1 and x['sameScopeBytes'] is True and x['before']==x['after']
    return keyed(x['results'],lambda r:r['id'])
def child_receipts(d):
    x=load(d/'summary.json')
    assert x['version']==1 and x['results']
    y=keyed(x['results'],lambda r:r['id'])
    assert x['counts']==dict(Counter(r['state'] for r in x['results']))
    for i,r in enumerate(x['results'],1):
        so=(d/'raw'/f'{i:03}.stdout').read_bytes();se=(d/'raw'/f'{i:03}.stderr').read_bytes()
        assert sha(so)==r['stdoutSha256'] and sha(se)==r['stderrSha256']
        r['recount']=parse(so) if so else {'kind':'missing-or-too-large'}
    return y
def states(d):
    return dict(Counter(r['state'] for r in d.values()))
def compiler(d,source):
    raw=(d/'release-installed.log').read_text(errors='replace')
    lines=[l.replace(str(source),'SCOPE').replace('\\','/') for l in raw.splitlines() if re.search(r'\berror TS\d+:',l)]
    return {'count':len(lines),'orderedSha256':sha(('\n'.join(lines)+'\n').encode()),'multisetSha256':sha(('\n'.join(sorted(lines))+'\n').encode())}
def main():
    p=argparse.ArgumentParser()
    for flag in ('baseline','candidate','baseline-source','candidate-source','baseline-depth','first-depth','family-baseline','family-candidate','security-baseline','security-candidate','coordinate-baseline','coordinate-candidate','alternate-baseline','alternate-candidate','output'):
        p.add_argument('--'+flag,type=Path,required=True)
    a=p.parse_args();rows=[]
    b=summary_lanes(a.baseline);c=summary_lanes(a.candidate)
    db=summary_lanes(a.baseline_depth)
    assert set(db)=={'depth/depth'}
    b['depth/depth']=db['depth/depth']
    diff=compare(b,c,lambda x:x['exit'])
    oldrel=nested_release(a.baseline);newrel=nested_release(a.candidate)
    rd=compare(oldrel,newrel,lambda x:(x['state'],x['exit']))
    olddepth=nested_depth(a.baseline_depth);newdepth=nested_depth(a.candidate)
    dd=compare(olddepth,newdepth,lambda x:(x['state'],x['exit']))
    t0=compiler(a.baseline,a.baseline_source.resolve());t1=compiler(a.candidate,a.candidate_source.resolve())
    cmp={}
    for kind in ('family','security','coordinate','alternate'):
        old=child_receipts(getattr(a,kind+'_baseline'));new=child_receipts(getattr(a,kind+'_candidate'))
        changes=compare(old,new,lambda x:(x['state'],x['exit'],x['recount']))
        # State rows and exact nonpasses are compared; no raw timestamp or
        # diagnostic path is accidentally treated as a product semantic change.
        cmp[kind]={'baseline':states(old),'candidate':states(new),'changed':changes,'namedChecks':sum(r['recount'].get('checks',0) for r in new.values()),'nonpasses':[{'suite':k,'exit':r['exit'],'failedRows':r['recount'].get('nonpassRows',[])} for k,r in new.items() if r['state']!='pass']}
    inherited=not(diff or rd or dd or t0!=t1 or any(x['changed'] for x in cmp.values()))
    rows.append({'id':'22-11','state':'pass' if inherited else 'fail','observed':{'unifiedChanged':diff,'strictChanged':rd,'depthChanged':dd,'compilerBaseline':t0,'compilerCandidate':t1,'supplemental':cmp}})
    first=nested_depth(a.first_depth);old=olddepth['sealed-depth-challenge'];new=newdepth['sealed-depth-challenge'];initial=first['sealed-depth-challenge']
    recovered=initial['state']=='fail' and old['state'] in ('pass','skip') and (old['state'],old['exit'])==(new['state'],new['exit']) and len(olddepth)==len(newdepth)==30 and not dd
    rows.append({'id':'22-12','state':'pass' if recovered else 'fail','observed':{'initialDepthChallenge':[initial['state'],initial['exit']],'correctedBaseline':[old['state'],old['exit']],'candidate':[new['state'],new['exit']],'fullDepthBaseline':states(olddepth),'fullDepthCandidate':states(newdepth),'depthChildCount':len(newdepth),'changed':dd}})
    result={'version':1,'results':rows,'lanes':{'originalUnified':{key:{'baselineExit':b[key]['exit'],'candidateExit':c[key]['exit']} for key in sorted(set(b)&set(c))},'strict':{'baseline':states(oldrel),'candidate':states(newrel),'changed':rd,'nonpasses':[{'id':k,'state':v['state'],'exit':v['exit']} for k,v in newrel.items() if v['state']!='pass']},'depth':{'baseline':states(olddepth),'candidate':states(newdepth),'changed':dd,'nonpasses':[{'id':k,'state':v['state'],'exit':v['exit']} for k,v in newdepth.items() if v['state']!='pass']},'supplemental':cmp}}
    assert not a.output.exists() and not a.output.resolve().is_relative_to(a.candidate_source.resolve())
    a.output.write_text(json.dumps(result,separators=(',',':'))+'\n')
    print(json.dumps({'states':{x['id']:x['state'] for x in rows},'strict':result['lanes']['strict']['candidate'],'depth':result['lanes']['depth']['candidate'],'supplemental':{k:v['candidate'] for k,v in cmp.items()}}))
    return int(any(x['state']!='pass' for x in rows))
if __name__=='__main__':raise SystemExit(main())

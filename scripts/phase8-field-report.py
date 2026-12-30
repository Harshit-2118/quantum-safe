#!/usr/bin/env python3
"""Reproduce presealed census endpoints from local capture, redact output.
Input labels and geometry stay in private scratch. No source/paths in reports.
"""
from __future__ import annotations
import argparse,collections,hashlib,json,runpy
from pathlib import Path
S=runpy.run_path(str(Path(__file__).with_name('phase8-field-score.py')))
def load(p):return S['read'](p)
def write(p,data):
    with open(p,'x',encoding='utf-8') as f:json.dump(data,f,ensure_ascii=True,sort_keys=True,separators=(',',':'))
def main():
    a=argparse.ArgumentParser();a.add_argument('labels');a.add_argument('input_manifest');a.add_argument('output');a.add_argument('--ordinary',required=True);a.add_argument('--optional',required=True);a.add_argument('--configuration',required=True);q=a.parse_args()
    raw=load(q.labels);manifest=load(q.input_manifest);byid={r['id']:r for r in manifest};assert len(byid)==len(manifest)
    labels=[]
    for x in raw:
        y=dict(x);name=y['fileId'];y['fileId']=name.split('.')[0];assert y['fileId'] in byid;labels.append(y)
    output=Path(q.output);output.mkdir()
    result=[];details=[];runs=[];preds=[];coverage=[]
    for command,d in [('ordinary',q.ordinary),('optional',q.optional),('configuration',q.configuration)]:
        p=Path(d)
        pr=[x for x in load(p/'predictions.json') if x['command']==command]
        cv=[x for x in load(p/'coverage.json') if x['command']==command]
        rr=[x for x in load(p/'runs.json') if x['kind']==command]
        preds.extend(pr);coverage.extend(cv);runs.extend(rr)
        for mode in ['isolated','project']:
            for grouping in ['stratum','project','fileId']:
                groups=collections.defaultdict(set)
                for f in manifest:groups[f['stratum'] if grouping=='stratum' else f['group'] if grouping=='project' else f['id']].add(f['id'])
                for group,files in sorted(groups.items()):
                    groupkey=group if grouping!='project' else 'UNIT-'+hashlib.sha256(group.encode()).hexdigest()[:12]
                    ll=[{**x,'state':'unknown' if x['state']=='positive' and command not in x.get('mode',[]) else x['state']} for x in labels if x['fileId'] in files]
                    pp=[x for x in pr if x['fileId'] in files and x['mode']==mode]
                    cc=[x for x in cv if x['fileId'] in files and x['mode']==mode]
                    for endpoint in (['configuration'] if command=='configuration' else ['operation','owner','family','exact','purpose','recommendation']):
                        r=S['compare'](ll,pp,endpoint,command,mode)
                        pairs={x['pair'] for x in r['outcomes'] if x['kind']=='label' and x['state']=='tp'}
                        item={k:v for k,v in r.items() if k!='outcomes'}
                        item.update(grouping=grouping,group=groupkey,files=len(files),coverage=dict(collections.Counter(x['status'] for x in cc)),
                            publicQualified=sum(p['predId'] in pairs and p.get('publicMatch',False) for p in pp) if command=='ordinary' else None,
                            noCoverage=sum(x['status'] in {'unavailable','unsupported','rejected','parse-error','project-error'} or not x.get('cliAccepted') for x in cc))
                        result.append(item)
                        if grouping=='fileId':
                            for x in r['outcomes']:
                                details.append(dict(x,command=command,mode=mode,endpoint=endpoint,fileId=group))
    write(output/'summary.json',result);write(output/'outcomes.json',details)
    write(output/'runs.json',runs);write(output/'coverage.json',coverage)
    # Private only, no code/snippets retained by capture. The comparable key
    # preserves duplicate semantic rows rather than deduplicating on family.
    write(output/'predictions.json',preds)
    print(json.dumps({"runs":len(runs),"accepted":sum(r['accepted'] for r in runs),"exit0":sum(r['exit']==0 for r in runs),"exit2":sum(r['exit']==2 for r in runs),"predictions":len(preds),"coverage":len(coverage),"scoreRows":len(result),"outcomes":len(details)}))
if __name__=='__main__':main()

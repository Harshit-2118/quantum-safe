#!/usr/bin/env python3
"""Same-input paired measurements using unchanged Phase6/7 bounded scanner runner.
Only generated inert files are parsed. No target code is executed. Output receipts are compact.
Run from final scoped copy, using absolute baseline/candidate roots and an external output file.
"""
import argparse, importlib.util, json, pathlib as pl, tempfile, shutil, sys, statistics as st
P=pl.Path
a=argparse.ArgumentParser()
a.add_argument('--baseline',type=P,required=True)
a.add_argument('--candidate',type=P,required=True)
a.add_argument('--out',type=P,required=True)
a.add_argument('--mode',choices=['baseline','final'],required=True)
a.add_argument('--label',action='append')
x=a.parse_args()
base=x.baseline.resolve(); cand=x.candidate.resolve(); out=x.out.resolve()
assert base not in out.parents and cand not in out.parents
spec=importlib.util.spec_from_file_location('p7',base/'scripts/test-phase7-performance.py')
p7=importlib.util.module_from_spec(spec);spec.loader.exec_module(p7)
m=p7.m
labels=x.label or ['small-module','large-module','wide-graph','mixed-python','duplicate-subtree',*p7.CAPACITY]
roots={'baseline':base,'candidate':cand}
with out.open('x') as h, tempfile.TemporaryDirectory(prefix='p8-equal-work-') as td:
    temp=P(td)
    def write(row):p7.write(h,row)
    def record(root,side,scope,fs,label,kind,i,group=1,warmup=False):
        r=p7.measure(root,scope,fs,label,kind,i,side,temp,group=group,warmup=warmup);write(r);return r
    bad=0
    for label in labels:
        fs=p7.workload(label); scope=temp/'stage';scope.mkdir();m.stage(scope,fs)
        sides=['baseline'] if x.mode=='baseline' else ['baseline','candidate']
        for side in sides:record(roots[side],side,scope,fs,label,'aggregate',-1,warmup=True)
        if x.mode=='baseline':
            r=record(base,'baseline',scope,fs,label,'aggregate',0)
            bad+=not m.valid(r)
        else:
            groups=[]
            for group in (1,2):
                pairs=[]
                for i in range(5):
                    order=sides if i%2==0 else sides[::-1]
                    runs={side:record(roots[side],side,scope,fs,label,'aggregate',i,group) for side in order}
                    pairs.append((runs['baseline'],runs['candidate']))
                summary=p7.summary_pair(pairs);groups.append(summary)
                write({'id':label+'-summary-'+str(group),'label':label,'group':group,**summary})
                if summary['equivalentPairs']!=5:break
                if not (summary['relativeElapsedMedian']>0.10 or summary['relativeParentRssMedian'] is not None and summary['relativeParentRssMedian']>0.10):break
            final=groups[-1]
            state='pass' if final['equivalentPairs']==5 and final['relativeElapsedMedian']<=0.10 and final['relativeParentRssMedian'] is not None and final['relativeParentRssMedian']<=0.10 else 'fail'
            bad+=state!='pass'
            write({'id':label+'-decision','state':state,'groups':len(groups),'final':final})
            # Distinct mode: actual inventory comparator; compare count rather than protected coordinates.
            inv={side:record(roots[side],side,scope,fs,label,'inventory',8) for side in sides}
            ok=m.pair_equivalent(*inv.values()); bad+=not ok
            write({'id':label+'-inventory-transfer','state':'pass' if ok else 'fail'})
        shutil.rmtree(scope)
    # Admission and concurrency controls are unchanged independent Phase7 tests.
    rows=[]
    for side in (['baseline'] if x.mode=='baseline' else ['candidate']):
        with tempfile.TemporaryDirectory(prefix='p8-bounds-') as ctl:
            p7.run_controls(roots[side],side,P(ctl),h,rows)
    for r in rows:write({'kind':'assertion',**r})
    bad+=sum(r['state']!='pass' for r in rows)
    print(json.dumps({'mode':x.mode,'workloads':len(labels),'controls':len(rows),'nonpass':bad}))
    sys.exit(bool(bad))

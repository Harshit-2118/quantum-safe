#!/usr/bin/env python3
"""Bounded paired performance on inert scanner inputs, using Phase7's runner.
No target programs are executed. Pair equality is the original strict comparator.
A changed result is excluded from latency ratios, not treated as a regression.
"""
import argparse, importlib.util, json, pathlib as pl, platform, shutil, subprocess, sys, tempfile
P=pl.Path
here=P(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('p7',here/'test-phase7-performance.py')
p7=importlib.util.module_from_spec(spec);spec.loader.exec_module(p7)
m=p7.m
LABELS=['small-module','small-ts','large-module','wide-graph','deep-graph','deep-refusal','barrel-hub','alias-fanout','duplicate-subtree','js-ts-mix','mixed-python','javascript-129','typescript-129','javascript-1000','typescript-1000']
def fixture(label):
    if label=='small-ts':return {'input.ts':b'import {createHash as digest} from "node:crypto"; const bytes: Uint8Array = new Uint8Array(); digest("sha256").update(bytes).digest();'}
    if label=='alias-fanout':
        return {'main.js':b'import {createHash as digest} from "node:crypto";\n'+b''.join(f'const a{i}=digest; a{i}("sha256");\n'.encode() for i in range(160))}
    if label=='deep-refusal':
        fs={'x0.ts':b'export {createHash as digest} from "node:crypto";'}
        for i in range(1,81):fs[f'x{i}.ts']=f'export {{digest}} from "./x{i-1}.js";'.encode()
        fs['main.ts']=b'import {digest} from "./x80.js"; digest("sha256");'
        return fs
    return p7.workload(label)
def run(args):
    roots={'baseline':args.baseline.resolve(),'candidate':args.candidate.resolve()}
    out=args.out.resolve();assert all(r not in out.parents for r in roots.values())
    with out.open('x') as h,tempfile.TemporaryDirectory(prefix='p9-same-work-') as td:
        temp=P(td);emit=lambda row:p7.write(h,row)
        emit({'id':'runtime','node':subprocess.check_output([m.NODE,'--version'],text=True).strip(),'python':sys.version.split()[0],'platform':platform.system(),'tree':args.tree,'baselineTree':args.base_tree,'suiteSha256':m.sha(P(__file__).read_bytes()),'helperSha256':m.sha((here/'test-phase7-performance.py').read_bytes()),'parserVersions':{k:json.loads((v/'node_modules/typescript/package.json').read_bytes())['version'] for k,v in roots.items()}})
        bad=0
        for label in args.label or LABELS:
            fs=fixture(label);scope=temp/'stage';scope.mkdir();m.stage(scope,fs)
            sides=['baseline'] if args.mode=='baseline' else ['baseline','candidate']
            def call(side,kind,rep,group=1,warmup=False):
                r=p7.measure(roots[side],scope,fs,label,kind,rep,side,temp,group=group,warmup=warmup);emit(r);return r
            for s in sides:call(s,'aggregate',-1,warmup=True)
            if args.mode=='baseline':
                r=call('baseline','aggregate',0);bad+=not m.valid(r)
            else:
                for group,count in ((1,5),(2,7)):
                    pairs=[]
                    for i in range(count):
                        order=sides if (i+group)%2 else sides[::-1]
                        runs={s:call(s,'aggregate',i,group) for s in order};pairs.append((runs['baseline'],runs['candidate']))
                    q=p7.summary_pair(pairs);emit({'id':label+'-summary-'+str(group),'label':label,'group':group,**q})
                    # Rerun suspected median regressions or transient unequal pairs with seven isolated pairs.
                    threshold=all(q[k] is not None and q[k]<=.10 for k in ('relativeElapsedMedian','relativeParentRssMedian'))
                    if q['equivalentPairs']==count and threshold:break
                final={'id':label+'-decision','label':label,'group':group,'equivalent':q['equivalentPairs']==count,'withinThreshold':threshold,**q}
                emit(final);bad+=not(final['equivalent'] and final['withinThreshold'])
                inv={s:call(s,'inventory',9,3) for s in sides}
                equal=m.pair_equivalent(*inv.values());emit({'id':label+'-inventory-transfer','equal':equal});bad+=not equal
            shutil.rmtree(scope)
        if args.controls:
            rows=[]
            for side in (['baseline'] if args.mode=='baseline' else ['candidate']):
                with tempfile.TemporaryDirectory(prefix='p9-bounds-') as ctl:p7.run_controls(roots[side],side,P(ctl),h,rows)
            for r in rows:emit({'kind':'assertion',**r})
            bad+=sum(r['state']!='pass' for r in rows)
        print(json.dumps({'mode':args.mode,'workloads':len(args.label or LABELS),'nonpass':bad}))
        return int(bool(bad))
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--baseline',type=P,required=True);a.add_argument('--candidate',type=P,required=True);a.add_argument('--out',type=P,required=True);a.add_argument('--mode',choices=['baseline','final'],required=True);a.add_argument('--tree',required=True);a.add_argument('--base-tree',required=True);a.add_argument('--label',action='append',choices=LABELS);a.add_argument('--controls',action='store_true');sys.exit(run(a.parse_args()))

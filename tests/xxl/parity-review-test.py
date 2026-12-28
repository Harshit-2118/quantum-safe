#!/usr/bin/env python3
"""Independent receipt-accounting adversarial checks. The targets are never executed."""
import argparse
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import subprocess
from html.parser import HTMLParser
from collections import Counter

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('recount',ROOT/'scripts'/'parity_recount.py')
review=importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)

def check(ok, what):
    if not ok:
        raise AssertionError(what)

def expect_invalid(fn):
    try:
        fn()
    except (review.Invalid,KeyError,TypeError):
        return True
    return False

def run(handoff):
    checks={}
    h=review.historical(handoff)
    def register(k, condition):
        checks[k]='pass' if condition else 'fail'
    final=[l for l in h['lanes'] if l['phase']=='final' and l['endpoint']=='strict']
    register('historical-strict-independent',len(final)==2 and all(l['totals']=={'tp':77,'fp':164,'fn':238} for l in final))
    register('historical-population-complete',h['population']=={'eligible':315,'unknown':94,'excluded':70})
    register('historical-repository-macro',all(abs(l['repoMacroRecall']-0.15436868686868688)<1e-14 for l in final))
    register('historical-site-micro',all(abs(l['microRecall']-77/315)<1e-14 for l in final))
    register('zero-eligible-null',review.rate(0,0) is None and review.rate(0,1)==0)
    register('historical-complete-empty',h['fileStatuses']['final']=={'partial':31})
    register('historical-ts-exposure',h['populationByLanguage']['typescript'].get('eligible',0)==0)
    register('duplicate-json-field',expect_invalid(lambda:review.decode('{"mode":"one","mode":"two"}')))
    register('nonfinite-json',expect_invalid(lambda:review.decode('{"number":NaN}')))
    rows=[{'id':'a'},{'id':'a'}]
    register('duplicate-row-id',expect_invalid(lambda:review.index(rows,'id')))
    agree=True
    for bits in range(1<<9):
        graph={str(i):[str(j) for j in range(3) if bits&(1<<(i*3+j))] for i in range(3)}
        agree &= review.cardinality(graph)==review.exhaustive_cardinality(graph)
    register('independent-cardinality-512-graphs',agree)
    return checks

class InspectHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.ids=[];self.href=[];self.tags=[];self.text=[]
    def handle_starttag(self,tag,attrs):
        self.tags.append(tag)
        for k,v in attrs:
            if k=='id':self.ids.append(v)
            if k=='href':self.href.append(v)
    def handle_data(self,data):
        self.text.append(data)

def run_reporting_checks(handoff,fresh):
    report=review.read_json(fresh/'report.json')
    rows=review.read_jsonl(fresh/'receipts.jsonl')
    parser=InspectHTML()
    parser.feed((fresh/'report.html').read_text(encoding='utf-8'))
    html=' '.join(parser.text)
    results={}
    def register(k,ok): results[k]='pass' if ok else 'fail'
    register('operator-summary-distinct-command-mode',
             all(word in html for word in ('default-scan','default-python-syntax','source-inventory',
                 'Admission and coverage','Historical strict agreement','Partial analysis','Reviewer checklist')))
    repos={x['repo'] for x in review.read_json(handoff/'expansion.json')}
    register('operator-repository-cohort-table',
             'Per-repository agreement' in html and all(repo in html for repo in repos))
    register('operator-evidence-links',
             len(set(parser.ids))==len(parser.ids) and
             all(h[1:] in parser.ids for h in parser.href if h.startswith('#')) and
             set(h for h in parser.href if not h.startswith('#'))=={'report.json','receipts.jsonl','seal.json'} and
             not any(t in parser.tags for t in ('script','iframe','object','embed')))
    register('operator-uncertainty-visible',
             all(word in html for word in ('Matched-site attribute limits','Different tier','Unassessed predictions','Incomparable','Unavailable')))
    register('operator-runtime-receipts',
             all(set(r['runtime'])==({'node','python','platform','typescript','ajv','loaderSha256','kitSha256'} | ({'tsx','tsxLoaderSha256'} if 'tsx' in r['runtime'] else set())) for r in rows))
    register('operator-file-status-reasons',
             all(f['reasons'] and f['status'] in ('complete','partial','error','unavailable') for r in rows for f in r['files']))
    docs=(ROOT/'docs'/'DEVELOPMENT_PARITY.md').read_text(encoding='utf-8')
    register('operator-documented-ci-command',all(k in docs for k in ('python3 -I -B scripts/benchmark-parity.py','--mode fresh','--mode replay','--verify-report','For acceptance, run fresh')))
    register('operator-unknown-and-unsupported-denominators',
             all(s['eligible']==0 and s['endToEndEligibleSiteReach'] is None and s['conditionalAgreement'] is None
                 for r in report['analysis']['runs'] for s in r['summaries']['strata']
                 if s['dimension']=='language' and s['key']=='typescript'))
    register('report-conditional-vs-end-to-end',
             all(s['endToEndEligibleSiteReach']==review.rate(s['exact'],s['eligible']) and
                 s['conditionalAgreement']==review.rate(s['exact'],s['evaluated']) and s['precision'] is None
                 for r in report['analysis']['runs'] for s in r['summaries']['strata']))
    return results

def run_independent_controls(handoff,fresh):
    report=review.read_json(fresh/'report.json')
    raw=(fresh/'receipts.jsonl').read_bytes()
    rows=review.verify_envelope(handoff,ROOT,report,raw)
    result=review.verify_accounting(handoff,ROOT,report,rows)
    checks={'independent-fresh-accounting':'pass' if result['invocations']==len(rows) else 'fail'}
    def mutate_report(name,edit):
        x=deepcopy(report);edit(x)
        checks[name]='pass' if expect_invalid(lambda:review.verify_accounting(handoff,ROOT,x,rows)) else 'fail'
    def mutate_rows(name,edit):
        y=deepcopy(rows);edit(y)
        checks[name]='pass' if expect_invalid(lambda:review.verify_accounting(handoff,ROOT,report,y)) else 'fail'
    def overall(value):
        return next(s for s in value['analysis']['runs'][0]['summaries']['strata'] if s['dimension']=='overall')
    mutate_report('independent-denominator-tamper',lambda a:overall(a).__setitem__('eligible',overall(a)['eligible']+1))
    mutate_report('independent-count-tamper',lambda a:overall(a).__setitem__('exact',overall(a)['exact']+1))
    mutate_report('independent-representable-tamper',lambda a:a['analysis']['runs'][0]['sites'][0].__setitem__('representable',
        not a['analysis']['runs'][0]['sites'][0]['representable']))
    mutate_report('independent-role-tamper',lambda a:a['analysis']['runs'][0]['files'][0].__setitem__('role','declaration'))
    mutate_report('independent-parity-tamper',lambda a:a['analysis']['comparison'][0].__setitem__('both',['made-up-site']))
    mutate_rows('independent-repeat-row-tamper',lambda a:a.append(a[0]))
    mutate_rows('independent-mode-tamper',lambda a:a[0].__setitem__('mode','invented'))
    mutate_rows('independent-stale-source-tamper',lambda a:a[0]['files'][0].__setitem__('sha256','0'*64))
    mutate_rows('independent-privacy-tamper',lambda a:a[0].__setitem__('rawSource','SYNTHETIC-PRIVACY-SENTINEL'))
    x=deepcopy(report);x['sourceTree']='0'*64
    checks['independent-tree-tamper']='pass' if expect_invalid(lambda:review.verify_envelope(handoff,ROOT,x,raw)) else 'fail'
    def change_scope(a):
        p=next(p for r in a['analysis']['runs'] for p in r['predictions'])
        p['file']='not-an-admitted-file'
    mutate_report('independent-prediction-scope-tamper',change_scope)
    return checks

def run_replay_controls(handoff,fresh):
    """Public project-local benchmark replay, with coherent seals on mutated receipts.

    These are synthetic tamper attempts against the local report, never target inputs.
    """
    report=review.read_json(fresh/'report.json')
    receipts=review.read_jsonl(fresh/'receipts.jsonl')
    seal=review.read_json(fresh/'seal.json')
    original=(fresh/'receipts.jsonl').read_bytes()
    checks={}
    with tempfile.TemporaryDirectory(prefix='parity-review-') as tmp:
        work=Path(tmp)
        def invoke(name, receipt_bytes, report_obj=None, seal_edit=None):
            recv=work/(name+'.jsonl')
            rc=work/(name+'-seal.json')
            recv.write_bytes(receipt_bytes)
            changed=deepcopy(seal)
            changed['receiptDigest']=review.digest(receipt_bytes)
            if seal_edit: seal_edit(changed)
            rc.write_bytes(review.canonical(changed)+b'\n')
            cmd=[sys.executable,'-I','-B',str(ROOT/'scripts'/'benchmark-parity.py'),
                 '--handoff', str(handoff.resolve()),'--output',str(work/(name+'-out')),
                 '--mode','replay','--receipts',str(recv),'--seal',str(rc)]
            if any(r['evidenceTier']=='installed-tsx' for r in receipts) and name!='wrong-execution-mode':
                cmd+=['--installed']
            if seal['scanModes']==['isolated']: cmd+=['--scan-mode','isolated']
            if seal['scanModes']==['project']: cmd+=['--scan-mode','project']
            if report_obj is not None:
                verified=work/(name+'-report.json')
                verified.write_bytes(review.canonical(report_obj)+b'\n')
                cmd+=['--verify-report',str(verified)]
            proc=subprocess.run(cmd,capture_output=True,timeout=120)
            return proc.returncode,work/(name+'-out')
        if any(r['evidenceTier']=='installed-tsx' for r in receipts):
            checks['wrong-execution-mode']='pass' if invoke('wrong-execution-mode',original)[0]!=0 else 'fail'
            forged=deepcopy(receipts)
            forged[0]['runtime']['tsxLoaderSha256']='0'*64
            tampered=b''.join(review.canonical(row)+b'\n' for row in forged)
            checks['loader-mismatch']='pass' if invoke('wrong-loader',tampered)[0]!=0 else 'fail'
        code,p=invoke('clean-replay',original,report)
        checks['stable-replay-report']='pass' if code==0 and (p/'report.json').read_bytes()==(fresh/'report.json').read_bytes() else 'fail'
        checks['stable-replay-html']='pass' if code==0 and (p/'report.html').read_bytes()==(fresh/'report.html').read_bytes() else 'fail'
        changes=[]
        changed=deepcopy(report);changed['scanModes']=['renamed']
        changes.append(('renamed-report-mode',original,changed))
        changed=deepcopy(report);changed['sourceTree']='0'*64
        changes.append(('mismatched-tree-report',original,changed))
        changed=deepcopy(report)
        overall=next(s for s in changed['analysis']['runs'][0]['summaries']['strata'] if s['dimension']=='overall')
        overall['eligible']+=1
        changes.append(('invented-denominator-report',original,changed))
        changed=deepcopy(report)
        overall=next(s for s in changed['analysis']['runs'][0]['summaries']['strata'] if s['dimension']=='overall')
        overall['exact']+=1
        changes.append(('wrong-count-report',original,changed))
        mutated=deepcopy(receipts);mutated.append(mutated[0])
        changes.append(('duplicate-invocation-receipt',b'\n'.join(review.canonical(x) for x in mutated)+b'\n',None))
        mutated=deepcopy(receipts);mutated[0]['mode']='renamed'
        changes.append(('renamed-mode-receipt',b'\n'.join(review.canonical(x) for x in mutated)+b'\n',None))
        mutated=deepcopy(receipts);mutated[0]['files'][0]['sha256']='0'*64
        changes.append(('stale-source-receipt',b'\n'.join(review.canonical(x) for x in mutated)+b'\n',None))
        mutated=deepcopy(receipts);mutated[0]['rawSource']='SYNTHETIC-PRIVACY-SENTINEL-NOT-A-SECRET'
        changes.append(('raw-source-receipt',b'\n'.join(review.canonical(x) for x in mutated)+b'\n',None))
        mutated=deepcopy(receipts)
        mutated[0]['files'][0]['reasons']=['synthetic-privacy-sentinel-not-a-secret']
        changes.append(('raw-source-reason-sentinel',b'\n'.join(review.canonical(x) for x in mutated)+b'\n',None))
        for name,bytes_,changed_report in changes:
            code,_=invoke(name,bytes_,changed_report)
            checks[name]='pass' if code!=0 else 'fail'
    return checks

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--handoff',required=True,type=Path)
    p.add_argument('--fresh',type=Path)
    a=p.parse_args()
    checks=run(a.handoff)
    if a.fresh:
        checks.update(run_reporting_checks(a.handoff,a.fresh))
        checks.update(run_independent_controls(a.handoff,a.fresh))
        checks.update(run_replay_controls(a.handoff,a.fresh))
    print(json.dumps(checks,sort_keys=True))
    return int('fail' in checks.values())
if __name__=='__main__':
    sys.exit(main())

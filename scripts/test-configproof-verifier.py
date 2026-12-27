"""Independent accounting controls using sealed redacted ledgers only."""
import argparse, copy, hashlib, importlib.util, json, sys
from pathlib import Path
from collections import Counter
def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
V=load('configproof-verify');M=load('configproof-measure')
def main():
    p=argparse.ArgumentParser();p.add_argument('--handoff',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);a=p.parse_args()
    h=a.handoff.resolve();e={p.name:p.read_bytes() for p in a.evidence.glob('detail-*.jsonl')};prefix='detail-configproof-'
    V.check_input(h)
    results=[]
    def case(id,fn):
        try:fn();results.append({'id':id,'state':'pass'})
        except Exception as ex:results.append({'id':id,'state':'fail','reason':str(ex)[:90]})
    def need(x):assert x
    def name(x):return prefix+x+'.jsonl'
    def r(x,ev=e):return V.readrows(ev[name(x)])
    def w(ev,x,rr):ev[name(x)]=b''.join(V.j(i)+b'\n' for i in rr)
    def resign(ev):
        m=r('manifest',ev)[0]
        m['files']={k:V.H(ev[k]) for k in m['files']};w(ev,'manifest',[m])
    def change(x,fn):
        ev=dict(e);rr=r(x,ev);fn(rr);w(ev,x,rr);resign(ev)
        try:V.verify_evidence(h,ev)
        except (ValueError,KeyError,TypeError,AssertionError):return
        raise AssertionError('mutation accepted')
    case('V01-valid',lambda:need(V.verify_evidence(h,e)['sites']==52))
    case('V02-reference-tier',lambda:change('references',lambda q:q[0].update(tier='bound-static')))
    case('V03-reference-split',lambda:change('references',lambda q:q[0].update(split='replication' if q[0]['split']=='repair' else 'repair')))
    case('V04-reference-anchor',lambda:change('references',lambda q:q[0].update(anchorStart=q[0]['anchorStart']+1)))
    case('V05-reference-id',lambda:change('references',lambda q:q[0].update(id='forged-ref')))
    case('V06-reference-category',lambda:change('references',lambda q:q[0].update(category='other-option')))
    case('V07-reference-missing',lambda:change('references',lambda q:q.pop()))
    case('V08-source-review-resigned',lambda:change('source-a-sealed',lambda q:q[0].update(category='other-option')))
    case('V09-raw-id',lambda:change('raw',lambda q:q[0].update(id='cfg1-'+'0'*40)))
    case('V10-raw-duplicate',lambda:change('raw',lambda q:q.append(q[0])))
    case('V11-raw-digest',lambda:change('raw',lambda q:q[0].update(sourceSha256='0'*64)))
    case('V12-raw-position',lambda:change('raw',lambda q:q[0].update(end=-1)))
    case('V13-raw-kind',lambda:change('raw',lambda q:q[0].update(operationKind='forged')))
    case('V14-raw-value',lambda:change('raw',lambda q:q[0].update(optionValue='canary')))
    case('V15-projection-missing',lambda:change('projection',lambda q:q.pop()))
    case('V16-projection-invented',lambda:change('projection',lambda q:q[0].update(id='cfg1-'+'0'*40)))
    case('V17-claim-authority',lambda:change('claims',lambda q:q[0].update(authority='authenticated')))
    case('V18-claim-runtime',lambda:change('claims',lambda q:q[0].update(runtime='effective')))
    case('V19-claim-duplicate',lambda:change('claims',lambda q:q.append(q[0])))
    case('V20-claim-disposition',lambda:change('claims',lambda q:q[0].update(disposition='paired' if q[0]['disposition']!='paired' else 'unassessed')))
    case('V21-site-assignment',lambda:change('sites',lambda q:q[0].update(match='cfg1-'+'0'*40)))
    case('V22-transition-old-credit',lambda:change('transition',lambda q:q[0].update(oldNew='cfg1-'+'0'*40)))
    case('V23-matrix-count',lambda:change('matrix',lambda q:q[0].update(matched=q[0]['matched']+1)))
    case('V24-matrix-precision',lambda:change('matrix',lambda q:q[0].update(precision=1)))
    case('V25-file-drop',lambda:change('files',lambda q:q.pop()))
    case('V26-receipt-exit',lambda:change('receipts',lambda q:q[0].update(exit=0)))
    case('V27-acquisition-hash',lambda:change('acquisition',lambda q:q[1].update(factsSha256='0'*64)))
    case('V28-unauthorized-tier',lambda:change('sites',lambda q:q[0].update(tier='bound-static')))
    case('V29-claim-detector-gain',lambda:change('claims',lambda q:q[0].update(detectorFact='forged-gain')))
    case('V30-matrix-drop',lambda:change('matrix',lambda q:q.pop()))
    # Independent multiset matching control: equivalent exact keys, one-use and
    # order invariance. No reference dependence in projection.
    def twins():
        base=next(x for x in r('references') if x['evaluable']);refs=[dict(base,id='X1'),dict(base,id='X2')]
        f={k:base[k] for k in ('file','split','sourceSha256','start','end','anchorStart','anchorEnd','operation','relation','category')}
        preds=[dict(f,id='P1'),dict(f,id='P2'),dict(f,id='P3')]
        x=M.assign(refs,preds);need(len(x)==2 and len({p['prediction'] for p in x})==2 and x==M.assign(refs[::-1],preds[::-1]))
    case('V31-one-use-order',twins)
    def nested():
        base=next(x for x in r('references') if x['evaluable'])
        f={k:base[k] for k in ('file','split','sourceSha256','start','end','anchorStart','anchorEnd','operation','relation','category')}
        f['anchorStart']+=1;need(M.assign([base],[dict(f,id='P')])==[])
    case('V32-no-proximity',nested)
    def withheld():
        f=r('raw')[0]
        x=M.project([dict(f,operation='configuration',completeness='uncertain')]);need(not x)
    case('V33-withhold',withheld)
    def label_free():
        raw=r('raw');need(sorted(M.project(raw),key=lambda x:(x['mode'],x['file'],x['id']))==sorted(M.project(raw[::-1]),key=lambda x:(x['mode'],x['file'],x['id'])))
    case('V34-projection-order',label_free)
    print(json.dumps({'cases':len(results),'pass':sum(r['state']=='pass' for r in results),'results':results},sort_keys=True))
    return any(r['state']=='fail' for r in results)
if __name__=='__main__':sys.exit(main())

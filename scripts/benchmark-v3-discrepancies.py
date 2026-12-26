"""Independent discrepancy categorization from immutable primary ledger and raw rows.
Never modifies score, labels, or predictions; nearby candidates are not matches.
"""
import argparse, json, pathlib, collections

def rows(p):return [json.loads(s) for s in p.read_text().splitlines() if s.strip()]
def analyze(labels,predictions,score):
    labs={r['id']:r for r in labels};ps={r['id']:r for r in predictions};idx=collections.defaultdict(list)
    for p in ps.values():idx[p['file']].append(p)
    out=[]
    for match in score['rows']['strict']:
        l,p=match['label'],match['prediction']
        if l and p:continue
        if l:
            ref=labs[l]; candidates=[]
            for q in idx[ref['file']]:
                if q['inclusion']!='eligible':continue
                point=q.get('locationKind')=='point';exact=q['start']==ref['start'] and (point or q['end']==ref['end']);anchor=q.get('anchorStart')==ref['anchorStart'] and (point or q.get('anchorEnd')==ref['anchorEnd']);within=q.get('start') is not None and ref['start']<=q['start']<ref['end'];
                if exact or anchor or within:
                    differences=[k for k in ('operation','provider','family','evidenceTier') if q[k]!=ref[k]]
                    candidates.append({'prediction':q['id'],'exactSite':exact,'canonicalSite':anchor,'withinExpression':within,'attributeDifferences':differences})
            if any(q['exactSite'] for q in candidates):reason='strict-site-attribute-disagreement-or-duplicate'
            elif candidates:reason='location-disagreement-within-expression'
            else:reason='no-bound-prediction-at-site'
            out.append({'file':ref['file'],'phase':score['phase'],'label':l,'prediction':None,'reason':reason,'nearby':candidates})
        else:
            q=ps[p]; tied=[]
            for ref in labs.values():
                if ref['file']!=q['file']:continue
                if (q.get('start') is not None and ref['start']<=q['start']<ref['end']) or q.get('anchorStart')==ref['anchorStart']:tied.append({'label':ref['id'],'inclusion':ref['inclusion'],'attributes':[k for k in ('operation','provider','family','evidenceTier') if q[k]!=ref[k]]})
            out.append({'file':q['file'],'phase':score['phase'],'label':None,'prediction':p,'reason':'unmatched-with-reviewed-neighbor' if tied else 'unmatched-outside-reviewed-sites','nearby':tied})
    return out

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--labels',type=pathlib.Path,required=True);p.add_argument('--predictions',type=pathlib.Path,required=True);p.add_argument('--score',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args(); r=analyze(rows(a.labels),rows(a.predictions),json.loads(a.score.read_bytes())); a.out.write_text(''.join(json.dumps(x,sort_keys=True)+'\n' for x in r)); print(json.dumps(collections.Counter(x['reason'] for x in r),sort_keys=True))
if __name__=='__main__':main()

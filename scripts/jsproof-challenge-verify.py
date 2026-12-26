"""Recount targeted challenge rows independently of extraction and runner.

Checks closed source hashes, exact case/mode coverage, paired identities,
coordinates and derived assertions. A receipt recount cannot prove that the
product emitted an observed record or omitted none; run the actual CLI replay
for that stronger claim.
"""
import argparse, collections, copy, hashlib, json, pathlib
P=pathlib.Path
EXPECTED_PLAN='71706c41bba1760622ea56e1d6f9467c293a3715d1b27d82d647e325ec819b99'
def sha(x):return hashlib.sha256(x).hexdigest()
def parse(line):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:raise ValueError('duplicate JSON key')
            d[k]=v
        return d
    return json.loads(line,object_pairs_hook=unique)
def cmp_key(f,normalized=False):
    owner,family,operation,tier=[f[k] for k in ('provider','family','operation','evidenceTier')]
    if normalized:
        if owner=='OpenSSL.SSL' and operation in ('tls-policy','certificate','certificate-validation','configuration'):owner='OpenSSL'
        if owner=='crypto':owner='node:crypto'
        if family in ('constant-time comparison','constant-time-comparison'):family='constant-time-compare'
        if family=='constant-time-compare' and operation=='comparison':operation='constant-time-compare'
        if family=='HMAC-SHA-256':family='HMAC-SHA256'
        if family=='HMAC-SHA-512':family='HMAC-SHA512'
    return owner,family,operation,tier
def coord(source,i):
    if type(i)!=int or not 0<=i<=len(source):raise ValueError('invalid coordinate')
    lines=source[:i].split('\n')
    return {'codepoint':i,'utf8':len(source[:i].encode('utf-8')),'utf16':len(source[:i].encode('utf-16-le'))//2,
            'line':len(lines),'column':len(lines[-1].encode('utf-16-le'))//2+1}
def read_plan(path):
    b=path.read_bytes()
    if sha(b)!=EXPECTED_PLAN:raise ValueError('wrong source-first plan digest')
    doc=parse(b);by={}
    for c in doc['cases']:
        if c['id'] in by or c['sha256']!=sha(c['source'].encode()):raise ValueError('duplicate identity or wrong source')
        by[c['id']]=c
    return by
def validate(cases,rows):
    if len(rows)!=len(cases):raise ValueError('missing or additional case')
    hits=set();totals=collections.Counter();phase_mode={(x['phase'],x['mode']) for x in rows}
    if len(phase_mode)!=1:raise ValueError('mixed phases or modes')
    phase,mode=next(iter(phase_mode))
    if mode not in ('isolated','project'):raise ValueError('invalid mode')
    for r in rows:
        c=cases.get(r['id'])
        if not c or r['id'] in hits:raise ValueError('duplicate or unknown case')
        hits.add(r['id'])
        for key in ('id','pair','language','scenario','polarity','variant','sha256','bundleSha256','start','end','expected'):
            if r[key]!=c[key]:raise ValueError('label or source mismatch')
        if r['status'] not in ('parsed','partial','rejected','unsupported','unavailable'):raise ValueError('invalid status')
        unavailable=r['status'] in ('unavailable','rejected','unsupported') or bool(set(r['reasons']) & {
            'native-batch-unavailable','python-worker-timeout','python-worker-failed','python-worker-invalid-json','source-worker-contract-rejected','native-typescript-parser-unavailable-or-failed'})
        if r['available']==unavailable:raise ValueError('availability mismatch')
        observed=r['observed']
        if r['available'] and (type(r['factCount'])!=int or r['factCount']<len(observed)):raise ValueError('fact total mismatch')
        if len({x['id'] for x in observed})!=len(observed):raise ValueError('duplicate fact ID')
        for f in observed:
            if not (0<=f['start']<=f['anchorStart']<f['anchorEnd']<=f['end']<=len(c['source'])):raise ValueError('wrong fact span')
            if f['start']>=c['end'] or f['end']<=c['start']:raise ValueError('wrong relevant fact region')
            expected={'operation':{'start':coord(c['source'],f['start']),'end':coord(c['source'],f['end'])},
                      'selector':{'start':coord(c['source'],f['anchorStart']),'end':coord(c['source'],f['anchorEnd'])}}
            if f['coordinates']!=expected or f['evidenceTier']!='source-only' or f['provenance']['runtimeOwnership']!='not-established':raise ValueError('wrong coordinate or authority')
        e=c['expected'];pol=c['polarity'];strict=normalized=selector=None;excluded=False
        if pol=='status':
            estatus='partial' if mode=='project' else e['isolatedStatus']
            strict=normalized=(r['status']==estatus and r['factCount']==0 and not unavailable)
        elif not unavailable and pol in ('positive','transform'):
            if e.get('projectOnly') and mode=='isolated':
                excluded=True;strict=normalized=not observed
            else:
                at=[f for f in observed if (f['start'],f['end'])==(c['start'],c['end'])]
                exact=[f for f in at if cmp_key(f)==cmp_key(e)]
                compat=[f for f in at if cmp_key(f,True)==cmp_key(e,True)]
                strict,normalized=bool(exact),bool(compat)
                if 'selectorStart' in e:selector=any((f['anchorStart'],f['anchorEnd'])==(e['selectorStart'],e['selectorEnd']) for f in compat)
        elif not unavailable and pol=='negative':strict=normalized=not observed
        elif not unavailable and pol=='unknown':strict=normalized=all(f['family'] in e['allowedFamilies'] and (not e.get('provider') or f['provider']==e['provider']) for f in observed)
        if 'role' in e and pol in ('positive','transform') and not excluded and not unavailable:
            if r.get('role')!=any(f['role']==e['role'] for f in compat):raise ValueError('fabricated role assertion')
        if ('notEligible' in r)!=excluded or (strict,normalized,selector)!=(r['strict'],r['normalized'],r['selector']):
            raise ValueError('fabricated or inconsistent assertion')
        if not excluded:
            totals[f'{c["language"]}:{pol}:rows']+=1
            totals[f'{c["language"]}:{pol}:strict-{strict}']+=1
            totals[f'{c["language"]}:{pol}:normalized-{normalized}']+=1
    if hits!=set(cases):raise ValueError('missing case')
    return {'phase':phase,'mode':mode,'rows':len(rows),'totals':dict(sorted(totals.items()))}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--plan',type=P,default=P(__file__).with_name('jsproof-challenge-plan.json'))
    p.add_argument('--rows',type=P,nargs='+',required=True);p.add_argument('--mutations',action='store_true')
    a=p.parse_args();cases=read_plan(a.plan);summaries=[];first=None
    for path in a.rows:
        raw=path.read_bytes();rows=[parse(line) for line in raw.splitlines()]
        if first is None:first=rows
        summaries.append(dict(validate(cases,rows),rowsSha256=sha(raw)))
    controls=[]
    if a.mutations:
        def duplicate(r):r[-1]=copy.deepcopy(r[0])
        def remove(r):r.pop()
        def source(r):r[0]['sha256']='0'*64
        def label(r):r[0]['expected']['family']='RSA'
        def score(r):r[0]['strict']=not r[0]['strict']
        def coordinate(r):next(x for x in r if x['observed'])['observed'][0]['coordinates']['operation']['start']['utf16']+=1
        def authority(r):next(x for x in r if x['observed'])['observed'][0]['provenance']['runtimeOwnership']='verified'
        def unavailable(r):r[0]['available']=not r[0]['available']
        for name,fn in [('duplicate-case',duplicate),('missing-case',remove),('stale-source',source),('changed-label',label),('fabricated-score',score),('wrong-coordinate',coordinate),('wrong-authority',authority),('fabricated-availability',unavailable)]:
            trial=copy.deepcopy(first);fn(trial)
            try:validate(cases,trial)
            except (ValueError,KeyError,TypeError) as exc:controls.append({'id':name,'pass':True,'reason':str(exc)})
            else:controls.append({'id':name,'pass':False,'reason':'mutation accepted'})
    print(json.dumps({'verified':summaries,'mutations':controls},sort_keys=True,separators=(',',':')))
    return 0 if all(x['pass'] for x in controls) else 2
if __name__=='__main__':raise SystemExit(main())

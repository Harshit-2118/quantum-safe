"""Independent raw analyzer crosswalk. Only the trusted scanner module is loaded.
Fixture text parsed into AST, never executed/imported; no corpus or holdout access.
"""
import argparse,ast,collections,hashlib,json,pathlib,runpy,sys
HERE=pathlib.Path(__file__).resolve().parent
P=HERE/'precision-challenge-plan.json';L=HERE/'precision-challenge-labels.json'
PH="224bcf4e7e37221ce65d561317f263152571e23e5c59416b11b4a2d09bb70cd8"
LH="1f7d06a57d44a929d768cd27b6817fbc96d7ca7bb2fa1082053c0fd444edaee0"
def hashpath(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def role(f):
    if f.get('operation'):return {'hash':'digest','message-authentication':'mac'}.get(f['operation'],f['operation'])
    c=f['resolvedCallee']
    return 'digest' if c.startswith('hashlib.') else 'mac' if c=='hmac.new' else 'unknown'
def key(f):return tuple(f[k] for k in ('path','line','column','algorithm','callee','role'))
def main():
    a=argparse.ArgumentParser();a.add_argument('root',type=pathlib.Path);v=a.parse_args();assert v.root.is_absolute()
    assert hashpath(P)==PH and hashpath(L)==LH
    plan=json.loads(P.read_bytes());labels={x['id']:x for x in json.loads(L.read_bytes())['labels']}
    worker=v.root/'src/lib/python-flow.py'
    ns=runpy.run_path(str(worker),run_name='trusted_precision_analyzer')
    rows=[]
    for c in plan['cases']:
        if c['language']!='python':continue
        label=labels[c['id']];files={f['path']:f['source'] for f in c['files']}
        assert all(hashlib.sha256(f['source'].encode()).hexdigest()==f['sha256'] for f in c['files'])
        try:
            if len(files)==1:
                path,text=next(iter(files.items()));r=ns['analyze_flow'](ast.parse(text),text,path)
            else:r=ns['ProjectFlow'](files).analyze()
        except SyntaxError:
            rows.append({'id':c['id'],'state':'unsupported-control' if label['disposition']=='unsupported' else 'fail','expected':label['expected'],'actual':{'status':'parse-error'}});continue
        actual=[{'path':f['path'],'line':f['start']['line'],'column':f['start']['column'],'endLine':f['end']['line'],'endColumn':f['end']['column'],'algorithm':f['algorithm'],'callee':f['resolvedCallee'],'role':role(f),'evidence':'bound-static'} for f in r['calls'] if f.get('algorithmStatus')!='unresolved-key-type']
        e=collections.Counter(map(key,label['expected']));o=collections.Counter(map(key,actual))
        missing=e-o;extra=o-e
        state='fail' if missing or extra else 'abstention' if label['disposition']=='unknown' else 'pass'
        rows.append({'id':c['id'],'state':state,'expected':label['expected'],'actual':{'facts':actual,'unresolvedCalls':r.get('unresolvedCalls'),'limitReached':r.get('limitReached')},'missing':[{'key':list(k),'count':n} for k,n in missing.items()],'extra':[{'key':list(k),'count':n} for k,n in extra.items()]})
    print(json.dumps({'planSha256':PH,'labelsSha256':LH,'workerSha256':hashpath(worker),'results':rows,'counts':dict(collections.Counter(r['state'] for r in rows))},indent=2))
if __name__=='__main__':main()

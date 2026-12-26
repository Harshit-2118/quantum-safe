"""Independent source-first label/coverage/consensus ledger integrity checks.
This proves population and linkage, not semantic truth or human review.
"""
import argparse,collections,hashlib,json,pathlib

def read(p):return [json.loads(s) for s in p.read_text(encoding='utf-8').splitlines() if s.strip()]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def vhash(v):return hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def audit(manifest,a,b,ca,cb,labels,agreement,coverage):
    result={}; files={x['id']:x for x in manifest}; assert len(files)==len(manifest)==31
    def votes(v,c):
        assert set(x['file'] for x in v)<=files.keys();m={x['file']:x for x in c};assert len(m)==len(c)==31 and set(m)==set(files)
        for k,r in m.items():assert r['sha256']==files[k]['sha256']
        return collections.Counter(vhash(x) for x in v)
    av=votes(a,ca);bv=votes(b,cb);result['all-source-files']='pass'
    l={x['id']:x for x in labels};ag={x['id']:x for x in agreement};assert len(l)==len(labels)==len(ag)==len(agreement) and set(l)==set(ag)
    used={'a':collections.Counter(),'b':collections.Counter()}; raw=collections.Counter()
    for k,r in ag.items():
        q=l[k]; assert all(r[f]==q[f] for f in ('file','start','end','anchorStart','anchorEnd'))
        assert all(q[k2]==v for k2,v in r['adjudication'].items())
        v=r['votes'];assert set(v) in ({'a'},{'b'},{'a','b'})
        for lane,row in v.items():used[lane][row['originalVoteSha256']]+=1
        if len(v)==2:
            raw['paired']+=1
            for f in ('inclusion','family','role','provider','operation','evidenceTier'):raw[f+'_exact']+=v['a'][f]==v['b'][f]
        else:raw['only-'+next(iter(v))]+=1
    assert used['a']==av and used['b']==bv;result['vote-population-linkage']='pass';result['agreement-counts']='pass'
    cm={r['file']:r for r in coverage};assert set(cm)==set(files) and len(cm)==len(coverage)
    for k,r in cm.items():
        cohort=[x for x in labels if x['file']==k];ct=collections.Counter(x['inclusion'] for x in cohort);assert all(ct[f]==v for f,v in r['counts'].items())
        assert sum(r['counts'].values())==len(cohort) and r['sha256']==files[k]['sha256']
        if not ct['eligible']:assert isinstance(r['zeroEligibleReason'],str) and r['zeroEligibleReason']
        if files[k]['role']=='declaration':assert not ct['eligible']
    result['zero-and-declaration-controls']='pass';result['adjudication-linkage']='pass'
    return {'tests':result,'counts':dict(collections.Counter(x['inclusion'] for x in labels)),'tiers':dict(collections.Counter(x['evidenceTier'] for x in labels if x['inclusion']=='eligible')),'rawAgreement':dict(raw),'voteA':len(a),'voteB':len(b),'scope':len(files)}
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('manifest','a','b','coverage-a','coverage-b','labels','agreement','coverage','out'):p.add_argument('--'+arg,type=pathlib.Path,required=True)
    v=p.parse_args(); r=audit(json.loads(v.manifest.read_bytes()),read(v.a),read(v.b),read(v.coverage_a),read(v.coverage_b),read(v.labels),read(v.agreement),read(v.coverage));r['inputSha256']={k:sha(getattr(v,k)) for k in ('manifest','a','b','coverage_a','coverage_b','labels','agreement','coverage')};v.out.write_text(json.dumps(r,sort_keys=True)+'\n'); print(json.dumps(r['tests'],sort_keys=True))
if __name__=='__main__':main()

"""Independent actual CLI check of the four exposed public API proof sites.
Optional qualification is not strict metric credit or runtime authentication.
"""
import argparse,hashlib,json,pathlib,subprocess
P=pathlib.Path
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('handoff','tree','source-proof','out'):a.add_argument('--'+k,type=P,required=True)
    z=a.parse_args();h=z.handoff.resolve();tree=z.tree.resolve();cli=tree/'scripts/recovery-inventory.mjs'
    files={r['id']:r for r in json.loads((h/'expansion.json').read_text())}
    source=[json.loads(x) for x in z.source_proof.read_text().splitlines()]
    assert len(source)==4
    group=h/'expansion/jose-keygen'
    rels={fid:'/'.join(P(files[fid]['path']).parts[2:]) for fid in ('R10','R11','R12')}
    rows=[]
    for mode in ('isolated','project'):
        common=['node',str(cli),'--root',str(group),'--mode',mode,*[x for rel in rels.values() for x in ('--file',rel)]]
        auth=subprocess.run(common+['--authority'],capture_output=True,timeout=60)
        prec=subprocess.run(common+['--precision'],capture_output=True,timeout=60)
        assert auth.returncode==prec.returncode and auth.returncode in (0,2)
        r=json.loads(auth.stdout);v=json.loads(prec.stdout)
        assert r['version']==3 and r['scope']=='local-source-authority' and r['authenticatedAuthority']=='not-established' and r['precision']==v
        af={f['id']:f for f in r['files']};vf={f['path']:f for f in v['files']}
        for p in source:
            fid=p['id'].split('-')[1];meta=files[fid];f=vf[rels[fid]];pr=af[f['id']]
            assert pr['sourceSha256']==f['sha256']==p['sourceSha256']==meta['sha256']
            exact=[x for x in f['facts'] if [x['start'],x['end']]==p['operationSpan'] and x['provider']=='node:crypto']
            assert len(exact)==1;raw=exact[0];q=next(x['proof'] for x in pr['facts'] if x['id']==raw['id'])
            assert q['qualification']==('public-const-receiver' if p['receiverConstructorSpan'] else 'public-lexical')
            assert q['canonicalModuleSpecifier']=='node:crypto' and q['origin']=='esm-namespace' and q['authenticatedAuthority']=='not-established'
            assert q['definition']==dict(start=p['importSpan'][0],end=p['importSpan'][1])
            if p['receiverConstructorSpan']:
                a0,a1=p['receiverConstructorSpan'];assert q['receiver']['definition']==dict(start=a0,end=a1) and q['receiver']['constructorApi']=='createHmac'
            else:assert q['receiver'] is None
            assert raw['evidenceTier']=='source-only'
            rows.append(dict(id=p['id'],mode=mode,sourceSha256=f['sha256'],productFact=raw['id'],operationSpan=p['operationSpan'],
                selector=[raw['anchorStart'],raw['anchorEnd']],provider=raw['provider'],family=raw['family'],operation=raw['operation'],tier=raw['evidenceTier'],qualification=q['qualification'],origin=q['origin'],api=q['api'],
                lexicalDefinition=q['definition'],receiver=q['receiver'],authenticatedAuthority=q['authenticatedAuthority'],actualCliExit=auth.returncode,authorityReportSha256=sha(auth.stdout),precisionReportSha256=sha(prec.stdout),
                precisionNestedExact=True,strictDefaultCredit='none; separate optional proof of existing source-only operation'))
    z.out.write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in rows),encoding='utf8')
    print(json.dumps(dict(rows=len(rows),publicSites=4,modes=2,allPrecisionViewsExact=True,allProofCoordinatesExact=True,allSourceOnly=True,authenticatedAuthority='not-established')))
if __name__=='__main__':main()

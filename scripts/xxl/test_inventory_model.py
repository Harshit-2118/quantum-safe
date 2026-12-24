"""Batched discriminating v1 graph controls; synthetic metadata only."""
import copy,json,runpy,sys
from pathlib import Path
R=Path(__file__).resolve().parents[2];M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'))
build=M['build'];validate=M['validate'];restrict=M['restrict'];cbom=M['cbom'];read_cbom=M['read_cbom'];compare=M['compare'];canon=M['canonical']
def f(**kw):return dict(ordinal=1,line=2,column=1,language='python',family='ML-KEM',parameter='ML-KEM-768',provider='python-cryptography',operation='key-generation',evidence='bound-call',reason=None,**{})|kw
def coverage(status='parsed'):return [{'ordinal':1,'language':'python','status':status,'reason':None if status=='parsed' else 'partial-source'}]
def key(line=2,role='private',origin='generated'):return dict(ordinal=1,line=line,column=1,role=role,origin=origin)
def cert(line=4):return dict(ordinal=1,line=line,column=1,role='leaf',publicKeyFamily='RSA',signatureFamily='ECDSA',usage=['server-auth','digital-signature'])
def graph(facts=None):return build(facts if facts is not None else [f()],coverage())
def kind(x,k):return [v for v in x['components'] if v['kind']==k]
def rel(x,r):return [v for v in x['relationships'] if v['type']==r]
def reject(fn):
 try:fn()
 except (ValueError,KeyError,TypeError):return True
 return False
def mutate(x,fn):
 y=copy.deepcopy(x);fn(y);return y
def added(x,a,r,b):
 y=copy.deepcopy(x);y['relationships'].append({'from':a,'type':r,'to':b});y['relationships'].sort(key=lambda e:(e['from'],e['type'],e['to']));return y
tests=[]
def t(id,fn,desc):tests.append((id,fn,desc))
t('22-01',lambda:kind(graph(),'algorithm')[0]['family']=='ML-KEM' and reject(lambda:graph([f(family='private-secret')])), 'closed algorithm family')
t('22-02',lambda:kind(graph(),'algorithm')[0]['parameter']=='ML-KEM-768' and reject(lambda:graph([f(parameter='ML-DSA-44')])), 'family parameter consistency')
t('22-03',lambda:kind(graph(),'provider')[0]['provider']=='python-cryptography' and reject(lambda:graph([f(provider='fake-provider')])), 'closed provider')
t('22-04',lambda:kind(graph(),'operation')[0]['operation']=='key-generation' and reject(lambda:graph([f(operation='execute-target')])), 'specific operation')
t('22-05',lambda:len(kind(graph([f(key=key()),f(line=3,key=key(3))]),'key'))==2 and reject(lambda:graph([f(key=key()|{'keyBytes':'private'})])), 'keys distinct by provenance site and no bytes')
t('22-06',lambda:len(kind(graph([f(certificate=cert())]),'certificate'))==1 and reject(lambda:graph([f(certificate=cert()|{'subject':'private'})])), 'certificate metadata only')
t('22-07',lambda:kind(graph([f(protocol={'name':'TLS','endpointRole':'client'})]),'protocol')[0]['name']=='TLS' and reject(lambda:graph([f(protocol={'name':'not-a-protocol','endpointRole':'client'})])), 'protocol closed')
t('22-08',lambda:kind(graph([f(protocol={'name':'TLS','endpointRole':'server'})]),'protocol')[0]['endpointRole']=='server' and reject(lambda:graph([f(protocol={'name':'TLS','endpointRole':'hostname'})])), 'role not host identity')
t('22-09',lambda:kind(graph([f(configuration='framework')]),'configuration')[0]['source']=='framework' and reject(lambda:graph([f(configuration='/private/path')])), 'configuration source enum')
t('22-10',lambda:len(rel(graph(),'implements'))==1 and not rel(graph([f(evidence='mention',operation='reference',reason='unverified-text')]),'implements'), 'implements source-bound only')
t('22-11',lambda:len(rel(graph(),'invokes'))==1 and reject(lambda:validate(mutate(graph(),lambda x:x.update(relationships=[e for e in x['relationships'] if e['type']!='invokes'])))), 'invokes closure')
t('22-12',lambda:len(rel(graph([f(key=key())]),'creates'))==1 and not rel(graph([f(key=key(),evidence='mention',operation='reference',reason='unverified-text')]),'creates'), 'creates only bound static')
t('22-13',lambda:len(rel(graph([f(key=key(),operation='decapsulation')]),'consumes'))==1 and not rel(graph([f(key=key(),operation='unknown',evidence='unknown',reason='ambiguous-binding')]),'consumes'), 'consumes versus unresolved')
t('22-14',lambda:len(rel(graph([f(operation='wrap',key=key())]),'wraps'))==1 and not rel(graph([f(operation='wrap',key=key())]),'creates'), 'wrap relation distinct')
t('22-15',lambda:len(rel(graph(),'uses-provider'))==1 and reject(lambda:validate(mutate(graph(),lambda x:kind(x,'provider')[0].update(provider='node-crypto')))), 'provider relationship consistency')
t('22-16',lambda:len(rel(graph([f(configuration='manifest',evidence='configured',operation='configuration')]),'configured-by'))==1 and not rel(graph(),'configured-by'), 'explicit config evidence')
def no_negotiation():
 x=graph([f(protocol={'name':'TLS','endpointRole':'client'},evidence='configured',operation='configuration')]);o=kind(x,'operation')[0]['id'];p=kind(x,'protocol')[0]['id'];return reject(lambda:validate(added(x,o,'negotiation-evidence',p))) and x['deploymentEvidence']=='not-collected'
t('22-17',no_negotiation,'source config cannot claim negotiation')
def lineage():
 x=graph([f(key=key()),f(line=5,key=key(5))]);a,b=[v['id'] for v in kind(x,'key')];y=added(x,a,'supersedes',b);return validate(y)==y and reject(lambda:validate(added(y,b,'supersedes',a)))
t('22-18',lineage,'imported explicit lineage only; cycle rejected')
t('22-19',lambda:reject(lambda:validate(mutate(graph(),lambda x:x['components'][1].update(id=x['components'][0]['id'])))), 'duplicate opaque identity rejected')
t('22-20',lambda:reject(lambda:validate(mutate(graph(),lambda x:x['relationships'][0].update(to='c99999')))), 'dangling edge rejected')
t('22-21',lambda:canon(graph([f(),f()]))==canon(graph([f()])), 'same exact record collapses')
t('22-22',lambda:reject(lambda:validate(added(graph([f(key=key())]),kind(graph([f(key=key())]),'key')[0]['id'],'supersedes',kind(graph([f(key=key())]),'key')[0]['id']))), 'self cycle rejected')
t('22-23',lambda:len(kind(graph([f(),f(column=3)]),'source'))==2 and reject(lambda:graph([f(column=0)])), 'same-line sites remain distinct')
t('22-24',lambda:reject(lambda:validate(mutate(graph(),lambda x:x.update(version=2)))), 'unsupported schema version rejected')
t('22-25',lambda:reject(lambda:validate(mutate(graph(),lambda x:x.update(extension={'raw':'sensitive'})))), 'unknown extension rejected')
t('22-26',lambda:len(restrict(graph())['relationships'])==len(graph()['relationships']) and all(r.get('position') is None for r in restrict(graph())['components']), 'restricted references closed, positions null')
t('22-27',lambda:canon(graph([f(line=8),f(line=2)]))==canon(graph([f(line=2),f(line=8)])), 'deterministic full graph')
# CBOM checks distinct from native model assertions: consumers exercise envelope and comparison.
def bom(facts=None):return cbom(graph(facts))
t('40-01',lambda:read_cbom(json.loads(canon(bom())))['inventory']['components'][0]['kind']=='algorithm','algorithm component in machine CBOM')
t('40-02',lambda:kind(bom([f(library='python-cryptography')])['inventory'],'library')[0]['version'] is None,'library version not invented')
t('40-03',lambda:kind(bom([f(certificate=cert())])['inventory'],'certificate')[0]['signatureFamily']=='ECDSA','certificate signature separate')
t('40-04',lambda:kind(bom([f(key=key(origin='provider-managed'))])['inventory'],'key')[0]['origin']=='provider-managed','opaque managed handle')
t('40-05',lambda:kind(bom([f(protocol={'name':'JWT','endpointRole':'unknown'})])['inventory'],'protocol')[0]['name']=='JWT','protocol component')
t('40-06',lambda:kind(bom([f(service=1,protocol={'name':'TLS','endpointRole':'server'})])['inventory'],'service')[0]['ordinal']==1,'explicit service ordinal')
t('40-07',lambda:kind(bom([f(provider='node-crypto')])['inventory'],'provider')[0]['provider']=='node-crypto','provider component')
t('40-08',lambda:kind(bom([f(configuration='source')])['inventory'],'configuration')[0]['source']=='source','configuration ref')
t('40-09',lambda:kind(bom([f(family='unknown',parameter=None,operation='unknown',provider='unknown',evidence='unknown',reason='unsupported-provider')])['inventory'],'operation')[0]['reason']=='unsupported-provider','unsupported item retained')
t('40-10',lambda:canon(bom([f(line=10),f(line=5)]))==canon(bom([f(line=5),f(line=10)])),'stable component IDs under input permutation')
t('40-11',lambda:len(rel(bom([f(service=1,protocol={'name':'TLS','endpointRole':'server'})])['inventory'],'uses-protocol'))==2,'service and operation to protocol')
t('40-12',lambda:len(rel(bom([f(library='python-cryptography')])['inventory'],'uses-library'))==1,'operation-library link')
t('40-13',lambda:len(rel(bom([f(certificate=cert(),protocol={'name':'TLS','endpointRole':'client'})])['inventory'],'certificate-for'))==1,'certificate-protocol relation')
t('40-14',lambda:len(kind(bom([f(line=2),f(line=3),f(line=2)])['inventory'],'operation'))==2,'duplicate collapse preserves distinct sites')
t('40-15',lambda:reject(lambda:read_cbom(mutate(bom(),lambda x:x['inventory']['relationships'][0].update(to='c99999')))),'CBOM import refuses dangling graph')
t('40-16',lambda:compare(graph([f(line=2)]),graph([f(line=9)]))['review']=='no-measured-bin-change','cross-document compare does not use component IDs to claim same site')
t('40-17',lambda:bom()['inventory']['relationships']==sorted(bom()['inventory']['relationships'],key=lambda v:(v['from'],v['type'],v['to'])),'relationship canonical sorting')
t('40-18',lambda:kind(bom([f(family='unknown',parameter=None,provider='unknown',operation='unknown',evidence='unknown',reason='unknown-algorithm')])['inventory'],'algorithm')[0]['parameter'] is None,'unknown parameter null')
t('40-20',lambda:read_cbom(cbom(restrict(graph([f(key=key(),certificate=cert())]))))['inventory']['disclosure']=='restricted','restricted CBOM round trip')
t('40-21',lambda:read_cbom(json.loads(canon(bom([f(line=3,configuration='source')]))))==bom([f(line=3,configuration='source')]),'CBOM exact round trip')
t('40-23',lambda:reject(lambda:read_cbom(mutate(bom(),lambda x:x.update(version=7)))),'CBOM version incompatible')
t('40-25',lambda:bom()['interop']['cycloneDX']=='not-claimed' and 'external-standard-schema' in bom()['interop']['unmapped'],'unmapped standards ledger')
t('40-27',lambda:M['digest'](bom([f(line=3),f(line=2)]))==M['digest'](bom([f(line=2),f(line=3)])),'digest-stable export')
# Distinct policy comparison controls.
t('41-01',lambda:compare(graph([]),graph())['changes'][0]['delta']==1,'added operation')
t('41-02',lambda:compare(graph(),graph([]))['changes'][0]['delta']==-1,'removed operation')
t('41-03',lambda:{v['family'] for v in compare(graph(),graph([f(family='ML-DSA',parameter='ML-DSA-44',operation='key-generation')]))['changes']}=={'ML-KEM','ML-DSA'},'algorithm replacement')
t('41-04',lambda:len(compare(graph(),graph([f(operation='decapsulation')]))['changes'])==2,'same count changed bins')
t('41-05',lambda:{v['parameter'] for v in compare(graph(),graph([f(parameter='ML-KEM-1024')]))['changes']}=={'ML-KEM-768','ML-KEM-1024'},'parameter-only')
t('41-06',lambda:{v['operation'] for v in compare(graph([f(operation='sign')]),graph([f(operation='verify')]))['changes']}=={'sign','verify'},'role change')
t('41-07',lambda:{v['context'] for v in compare(graph([f(context='test')]),graph([f(context='application-or-unknown')]))['changes']}=={'test','application-or-unknown'},'usage context bins')
t('41-08',lambda:not compare(graph(),build([],coverage('partial')))['coverageComparable'] and all(v['delta'] is None for v in compare(graph(),build([],coverage('partial')))['changes']),'missing partial parser delta withheld')
t('41-09',lambda:{v['provider'] for v in compare(graph(),graph([f(provider='node-crypto')]))['changes']}=={'python-cryptography','node-crypto'},'provider bins')
t('graph-metadata-key-change',lambda:compare(graph([f(key=key(origin='generated'))]),graph([f(key=key(origin='provider-managed'))]))['graphChanges'] and compare(graph([f(key=key(origin='generated'))]),graph([f(key=key(origin='provider-managed'))]))['review']=='review-required','same operation counts with key provenance change')
t('graph-metadata-certificate-change',lambda:compare(graph([f(certificate=cert())]),graph([f(certificate=cert()|{'signatureFamily':'RSA'})]))['graphChanges'],'certificate signature metadata transition')
rows=[]
for id,fn,label in tests:
 try:ok=bool(fn())
 except Exception as e:ok=False
 rows.append({'id':id,'state':'pass' if ok else 'fail','expected':label,'observed':label+' verified' if ok else 'assertion failed'})
print(json.dumps({'version':1,'mode':'synthetic graph input, actual native model','counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'rows':rows},sort_keys=True));sys.exit(any(r['state']=='fail' for r in rows))

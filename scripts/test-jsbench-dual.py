"""Independent adapter counterexamples: no source execution; no case-ID mapping."""
import copy,hashlib,json,runpy,pathlib,sys,random
A=runpy.run_path(str(pathlib.Path(__file__).with_name('jsbench-dual.py')))
C=A['C'];src=b"import * as c from 'node:crypto';\nconst h=c.createHmac(alg,k);\nh.update(m);\nh.digest();\nc.timingSafeEqual(a,b);\n"
t=src.decode();sha=hashlib.sha256(src).hexdigest();common={'id':'synthetic-file','path':'approved/example.mjs','sourceSha256':sha,'split':'repair','source':src}
def make(api,op,fam,role,qualification):
    a=t.index(api+'(');s=t.rfind('c.',0,a) if api in ('createHmac','timingSafeEqual') else t.rfind('h.',0,a); e=t.index(')',a)+1
    r={'id':'fact-'+api,'start':s,'end':e,'anchorStart':a,'anchorEnd':a+len(api),'operation':op,'family':fam,'role':role,'provider':'node:crypto','origin':'configuration' if api=='createHmac' else 'call','evidenceTier':'source-only'}
    p={'file':common['id'],'split':common['split'],'sourceSha256':sha,'path':common['path'],'nativeId':r['id'],'fact':dict(r),'proof':{'api':api,'constructorApi':'createHmac' if qualification=='public-const-receiver' else None,'runtimeAuthority':'not-established','lexicalBindingSha256':hashlib.sha256(b'c').hexdigest(),'reason':None,'origin':'esm-namespace','qualification':qualification,'requestedModule':'node:crypto','definition':{'start':0,'end':t.index(';')+1},'receiverDefinition':{'start':t.index('c.createHmac'),'end':t.index(')',t.index('c.createHmac'))+1} if qualification=='public-const-receiver' else None}}
    return r,p
fixtures={api:make(api,*cfg[2],cfg[3]) for api,cfg in A['LEXICAL'].items()}; facts=[v[0] for v in fixtures.values()]
def proof(api,change=None):
    r,p=copy.deepcopy(fixtures[api]);f=copy.deepcopy(common);allf=copy.deepcopy(facts)
    if change:change(r,p,f,allf)
    return A['proof_fields'](r,p,f,allf)
def yes(x):assert x
def rejects(fn):
    try:fn()
    except (ValueError,KeyError,TypeError):return True
    return False
results=[]
def test(i,fn):
    try:fn();state='pass'
    except Exception as ex:state='fail';print(i,type(ex).__name__,str(ex)[:80],file=sys.stderr)
    results.append({'id':i,'state':state})
for api,(semantic,_,native,qual) in A['LEXICAL'].items():
    def f(api=api,semantic=semantic,qual=qual):
        v,k=proof(api);yes(k==api and tuple(v[x]['value'] for x in ('operation','family','role'))==semantic and v['authority']['value']==qual and v['reachability']['state']=='unavailable')
    test('dual-lexical-'+api,f)
# Counterfactual raw role with a valid source proof must not silently normalize.
def wrong_role(r,p,f,a):r['role']='verification';p['fact']['role']='verification'
test('dual-conflicting-role',lambda:yes(proof('digest',wrong_role)[1] is None and proof('digest',wrong_role)[0]['role']['value']=='verification'))
def no_ctor(r,p,f,a):p['proof']['constructorApi']='createSign'
test('dual-constructor-disagreement',lambda:yes(rejects(lambda:proof('update',no_ctor))))
def stale_sha(r,p,f,a):p['sourceSha256']='0'*64
test('dual-stale-hash',lambda:yes(rejects(lambda:proof('createHmac',stale_sha))))
def wrong_split(r,p,f,a):p['split']='replication'
test('dual-cross-split',lambda:yes(rejects(lambda:proof('createHmac',wrong_split))))
def wrong_file(r,p,f,a):p['file']='another'
test('dual-cross-file',lambda:yes(rejects(lambda:proof('createHmac',wrong_file))))
def shifted(r,p,f,a):p['fact']['anchorStart']+=1
test('dual-proximity-rejected',lambda:yes(rejects(lambda:proof('createHmac',shifted))))
def upgrade(r,p,f,a):p['proof']['runtimeAuthority']='authenticated'
test('dual-authentication-rejected',lambda:yes(rejects(lambda:proof('createHmac',upgrade))))
def bad_tier(r,p,f,a):r['evidenceTier']=p['fact']['evidenceTier']='bound-static'
test('dual-tier-rejected',lambda:yes(rejects(lambda:proof('createHmac',bad_tier))))
def unresolved(r,p,f,a):p['proof'].update(qualification='unresolved',requestedModule=None,definition=None,receiverDefinition=None,api=None,constructorApi=None)
test('dual-unresolved',lambda:yes(proof('update',unresolved)[1] is None and proof('update',unresolved)[0]['authority']['state']=='unavailable'))
def contradictory(r,p,f,a):p['proof']['qualification']='unresolved'
test('dual-unresolved-conflict',lambda:yes(rejects(lambda:proof('update',contradictory))))
def dup_ctor(r,p,f,a):a.append(copy.deepcopy(a[0]))
test('dual-duplicate-constructor',lambda:yes(rejects(lambda:proof('digest',dup_ctor))))
def missing_ctor(r,p,f,a):a[:]=[x for x in a if x['id']!='fact-createHmac']
test('dual-missing-constructor',lambda:yes(rejects(lambda:proof('digest',missing_ctor))))
# Two independent reviews must agree on same exact site. A single review does not certify.
r,p=fixtures['createHmac'];label={'id':'reference-1','file':common['id'],**{k:r[k] for k in ('start','end','anchorStart','anchorEnd')}}
a={**label,'split':'repair','sourceSha256':sha,'selectorTokenSha256':hashlib.sha256(b'createHmac').hexdigest(),'sourceIntent':{'kind':'mac-create'},'operation':'mac-create','family':'HMAC','role':'initialization','exactCallSelector':True,'providerAuthority':'public-lexical','requestedModule':'node:crypto','primaryObstacle':'none','configurationContext':None,'identifierBoundary':True};b={**label,'split':'repair','sourceSha256':sha,'selectorHash':hashlib.sha256(b'createHmac').hexdigest(),'annotation':{'operation':'construct','family':'HMAC','role':'constructor'},'exactCall':True,'exactNode':True,'lexicalRequest':{'request':'node:crypto'}}
test('dual-reference-consensus',lambda:yes(A['ref_view'](label,a,b,common)[1]=='createHmac'))
test('dual-reference-missing-review',lambda:yes(rejects(lambda:A['ref_view'](label,a,None,common))))
bad=copy.deepcopy(b);bad['annotation']['role']='verification';test('dual-reference-disagreement',lambda:yes(A['ref_view'](label,a,bad,common)[1] is None and A['ref_view'](label,a,bad,common)[0]['operation']['state']=='disputed'))
badanchor={**b,'anchorStart':b['anchorStart']+1};test('dual-reference-proximity',lambda:yes(rejects(lambda:A['ref_view'](label,a,badanchor,common))))
test('dual-outside-scope',lambda:yes(all(v['state']=='unsupported' for v in A['ref_view'](label,None,None,common)[0].values())))
# Explicitly separate public qualification from installed origin; no native runtime.
test('dual-native-without-proof',lambda:yes(A['proof_fields'](r,None,common,facts)[0]['operation']['value']=='mac' and A['proof_fields'](r,None,common,facts)[0]['provider']['state']=='unavailable'))
print(json.dumps({'tests':results,'pass':sum(x['state']=='pass' for x in results),'fail':sum(x['state']=='fail' for x in results)},separators=(',',':')));sys.exit(any(x['state']=='fail' for x in results))

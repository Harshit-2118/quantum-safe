import argparse,collections,copy,json,pathlib,runpy,sys,hashlib
R=pathlib.Path(__file__).resolve().parents[2];ap=argparse.ArgumentParser();ap.add_argument('--model-root',type=pathlib.Path,default=R);ap.add_argument('--fixtures-output',type=pathlib.Path);a=ap.parse_args()
P=runpy.run_path(str(pathlib.Path(__file__).resolve().parent/'policy_evidence.py'));M=runpy.run_path(str(a.model_root/'scripts/xxl/inventory_model.py'));dep=P['dependency_evidence'];cal=P['calibration']
rows=[]
def check(id,e,f):
 try:o=f();s='pass' if o==e else 'fail'
 except Exception as err:o=str(err)if isinstance(err,ValueError)else type(err).__name__;s='pass' if o==e else 'fail'
 rows.append({'id':id,'state':s,'expected':str(e),'observed':str(o)})
def fact(**kw):return dict({'ordinal':1,'line':1,'column':1,'language':'python','family':'SHA-256','parameter':None,'provider':'python-stdlib','operation':'digest','evidence':'bound-call','reason':None,'service':1},**kw)
def inv(fs=None,status='parsed',reason=None):return M['build'](fs if fs is not None else [fact()],[{'ordinal':1,'language':'python','status':status,'reason':reason}])
def opid(i):return next(v['id']for v in i['components']if v['kind']=='operation')
def serviceid(i):return next(v['id']for v in i['components']if v['kind']=='service')
def build(i=None,ops=None,data=None,deps=None,restricted=False):
 i=i or inv();d={'version':1,'inventoryDigest':P['sha'](i),'operations':ops or [],'data':data or [],'dependencies':deps or []};return P['policy_declarations'](i,d,restricted,model_api=M)
def decl(i=None,**kw):
 i=i or inv();return dict({'operationId':opid(i),'purpose':'identifier','selection':'constant','owner':'application-owner','constraints':[]},**kw)
def advise(i=None,**kw):
 i=i or inv();return build(i,[decl(i,**kw)])['advice'][0]
def datarow(i=None,**kw):
 i=i or inv();return dict({'serviceId':serviceid(i),'category':'public-artifact','retention':'duration','days':30,'exposure':'at-rest','horizonDays':None},**kw)
def exposed(i=None,**kw):
 i=i or inv();return build(i,data=[datarow(i,**kw)])['dataDeclarations'][0]
def lookup(kind,text,**kw):return dep(kind,text,kw.get('scopeOrdinal',1))[0]
# 17 calibration/uncertainty controls are synthetic explicit declarations tied
# to a real model component, not predictions from a target program.
check('17-01','literal-bound',lambda:advise()['uncertainty'])
check('17-02','inferred-provider',lambda:advise(inv([fact(provider='unknown',evidence='unknown',reason='unresolved-owner')]))['uncertainty'])
check('17-03','conditional-caller',lambda:advise(inv([fact(evidence='conditional-call')]))['uncertainty'])
check('17-04','multiple-values',lambda:advise(uncertainty='multiple-values')['uncertainty'])
check('17-05','unknown-algorithm',lambda:advise(inv([fact(family='unknown',evidence='unknown',reason='unknown-algorithm')]))['uncertainty'])
check('17-06','unsupported-overload',lambda:advise(uncertainty='unsupported-overload')['uncertainty'])
check('17-07','partial-coverage',lambda:advise(inv([fact()],status='partial',reason='partial-source'),uncertainty='parser-timeout')['uncertainty'])
check('17-08',0,lambda:len(build(inv([],status='unsupported',reason='unsupported-form'))['advice']))
check('17-09','invalid fact',lambda:(lambda: 'accepted' if M['build']([fact(evidence='runtime-observed')],[{'ordinal':1,'language':'python','status':'parsed','reason':None}]) else 'accepted')())
check('17-10','review-declared-purpose',lambda:advise(purpose='identifier')['reason'])
check('17-11','review-declared-purpose',lambda:advise(inv([fact(family='HMAC-SHA256',operation='mac')]),purpose='authentication')['reason'])
check('17-12','review-declared-purpose',lambda:advise(inv([fact(operation='key-derivation')]),purpose='password-processing')['reason'])
check('17-13','cache-key',lambda:advise(purpose='cache-key')['purpose'])
check('17-14','review-declared-purpose',lambda:advise(purpose='integrity-checksum')['reason'])
check('17-15','review-declared-purpose',lambda:advise(inv([fact(family='RSA',operation='signature-configuration')]),purpose='signature-setup')['reason'])
check('17-16','inventory-only',lambda:advise(inv([fact(context='test')]),purpose='test-only')['decision'])
check('17-17','review-compatibility-first',lambda:advise(purpose='legacy-read',constraints=['legacy-client'])['priority'])
check('17-18','unverified',lambda:advise(purpose='production-unverified')['completion'])
def cr(id,certainty='bound',role='digest',advice='review-required'):return {'id':id,'certainty':certainty,'role':role,'advice':advice}
check('17-19',1,lambda:cal([cr('a','unknown')],[cr('a')])['counts']['falseCertainty'])
check('17-20',1,lambda:cal([cr('a',role='mac')],[cr('a')])['counts']['wrongRole'])
check('17-21','incomplete-coverage',lambda:advise(inv([fact()],status='partial',reason='partial-source'))['reason'])
check('17-22',{'bound':1,'unknown':1,'possible':1},lambda:cal([cr('a'),cr('b'),cr('c')],[cr('a'),cr('b','unknown'),cr('c','possible')])['buckets'])
check('17-23','operation-declaration-identity',lambda:build(inv(),[decl(),decl()]))
check('17-24','purpose-role-unresolved',lambda:advise(purpose='password-processing')['reason'])
check('17-25','operation-declaration-identity',lambda:build(inv(),[decl( purpose='identifier'),decl(purpose='signature-setup')]))
check('17-26','review-evidence-first',lambda:advise(owner='unknown')['priority'])
check('17-27',1,lambda:cal([cr('a'),cr('b')],[cr('a','unknown'),cr('b')])['counts']['abstained'])
# 37 explicit source dependency declarations; no installer/provider execution.
check('37-01','42.1',lambda:lookup('requirements','cryptography==42.1')['version'])
check('37-02','constraint',lambda:lookup('constraints','cryptography==41.0')['role'])
check('37-03','extras',lambda:lookup('requirements','requests[socks]==2.32.1')['role'])
check('37-04',(True,'marker-not-evaluated'),lambda:(lambda r:(r['conditional'],r['reason']))(lookup('requirements','cryptography==42.1; python_version>="3.11"')))
check('37-05','resolved-declaration',lambda:lookup('python-lock','{"version":1,"packages":[{"name":"cryptography","version":"42.0.1"}]}')['state'])
check('37-06','editable-target-not-inspected',lambda:lookup('requirements','-e PRIVATE_FAKE_PATH')['reason'])
check('37-07','snapshot-declared',lambda:lookup('runtime-snapshot','{"version":1,"runtime":"python","runtimeVersion":"3.12.1","environmentOrdinal":1}')['state'])
check('37-08',True,lambda:any(r['role']=='runtime-openssl' and r['runtimeUse']=='not-verified' for r in dep('runtime-snapshot','{"version":1,"runtime":"python","runtimeVersion":"3.12.1","opensslVersion":"3.0.1","environmentOrdinal":1}')))
check('37-09',[1,2],lambda:sorted(r['environmentOrdinal']for r in dep('runtime-snapshot','{"version":1,"runtime":"python","runtimeVersion":"3.12.1","environmentOrdinal":1}')+dep('runtime-snapshot','{"version":1,"runtime":"python","runtimeVersion":"3.11.1","environmentOrdinal":2}')))
check('37-10','dependency',lambda:lookup('node-package','{"dependencies":{"jose":"5.0.1"}}')['role'])
check('37-11','dev-dependency',lambda:lookup('node-package','{"devDependencies":{"jose":"5.0.1"}}')['role'])
check('37-12',(True,'optional-dependency'),lambda:(lambda r:(r['conditional'],r['role']))(lookup('node-package','{"optionalDependencies":{"jose":"5.0.1"}}')))
check('37-13','peer-dependency',lambda:lookup('node-package','{"peerDependencies":{"jose":">=5"}}')['role'])
check('37-14','transitive',lambda:lookup('node-lock','{"lockfileVersion":3,"packages":{"node_modules/a/node_modules/jose":{"version":"5.0.1"}}}')['role'])
check('37-15','workspace-resolution-not-executed',lambda:lookup('node-package','{"workspaces":["modules/*"]}')['reason'])
check('37-16',['4.0.1','5.0.1'],lambda:sorted(r['version']for r in dep('node-lock','{"lockfileVersion":3,"packages":{"node_modules/jose":{"version":"5.0.1"},"node_modules/a/node_modules/jose":{"version":"4.0.1"}}}')))
check('37-17',True,lambda:any(r['role']=='runtime-openssl' for r in dep('runtime-snapshot','{"version":1,"runtime":"node","runtimeVersion":"24.1.0","opensslVersion":"3.0.1","environmentOrdinal":1}')))
check('37-18',True,lambda:any(r['reason']=='webcrypto-provider-unverified' and r['runtimeUse']=='not-verified' for r in dep('runtime-snapshot','{"version":1,"runtime":"node","runtimeVersion":"24.1.0","webcrypto":true,"environmentOrdinal":1}')))
check('37-19','org.bouncycastle:bcprov-jdk18on',lambda:lookup('maven','<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.80</version></dependency></dependencies></project>')['name'])
check('37-20','1.80',lambda:lookup('gradle',"dependencies {\n implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n}")['version'])
check('37-21','bom',lambda:lookup('maven','<project><dependencyManagement><dependencies><dependency><groupId>org.springframework.security</groupId><artifactId>spring-security-bom</artifactId><version>6.5.0</version><type>pom</type></dependency></dependencies></dependencyManagement></project>')['role'])
check('37-22',[('SUN',1),('BC',2)],lambda:[(r['provider'],r['order'])for r in sorted(dep('provider-order','{"version":1,"providers":["SUN","BC"]}'),key=lambda r:r['order'])])
check('37-23','java-runtime',lambda:lookup('runtime-snapshot','{"version":1,"runtime":"java","runtimeVersion":"21.0.1","environmentOrdinal":1}')['name'])
check('37-24','v0.32.0',lambda:lookup('go-mod','module synthetic\nrequire golang.org/x/crypto v0.32.0')['version'])
check('37-25','checksum-declared-not-verified',lambda:lookup('go-sum','golang.org/x/crypto v0.32.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=')['reason'])
check('37-26','replacement-target-not-inspected',lambda:lookup('go-mod','replace golang.org/x/crypto => ./PRIVATE_FAKE')['reason'])
check('37-27','profile-activation-not-evaluated',lambda:lookup('maven','<project><profiles><profile><id>PRIVATE_PROFILE</id></profile></profiles></project>')['reason'])
# 38 explicit selection/constraint categories never imply resolver inference.
for n,selection in enumerate(P['SELECTION'][:-1],1):check(f'38-{n:02}',selection,lambda selection=selection:advise(selection=selection)['selection'])
for n,constraint in enumerate(P['CONSTRAINTS'],10):check(f'38-{n:02}',[constraint],lambda constraint=constraint:advise(constraints=[constraint])['constraints'])
check('38-19','security-owner',lambda:advise(owner='security-owner')['owner'])
check('38-20',2,lambda:len(build(inv([fact(),fact(line=2)]))['advice']))
check('38-21','verify-consumer-and-compatibility',lambda:advise(constraints=['wire-protocol'])['validation'][1])
check('38-22',True,lambda:advise(approvalRequired=False)['approvalRequired'])
check('38-23','inventory-bound',lambda:advise()['beforeEvidence'])
check('38-24','not-collected',lambda:advise()['afterEvidence'])
check('38-25','replay-source-evidence-after-revert',lambda:advise()['rollback'][1])
check('38-26',True,lambda:advise(observationAgeDays=31,maxObservationAgeDays=30)['stale'])
check('38-27','unverified',lambda:advise()['completion'])
# 39 user-declared classification, no guessing personal attributes or retention.
for n,cat in enumerate(P['CATEGORIES'],1):
 check(f'39-{n:02}',('unknown' if cat=='unknown' else 'user-declared',cat),lambda cat=cat:(lambda r:(r['classificationBasis'],r['category']))(exposed(category=cat)))
check('39-10',[90],lambda:exposed(days=90)['declaredPeriodsDays'])
check('39-11',(['no-store'],None),lambda:(lambda r:(r['retentionDeclarations'],r['effectiveRetentionDays']))(exposed(retention='no-store',days=0)))
for n,ret in enumerate(('application-storage','browser-cache','provider-logs','backup','key-retention','deletion-reported'),12):
 check(f'39-{n:02}',([ret],None),lambda ret=ret:(lambda r:(r['retentionDeclarations'],r['effectiveRetentionDays']))(exposed(retention=ret,days=7)))
check('39-18',None,lambda:exposed(retention='unknown',days=None)['effectiveRetentionDays'])
for n,expo in enumerate(P['EXPOSURES'][:-1],19):check(f'39-{n:02}',expo,lambda expo=expo:exposed(exposure=expo)['exposure'])
check('39-23','review-confidentiality-horizon',lambda:exposed(horizonDays=730)['priority'])
check('39-24',True,lambda:'unmapped-service'in exposed(serviceId='c99999')['reasons'])
check('39-25','conflicting',lambda:build(inv(),data=[datarow(days=30),datarow(days=60)])['dataDeclarations'][0]['state'])
check('39-26','unknown',lambda:exposed(category='unknown')['classificationBasis'])
check('39-27',('source-only',None),lambda:(lambda x:(x['deliveryEvidence'],x['score']))(build(inv(),data=[datarow(category='authentication-material')],restricted=True)))
# independent hard negatives and privacy; distinct from credited tasks
check('POLICY-NEG-URL','external-reference-withheld',lambda:lookup('requirements','cryptography @ https://PRIVATE_FAKE_HOST/token')['reason'])
check('POLICY-NEG-XML','xml-declaration-forbidden',lambda:dep('maven','<!DOCTYPE project [<!ENTITY x SYSTEM "file:///PRIVATE_FAKE">]><project>&x;</project>'))
check('POLICY-NEG-XML-MALFORMED','xml-parse-error',lambda:dep('maven','<project>'))
check('POLICY-NEG-LOCK-MISSING-VERSION','unknown',lambda:lookup('node-lock','{"lockfileVersion":3,"packages":{"node_modules/jose":{}}}')['state'])
check('POLICY-NEG-SNAPSHOT-CONFLICT','runtime-webcrypto',lambda:dep('runtime-snapshot','{"version":1,"runtime":"python","runtimeVersion":"3.12.1","environmentOrdinal":1,"webcrypto":true}'))
check('POLICY-NEG-DUPLICATE-PROVIDER','provider-order',lambda:dep('provider-order','{"version":1,"providers":["SUN","SUN"]}'))
check('POLICY-NEG-DECL','operation-declaration-identity',lambda:build(inv(),[decl(operationId='c99999')]))
check('POLICY-NEG-STALE','declaration-scope-mismatch',lambda:P['policy_declarations'](inv(),{'version':1,'inventoryDigest':'bad','operations':[],'data':[],'dependencies':[]},model_api=M))
check('POLICY-NEG-UNCERTAINTY-UPGRADE','unknown-algorithm',lambda:advise(inv([fact(family='unknown',evidence='unknown',reason='unknown-algorithm')]),uncertainty='literal-bound')['uncertainty'])
check('POLICY-NEG-CONDITIONAL-UPGRADE','conditional-caller',lambda:advise(inv([fact(evidence='conditional-call')]),uncertainty='literal-bound')['uncertainty'])
check('POLICY-NEG-TEST-DECLARATION',('review-required','test-context-unverified'),lambda:(lambda r:(r['decision'],r['reason']))(advise(purpose='test-only')))
check('POLICY-NEG-PURPOSE','operation-declaration-vocabulary',lambda:advise(purpose='PRIVATE_FAKE_PERSON'))
check('POLICY-NEG-CATEGORY','exposure-declaration',lambda:exposed(category='PRIVATE_FAKE_PERSON'))
check('POLICY-NEG-RETENTION','no-store-duration-conflict',lambda:exposed(retention='no-store',days=30))
check('POLICY-NEG-NO-INFERENCE',0,lambda:len(build(inv([fact(family='JWT')]))['dataDeclarations']))
i=inv();d={'version':1,'inventoryDigest':P['sha'](i),'operations':[decl(i,constraints=['legacy-client'])],'data':[datarow(i,category='authentication-material',retention='provider-logs',days=7)],'dependencies':[{'kind':'requirements','source':'cryptography==42.1\n-e PRIVATE_FAKE_PATH\n','scopeOrdinal':1},{'kind':'node-package','source':'{"dependencies":{"jose":"https://PRIVATE_FAKE_TOKEN"}}','scopeOrdinal':2}]}
loc=P['policy_declarations'](i,d,False,model_api=M);red=P['policy_declarations'](i,d,True,model_api=M)
check('POLICY-REDACTION',True,lambda:'PRIVATE_FAKE'not in json.dumps(red) and red['inventoryDigest']is None and all(r['scopeOrdinal']is None for r in red['dependencies']) and red['advice'][0]['operationId']is None and red['dataDeclarations'][0]['serviceId']is None)
if a.fixtures_output:
 assert not a.fixtures_output.exists();a.fixtures_output.write_text(json.dumps({'inventory':i,'declarations':d,'local':loc,'restricted':red},sort_keys=True))
out={'version':1,'results':rows,'counts':dict(collections.Counter(r['state']for r in rows)),'modelSha256':hashlib.sha256((a.model_root/'scripts/xxl/inventory_model.py').read_bytes()).hexdigest()}
print(json.dumps(out,sort_keys=True));raise SystemExit(any(r['state']!='pass'for r in rows))

"""Production dependency and review sidecar source-first failure controls."""
import argparse,json,runpy,sys
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args();R=a.root.resolve()
P=runpy.run_path(str(R/'scripts/xxl/policy_evidence.py'));M=runpy.run_path(str(R/'scripts/xxl/inventory_model.py'))
def dep(k,s):return P['dependency_evidence'](k,s)
def F(**kw):return dict(ordinal=1,line=1,column=1,language='python',family='HMAC-SHA256',parameter=None,provider='python-stdlib',operation='mac',evidence='bound-call',reason=None)|kw
def G(f):return M['build']([f],[dict(ordinal=1,language='python',status='parsed',reason=None)])
def side(g,**kw):
 o=next(x for x in g['components'] if x['kind']=='operation')
 r=dict(operationId=o['id'],purpose='authentication',selection='constant',owner='application-owner',constraints=[])|kw
 return P['policy_declarations'](g,dict(version=1,inventoryDigest=P['sha'](g),operations=[r],data=[],dependencies=[]),False,model_api=M)
cases=[]
def t(i,e,fn):cases.append((i,e,fn))
def no_def(rs):return not any(r['state'] in ('declared','resolved-declaration','snapshot-declared') for r in rs)
def raises(fn):
 try:fn();return False
 except (ValueError,TypeError):return True
def pin(rs):return [r['version'] for r in rs if r['state']=='declared']
D='<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.80</version>{}</dependency>'
t('POL-01','exact Maven declaration accepted and version remains source-only',lambda:pin(dep('maven','<project><dependencies>'+D.format('')+'</dependencies></project>'))==['1.80'])
t('POL-02','duplicate Maven version is conflicting, not first-wins',lambda:no_def(dep('maven','<project><dependencies>'+D.format('<version>1.12</version>')+'</dependencies></project>')))
t('POL-03','duplicate group identity is not a declared provider/version',lambda:no_def(dep('maven','<project><dependencies>'+D.format('<groupId>other</groupId>')+'</dependencies></project>')))
t('POL-04','actual Maven dependency management declaration retained distinct from profile',lambda:(lambda r:any(x['role']=='bom' and x['version']=='1.80' for x in r) and any(x['role']=='build-profile' and x['state']=='unknown' for x in r))(dep('maven','<project><dependencyManagement><dependencies>'+D.format('')+'</dependencies></dependencyManagement><profiles><profile/></profiles></project>')))
t('POL-05','literal Gradle top-level dependencies declaration accepted',lambda:pin(dep('gradle','dependencies {\n implementation "org.bouncycastle:bcprov-jdk18on:1.80"\n}'))==['1.80'])
t('POL-06','Gradle dependency lookalike outside dependencies block not classified',lambda:no_def(dep('gradle','def misleading() {\n implementation "org.bouncycastle:bcprov-jdk18on:1.80"\n}')))
t('POL-07','Gradle commented dependency block has no real declaration',lambda:no_def(dep('gradle','/*\ndependencies {\n implementation "org.bouncycastle:bcprov-jdk18on:1.80"\n}\n*/')))
t('POL-08','unterminated Gradle dependencies block cannot be parsed as complete',lambda:raises(lambda:dep('gradle','dependencies {\n implementation "org.bouncycastle:bcprov-jdk18on:1.80"')))
t('POL-09','nested Gradle conditional block does not prove dependency selection',lambda:no_def(dep('gradle','dependencies {\n if(flag) {\n implementation "org.bouncycastle:bcprov-jdk18on:1.80"\n }\n}')))
t('POL-10','requirements comment does not turn pinned requirement into VCS dependency',lambda:pin(dep('requirements','cryptography==42.0 # maintainer@example.invalid'))==['42.0'])
t('POL-11','actual external requirements reference remains withheld',lambda:no_def(dep('requirements','cryptography @ https://PRIVATE_FIXTURE.invalid/pkg')))
t('POL-12','lockfile floating version rejected as malformed envelope',lambda:raises(lambda:dep('node-lock','{"lockfileVersion":3.0,"packages":{"node_modules/jose":{"version":"5.0.1"}}}')))
t('POL-13','drive-prefixed lock path is not admitted as a valid dependency identity',lambda:raises(lambda:dep('node-lock','{"lockfileVersion":3,"packages":{"C:/node_modules/jose":{"version":"5.0.1"}}}')))
t('POL-14','unclosed Go require block cannot emit definite version declarations',lambda:raises(lambda:dep('go-mod','module fixture\nrequire (\ngolang.org/x/crypto v0.32.0')))
t('POL-15','external declared snapshot missing runtime version is unknown',lambda:no_def(dep('runtime-snapshot','{"version":1,"runtime":"node","runtimeVersion":null,"environmentOrdinal":1}')))
t('POL-16','restricted graph cannot be upgraded to local disclosure via policy sidecar',lambda:(lambda z:z['disclosure']=='restricted' and z['inventoryDigest'] is None and all(x['operationId'] is None for x in z['advice']))(side(M['restrict'](G(F())))))
t('POL-17','version-unverified provider call remains review uncertain',lambda:(lambda r:r['uncertainty']!='literal-bound' and r['reason']=='uncertainty-review-required')(side(G(F(reason='version-unverified')))['advice'][0]))
t('POL-18','declared literal-bound never erases source conditionality',lambda:side(G(F(evidence='conditional-call')),uncertainty='literal-bound')['advice'][0]['uncertainty']=='conditional-caller')
t('POL-19','known algorithm with unsupported-form reason cannot gain literal-bound certainty',lambda:side(G(F(reason='unsupported-form')))['advice'][0]['uncertainty']=='unsupported-overload')
rows=[]
for id,e,fn in cases:
 try:ok=bool(fn());o='verified' if ok else 'contrary assertion'
 except Exception as x:ok=False;o=type(x).__name__
 rows.append(dict(id=id,state='pass' if ok else 'fail',expected=e,observed=o))
print(json.dumps(dict(rows=rows,counts=dict(pass_=sum(r['state']=='pass' for r in rows),fail=sum(r['state']=='fail' for r in rows)))))
sys.exit(any(r['state']=='fail' for r in rows))

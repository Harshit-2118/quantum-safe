"""Deterministic internal independent source-only challenge, never executes targets."""
import json,hashlib,pathlib
OUT=pathlib.Path(__file__).parent
cases=[]
def sha(s):return hashlib.sha256(s.encode()).hexdigest()
def add(group,lang,lane,variant,files,target,call,wanted,why,selector=None,uncertain_kind=None):
    assert call in files[target] and files[target].count(call)==1,(group,lang,variant,call)
    s=files[target]; i=s.index(call); p=s[:i]; line=p.count('\n')+1
    col=len(p.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1
    a=call.rfind(selector) if selector else -1
    if selector:
        # Select identifier before arguments, never by name in payload.
        a=call[:call.index('(')].rfind(selector)
        assert a>=0,(group,variant,selector,call)
    case=dict(id=f'BL-{group}-{lang}-{variant}',group=group,lang=lang,lane=lane,
              kind={'p1':'positive','p2':'positive','n1':'negative','n2':'negative','u':'uncertainty'}[variant],
              files=files,target=target,call=call,wanted=wanted,reason=why,
              site=dict(start=i,end=i+len(call),line=line,column=col,anchorStart=i+a if selector else None,anchorEnd=i+a+len(selector) if selector else None),
              hashes={k:sha(v) for k,v in files.items()},uncertainKind=uncertain_kind)
    cases.append(case)
O='node:crypto.createHash'
def isolated(group,lang,rows):
    # Every group uses independent semantic twins; positives use distinct syntactic forms.
    ext='ts' if lang=='ts' else 'js'; target=f'client.{ext}'
    for variant,(src,callee,alg,why) in zip(('p1','p2','n1','n2','u'),rows):
        source=src.replace('@TYPE@',': unknown' if lang=='ts' else '').replace('@ASSERT@',' as typeof provider' if lang=='ts' else '')
        if variant=='p2':
            source='// Independently shifted 😀\n'+source.replace('\n','\r\n')
        call=f"{callee}('{alg}')"; wanted={'family':{'sha512':'SHA-512','sha384':'SHA-384','sha256':'SHA-256'}[alg],'origin':O,'operation':'digest'} if variant[0]=='p' else None
        add(group,lang,'ordinary',variant,{target:source+'\n'+call+';\n'},target,call,wanted,why)

for lang in ('js','ts'):
    # Ordinary isolated: source-bound exact operation, literal algorithm.
    imp="import provider from 'node:crypto';"; dec="const provider={createHash:x=>x};"
    ni="import provider from 'foreign-crypto';"
    isolated('01-namespaces',lang,[
        (imp,'provider.createHash','sha512','immutable default namespace'),
        ("import * as provider from 'crypto';",'provider.createHash','sha384','legacy specifier namespace alias'),
        (ni,'provider.createHash','sha512','explicit foreign owner'),
        (imp+'\nconst other={createHash:x=>x};\nprovider.createHash(\'sha384\');','other.createHash','sha512','wrong caller despite true sibling'),
        (imp+'\nconst selected=condition?provider:opaque;','selected.createHash','sha512','conflicting receiver')])
    isolated('02-destructure',lang,[
        (imp+"\nconst {createHash:make}=provider;",'make','sha512','renamed destructured property'),
        (imp+"\nconst {['createHash']:create}=provider;",'create','sha384','literal computed destructuring'),
        (dec+"\nconst {createHash:make}=provider;",'make','sha512','local same-name property'),
        (imp+"\nconst {createHash:make}={createHash:fake};\nprovider.createHash('sha384');",'make','sha512','wrong lexical source'),
        (imp+"\nconst {[opaqueKey]:make}=provider;",'make','sha512','dynamic property key')])
    isolated('03-object-fields',lang,[
        (imp+"\nconst methods={doHash:provider.createHash};",'methods.doHash','sha512','closed own immutable member'),
        ("import {createHash as f} from 'node:crypto';\nconst methods={f};",'methods.f','sha384','shorthand closed own member'),
        (ni+"\nconst methods={doHash:provider.createHash};",'methods.doHash','sha512','wrong owner propagated'),
        (imp+"\nconst methods={doHash:fake};provider.createHash('sha384');",'methods.doHash','sha512','matching name not binding'),
        (imp+"\nconst methods={doHash:provider.createHash,[k]:fake};",'methods.doHash','sha512','computed overwrite')])
    isolated('04-closed-returns',lang,[
        (imp+"\nfunction returner(){return provider.createHash;}\nconst f=returner();",'f','sha512','closed function returns provider function'),
        (imp+"\nconst returner=()=>provider.createHash;\nconst f=returner();",'f','sha384','closed arrow return'),
        (ni+"\nfunction returner(){return provider.createHash;}\nconst f=returner();",'f','sha512','foreign return'),
        (imp+"\nfunction returner(){return mock;}\nconst f=returner();provider.createHash('sha384');",'f','sha512','wrong returned function'),
        (imp+"\nfunction returner(){return flag?provider.createHash:mock;}\nconst f=returner();",'f','sha512','conditional return disagreement')])
    isolated('05-parameter-transfer',lang,[
        (imp+"\nfunction id(f){return f;}\nconst run=id(provider.createHash);",'run','sha512','identity parameter return'),
        (imp+"\nconst id=(f)=>f;\nconst run=id(provider.createHash);",'run','sha384','arrow identity'),
        (ni+"\nfunction id(f){return f;}\nconst run=id(provider.createHash);",'run','sha512','foreign identity'),
        (imp+"\nfunction id(f){return mock;}\nconst run=id(provider.createHash);provider.createHash('sha384');",'run','sha512','ignored parameter'),
        (imp+"\nfunction id(f){return flag?f:mock;}\nconst run=id(provider.createHash);",'run','sha512','return conflict')])
    isolated('06-branch',lang,[
        (imp+"\nlet chosen;if(flag){chosen=provider.createHash}else{chosen=provider.createHash}",'chosen','sha512','equal branch join'),
        (imp+"\nconst chosen=flag?provider.createHash:provider.createHash;",'chosen','sha384','equal conditional join'),
        (ni+"\nlet chosen;if(flag){chosen=provider.createHash}else{chosen=provider.createHash}",'chosen','sha512','foreign equal join'),
        (imp+"\nlet chosen;if(flag){chosen=mock}else{chosen=mock}provider.createHash('sha384');",'chosen','sha512','wrong caller unrelated positive'),
        (imp+"\nlet chosen;if(flag){chosen=provider.createHash}else{chosen=mock}",'chosen','sha512','mixed join')])
    isolated('07-key-constants',lang,[
        (imp+"\nconst key='createHash';",'provider[key]','sha512','stable computed literal'),
        (imp+"\nconst key='create'+'Hash';",'provider[key]','sha384','constant concatenated property'),
        (ni+"\nconst key='createHash';",'provider[key]','sha512','literal foreign member'),
        (imp+"\nconst key='other';provider.createHash('sha384');",'provider[key]','sha512','nonexistent supported member'),
        (imp+"\nlet key='createHash';if(flag)key=dynamic;",'provider[key]','sha512','selector mutation')])
    isolated('08-rest-copy',lang,[
        (imp+"\nconst {createHash:fn,...rest}=provider;",'fn','sha512','explicit closed extracted member with rest'),
        ("import {createHash as fn} from 'node:crypto';\nconst {picked:run}={picked:fn};",'run','sha384','local closed object destructure'),
        (ni+"\nconst {createHash:fn,...rest}=provider;",'fn','sha512','rest foreign owner'),
        (imp+"\nconst {createHash:fn}={createHash:mock};provider.createHash('sha384');",'fn','sha512','destructure local mock'),
        (imp+"\nconst {createHash:fn}={createHash:provider.createHash,...opaque};",'fn','sha512','spread may replace')])
    isolated('09-ordered-mutation',lang,[
        (imp+"\nconst box={f:provider.createHash};box.other=1;",'box.f','sha512','unrelated own property update'),
        (imp+"\nlet f=mock;f=provider.createHash;",'f','sha384','definite overwrite before call'),
        (ni+"\nconst box={f:provider.createHash};box.other=1;",'box.f','sha512','wrong import'),
        (imp+"\nlet f=provider.createHash;f=mock;provider.createHash('sha384');",'f','sha512','definite replacement'),
        (imp+"\nconst box={f:provider.createHash};aliasMutation(box);",'box.f','sha512','unknown escape')])
    isolated('10-closure',lang,[
        (imp+"\nfunction outer(){return ()=>provider.createHash;} const f=outer()();",'f','sha512','closed captured callable'),
        (imp+"\nconst f=(()=>provider.createHash)();",'f','sha384','IIFE returns stable import member'),
        (ni+"\nconst f=(()=>provider.createHash)();",'f','sha512','foreign captured member'),
        (imp+"\nconst f=(()=>mock)();provider.createHash('sha384');",'f','sha512','wrong captured function'),
        (imp+"\nconst f=(()=>flag?provider.createHash:mock)();",'f','sha512','opaque conditional closure')])
    isolated('11-wrapper-type',lang,[
        (imp+"\nconst f=(provider@ASSERT@).createHash;",'f','sha512','erased type assertion or grouping'),
        (imp+"\nconst f=((provider.createHash));",'f','sha384','nested transparent parentheses'),
        (ni+"\nconst f=(provider@ASSERT@).createHash;",'f','sha512','type/group wrapper does not create authority'),
        (imp+"\nconst f=(mock);provider.createHash('sha384');",'f','sha512','parenthesized mock'),
        (imp+"\nconst f=(flag?provider.createHash:mock);",'f','sha512','wrapper preserves ambiguity')])
    isolated('12-loop',lang,[
        (imp+"\nconst f=provider.createHash;for(let i=0;i<3;i++){consume(i);}",'f','sha512','closed binding unaffected by unrelated loop'),
        (imp+"\nlet f=provider.createHash;for(const x of [] /* inert */){f=provider.createHash}",'f','sha384','join preserves same identity'),
        (ni+"\nconst f=provider.createHash;for(let i=0;i<3;i++){consume(i);}",'f','sha512','foreign unaffected by loop'),
        (imp+"\nconst f=mock;for(let i=0;i<3;i++){consume(i);}provider.createHash('sha384');",'f','sha512','wrong stable caller'),
        (imp+"\nlet f=provider.createHash;for(const item of unknown){f=mock}",'f','sha512','zero/many loop conflict')])

    # Project cases: two distinct projects for each form; use exact extensions.
    e='ts' if lang=='ts' else 'js'
    target=f'entry.{e}'
    def project(group,rows,scale=False):
        for v,(files,callee,alg,why) in zip(('p1','p2','n1','n2','u'),rows):
            call=f"{callee}('{alg}')"; files=dict(files); files[target]=files[target]+'\n'+call+';\n'
            if v=='p2':files[target]='// shifted 😀\r\n'+files[target].replace('\n','\r\n')
            if scale:
                # 65 disconnected modules total; preserve within-component dependency closure.
                for j in range(65-len(files)):files[f'pad-{j:03}.{e}']=f'export const pad{j}={j};\n'
            wanted={'family':{'sha512':'SHA-512','sha384':'SHA-384'}[alg],'origin':O,'operation':'digest'} if v[0]=='p' else None
            add(group,lang,'scale' if scale else 'project',v,files,target,call,wanted,why)
    a=f'a.{e}'; b=f'b.{e}'; c=f'c.{e}'
    good="export {createHash as make} from 'node:crypto';"
    wrong="export {createHash as make} from 'foreign-crypto';"
    local="export const make=(x)=>x;"
    entry=f"import {{make as run}} from './{a}';"
    project('13-named-export',[
        ({a:good,target:entry},'run','sha512','named reexport'),
        ({a:"import {createHash as make} from 'crypto';export {make};",target:entry},'run','sha384','local imported binding exported'),
        ({a:wrong,target:entry},'run','sha512','foreign reexport'),
        ({a:local,b:good,target:entry+f"\nimport {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','wrong sibling graph route'),
        ({target:entry},'run','sha512','missing provider')])
    project('14-barrels',[
        ({a:good,b:f"export {{make as relay}} from './{a}';",target:f"import {{relay as run}} from './{b}';"},'run','sha512','explicit double reexport'),
        ({a:good,b:f"export * from './{a}';",target:f"import {{make as run}} from './{b}';"},'run','sha384','single unambiguous star'),
        ({a:wrong,b:f"export * from './{a}';",target:f"import {{make as run}} from './{b}';"},'run','sha512','star foreign'),
        ({a:local,b:good,target:f"import {{make as run}} from './{a}';import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','not selected barrel'),
        ({a:good,c:local,b:f"export * from './{a}';export * from './{c}';",target:f"import {{make as run}} from './{b}';"},'run','sha512','ambiguous stars')])
    project('15-default',[
        ({a:"export {createHash as default} from 'node:crypto';",target:f"import run from './{a}';"},'run','sha512','default callable reexport'),
        ({a:"import {createHash as f} from 'node:crypto';export default f;",target:f"import run from './{a}';"},'run','sha384','local default reference'),
        ({a:"export const make=(x)=>x;export default make;",target:f"import run from './{a}';"},'run','sha512','local default mock'),
        ({a:"export default (x)=>x;",b:good,target:f"import run from './{a}';import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','wrong default route'),
        ({a:"import {createHash as f} from 'node:crypto';export default flag?f:opaque;",target:f"import run from './{a}';"},'run','sha512','conditional default callable')])
    project('16-namespace-export',[
        ({a:good,target:f"import * as lib from './{a}';"},'lib.make','sha512','local module namespace own export'),
        ({a:"export {createHash as make} from 'crypto';",target:f"import * as lib from './{a}';const {{make:run}}=lib;"},'run','sha384','namespace destructured export'),
        ({a:wrong,target:f"import * as lib from './{a}';"},'lib.make','sha512','wrong namespace export'),
        ({a:local,b:good,target:f"import * as lib from './{a}';import {{make as sibling}} from './{b}';sibling('sha384');"},'lib.make','sha512','sibling namespace does not bind'),
        ({a:good,target:f"import * as lib from './{a}';const run=lib[opaqueKey];"},'run','sha512','ambiguous namespace lookup')])
    # cjs + cts is separate from ordinary ESM; consumer extension appropriate.
    ce='cts' if lang=='ts' else 'cjs'; provider=f'c-module.{ce}'
    target=f'entry.{ce}'
    require=f"const {{make:run}}=require('./{provider}');"
    project('17-commonjs',[
        ({provider:"exports.make=require('node:crypto').createHash;",target:require},'run','sha512','CJS exports alias'),
        ({provider:"const x=require('crypto');module.exports={make:x.createHash};",target:require},'run','sha384','closed literal exports'),
        ({provider:"exports.make=require('foreign-crypto').createHash;",target:require},'run','sha512','foreign require'),
        ({provider:"module.exports={make:x=>x};",target:require+"\nrequire('node:crypto').createHash('sha384');"},'run','sha512','wrong CJS route with sibling'),
        ({provider:"exports.make=flag?require('node:crypto').createHash:mock;",target:require},'run','sha512','conditional CJS export')])
    target=f'entry.{e}'
    project('18-nested-index',[
        ({f'lib/index.{e}':good,target:"import {make as run} from './lib';"},'run','sha512','unique directory index ESM'),
        ({f'lib/index.{e}':good,target:f"import {{make as run}} from './lib/index.{e}';"},'run','sha384','explicit directory-index file'),
        ({f'lib/index.{e}':wrong,target:"import {make as run} from './lib';"},'run','sha512','foreign index'),
        ({f'lib/index.{e}':local,b:good,target:f"import {{make as run}} from './lib';import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','wrong directory with valid unrelated module'),
        ({target:"import {make as run} from './lib';"},'run','sha512','absent directory')])
    project('19-provider-factory',[
        ({a:"import {createHash} from 'node:crypto';export function factory(){return createHash;}",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','proven cross-file factory returns callable'),
        ({a:"import {createHash} from 'node:crypto';export const factory=()=>createHash;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha384','cross-file arrow factory'),
        ({a:"import {createHash} from 'foreign-crypto';export const factory=()=>createHash;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','wrong factory origin'),
        ({a:"export const factory=()=>mock;",b:good,target:f"import {{factory}} from './{a}';const run=factory();import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','unrelated trusted provider'),
        ({a:"import {createHash} from 'node:crypto';export const factory=()=>flag?createHash:mock;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','conditional factory return')])
    project('20-cyclic-dep',[
        ({a:good,b:f"export * from './{a}';import './{c}';",c:f"import './{b}';export const inert=0;",target:f"import {{make as run}} from './{b}';"},'run','sha512','irrelevant side-effect cycle, direct export intact'),
        ({a:good,b:f"export {{make}} from './{a}';import './{c}';",c:f"import './{b}';",target:f"import {{make as run}} from './{b}';"},'run','sha384','explicit reexport with unrelated cycle'),
        ({a:wrong,b:f"export * from './{a}';import './{c}';",c:f"import './{b}';",target:f"import {{make as run}} from './{b}';"},'run','sha512','foreign cycle-shaped route'),
        ({a:local,b:good,c:f"export {{make}} from './{b}';import './{a}';",target:f"import {{make as run}} from './{a}';import {{make as sibling}} from './{c}';sibling('sha384');"},'run','sha512','unselected correct export'),
        ({a:f"export {{make}} from './{b}';",b:f"export {{make}} from './{a}';",target:entry},'run','sha512','cyclic undecidable export')])
    project('21-scale-export',[
        ({a:good,target:entry},'run','sha512','above ordinary cap disconnected graph exact provider'),
        ({a:"import {createHash as make} from 'crypto';export {make};",target:entry},'run','sha384','above cap alternate export form'),
        ({a:wrong,target:entry},'run','sha512','wrong owner above cap'),
        ({a:local,b:good,target:entry+f"\nimport {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','wrong selected component'),
        ({target:entry},'run','sha512','missing provider above cap')],True)
    project('22-scale-barrel',[
        ({a:good,b:f"export {{make}} from './{a}';",target:f"import {{make as run}} from './{b}';"},'run','sha512','closed path above cap'),
        ({a:good,b:f"export * from './{a}';",target:f"import {{make as run}} from './{b}';"},'run','sha384','closed star path above cap'),
        ({a:wrong,b:f"export {{make}} from './{a}';",target:f"import {{make as run}} from './{b}';"},'run','sha512','foreign reexport above cap'),
        ({a:local,b:good,c:f"export {{make}} from './{a}';",target:f"import {{make as run}} from './{c}';import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','unrelated correct route above cap'),
        ({a:good,b:local,c:f"export * from './{a}';export * from './{b}';",target:f"import {{make as run}} from './{c}';"},'run','sha512','ambiguous stars above cap')],True)
    project('23-scale-relative',[
        ({f'one/{a}':good,target:f"import {{make as run}} from './one/{a}';"},'run','sha512','nested explicit relative origin'),
        ({f'one/{a}':good,f'two/{a}':local,target:f"import {{make as run}} from './one/{a}';"},'run','sha384','same basename decoy'),
        ({f'one/{a}':wrong,target:f"import {{make as run}} from './one/{a}';"},'run','sha512','same method foreign nested origin'),
        ({f'one/{a}':local,f'two/{a}':good,target:f"import {{make as run}} from './one/{a}';import {{make as sibling}} from './two/{a}';sibling('sha384');"},'run','sha512','other directory positive does not bleed'),
        ({f'two/{a}':good,target:f"import {{make as run}} from './one/{a}';"},'run','sha512','missing exact path with same-basename decoy')],True)
    project('24-scale-factory',[
        ({a:"import {createHash} from 'node:crypto';export function factory(){return createHash;}",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','closed factory above cap'),
        ({a:"import {createHash} from 'node:crypto';export const factory=()=>createHash;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha384','arrow factory above cap'),
        ({a:"import {createHash} from 'foreign-crypto';export const factory=()=>createHash;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','foreign factory above cap'),
        ({a:"export const factory=()=>mock;",b:good,target:f"import {{factory}} from './{a}';const run=factory();import {{make as sibling}} from './{b}';sibling('sha384');"},'run','sha512','unrelated provider above cap'),
        ({a:"import {createHash} from 'node:crypto';export const factory=()=>flag?createHash:mock;",target:f"import {{factory}} from './{a}';const run=factory();"},'run','sha512','conditional factory above cap')],True)
    # Optional source-only operations. Two disjoint styles using explicit module binding,
    # one wrong owner, one shadowed or wrong caller, and one dynamic/receiver uncertainty.
    target=f'optional.{e}'
    def source_group(group,provider,method,args1,args2,exp1,exp2,unc_args=None,unc_exp=None, receiver=None):
        # The selector is the import alias in direct call, own method in namespace call.
        name=method if not receiver else receiver
        spec=lambda family,operation,role:dict(provider=provider if provider!='node:crypto-web' else 'webcrypto',family=family,operation=operation,role=role,evidenceTier='source-only')
        provider_name='node:crypto' if provider=='node:crypto-web' else provider
        for variant in ('p1','p2','n1','n2','u'):
            args=args1 if variant!='p2' else args2
            if receiver:
                # WebCrypto receiver-sensitive method, direct and namespace aliases.
                if variant=='p1':pre=f"import {{webcrypto as wc}} from 'node:crypto';const sut=wc.subtle;";callee='sut.'+method;sel=method
                elif variant=='p2':pre="import * as n from 'crypto';const sut=n.webcrypto.subtle;";callee='sut.'+method;sel=method
                elif variant=='n1':pre="import {webcrypto as wc} from 'foreign-crypto';const sut=wc.subtle;";callee='sut.'+method;sel=method
                elif variant=='n2':pre=f"import {{webcrypto as wc}} from 'node:crypto';const sut=wc.subtle;const fake={{'{method}':(...xs)=>xs}};sut.{method}({args2});";callee='fake.'+method;sel=method
                else:pre=f"import {{webcrypto as wc}} from 'node:crypto';const sut=wc.subtle.{method};";callee='sut';sel='sut'
            else:
                if variant=='p1':pre=f"import {{{method} as sut}} from '{provider_name}';";callee='sut';sel='sut'
                elif variant=='p2':pre=f"import * as suite from '{provider_name}';";callee='suite.'+method;sel=method
                elif variant=='n1':pre=f"import {{{method} as sut}} from 'foreign-crypto';";callee='sut';sel='sut'
                elif variant=='n2':pre=f"import {{{method} as real}} from '{provider_name}';const sut=(...xs)=>xs;real({args2});";callee='sut';sel='sut'
                else:pre=f"import {{{method} as real}} from '{provider_name}';const sut=flag?real:opaque;";callee='sut';sel='sut'
            if variant=='u' and unc_args is not None:
                # Known owner, dynamic algorithm or options: require generic operation, not invented family.
                pre=f"import {{{method} as sut}} from '{provider_name}';" if not receiver else "import {webcrypto as wc} from 'node:crypto';const sut=wc.subtle;"
                callee='sut' if not receiver else 'sut.'+method;sel='sut' if not receiver else method;args=unc_args
            call=f'{callee}({args})'
            pre=('const marker'+(': string' if lang=='ts' else '')+"='😀';\n"+pre) if variant=='p2' else pre
            src=pre+'\n'+call+';\n'
            want=spec(*(exp1 if variant=='p1' else exp2)) if variant[0]=='p' else (spec(*unc_exp) if variant=='u' and unc_exp else None)
            why={'p1':'explicit lexical import, exact supported call','p2':'namespace/receiver transfer with code-point prefix','n1':'foreign owner twin','n2':'wrong caller despite admitted lexical import','u':'unknown selector or invalid receiver/ambiguous callable'}[variant]
            add(group,lang,'source',variant,{target:src},target,call,want,why,sel,uncertain_kind='generic' if variant=='u' and unc_exp else None)
    source_group('25-node-digest','node:crypto','createHash',"'sha512'","'sha384'",('SHA-512','digest','digest-configuration'),('SHA-384','digest','digest-configuration'),"algorithm",('Digest API','digest','digest-configuration'))
    source_group('26-node-mac','node:crypto','createHmac',"'sha256',key","'sha512',key",('HMAC-SHA256','mac','mac-configuration'),('HMAC-SHA512','mac','mac-configuration'),"algorithm,key",('HMAC','mac','mac-configuration'))
    source_group('27-rsa-encrypt','node:crypto','publicEncrypt','key,data','otherKey,payload',('RSA','encryption','encryption'),('RSA','encryption','encryption'))
    source_group('28-node-keygen','node:crypto','generateKeyPairSync',"'rsa',{modulusLength:2048}","'ed25519'",('RSA','key-generation','key-generation'),('Ed25519','key-generation','key-generation'),"algorithm",('Key API','key-generation','key-generation'))
    source_group('29-node-kdf','node:crypto','pbkdf2Sync',"pw,salt,12,16,'sha256'","otherPw,salt,18,32,'sha512'",('PBKDF2','kdf','key-derivation'),('PBKDF2','kdf','key-derivation'))
    source_group('30-node-random','node:crypto','randomInt','10','1,20',('CSPRNG','randomness','generation'),('CSPRNG','randomness','generation'))
    source_group('31-node-sign','node:crypto','sign',"'sha256',message,key","null,payload,privateKey",('Signature API','signing','signing'),('Signature API','signing','signing'))
    source_group('32-node-cipher','node:crypto','createCipheriv',"'aes-128-gcm',key,iv","'aes-256-cbc',key,iv",('AES-GCM','encryption','cipher-configuration'),('AES-CBC','encryption','cipher-configuration'),"algorithm,key,iv",('Cipher API','encryption','cipher-configuration'))
    source_group('33-web-digest','node:crypto-web','digest',"'SHA-256',data","'SHA-512',data",('SHA-256','digest','digest'),('SHA-512','digest','digest'),"algorithm,data",('Digest API','digest','digest'),receiver='subtle')
    source_group('34-web-sign','node:crypto-web','sign',"{name:'RSA-PSS',saltLength:32},key,data","'Ed25519',key,data",('RSA-PSS','signing','signing'),('Ed25519','signing','signing'),"options,key,data",('Signature API','signing','signing'),receiver='subtle')
    source_group('35-web-derive','node:crypto-web','deriveBits',"{name:'ECDH',public:pub},key,256","{name:'X25519',public:pub},key,256",('ECDH','kdf','key-derivation'),('X25519','kdf','key-derivation'),"options,key,256",('KDF API','kdf','key-derivation'),receiver='subtle')
    source_group('36-web-keyimport','node:crypto-web','importKey',"'raw',data,{name:'AES-GCM'},false,['encrypt']","'raw',data,{name:'HMAC',hash:'SHA-256'},false,['verify']",('AES-GCM','key-import','key-import'),('HMAC-SHA256','key-import','key-import'),"'raw',data,options,false,['encrypt']",('Key API','key-import','key-import'),receiver='subtle')
    source_group('37-web-encrypt','node:crypto-web','encrypt',"{name:'AES-GCM',iv},key,data","'RSA-OAEP',key,data",('AES-GCM','encryption','encryption'),('RSA-OAEP','encryption','encryption'),"options,key,data",('Cipher API','encryption','encryption'),receiver='subtle')
    source_group('38-jws-sign','jws','sign',"{header:{alg:'HS256'},payload,secret}","{header:{alg:'RS256'},payload,privateKey}",('HMAC-SHA256','signing','signing'),('RSA','signing','signing'),"{header:{alg:algorithm},payload,key}",('Signature API','signing','signing'))
    source_group('39-jose-verify','jose','jwtVerify','token,key','otherToken,otherKey,{algorithms:["ES256"]}',('Signature API','verification','verification'),('Signature API','verification','verification'))
    source_group('40-jose-import','jose','importSPKI',"pem,'RS256'","otherPem,'ES256'",('Key API','key-import','key-import'),('Key API','key-import','key-import'))
assert len(cases)==400,len(cases)
assert len({c['id'] for c in cases})==400
# No same fixture byte identity even across positive or negative groups.
# Source aliases can structurally coincide but all case sources are independent contexts.
path=OUT/'challenge.json'
path.write_text(json.dumps(dict(seed='p7-independent-20261229A',cases=cases),ensure_ascii=False,separators=(',',':'))+'\n')
print('cases',len(cases),'sha256',hashlib.sha256(path.read_bytes()).hexdigest())

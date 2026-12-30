// Post-implementation adversarial controls, all source strings inert. This
// suite is not the independently sealed first-look challenge. Tests exercise
// actual library analyzers and the existing ConfigProof CLI/report contract.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname),select=process.argv[3]?new Set(process.argv[3].split(',')):null;
const lib=f=>import(pathToFileURL(join(root,'src/lib',f)));
const {analyzeJoseDeclarations:jose}=await lib('advanced-jose.mjs');
const {analyzeJavaScriptFrameworks:framework}=await lib('js-framework-inventory.mjs');
const {scanConfigurationProof:config}=await lib('configproof-analyzer.mjs');
const {collectAuthorityFacts,restrictAuthorityReport}=await lib('recovery-authority.mjs');
const {detailFamilyOk}=await lib('advanced-classical.ts');
const require=createRequire(join(root,'package.json'));const Ajv=require('ajv');
const ajv=new Ajv({allErrors:true});const cfgSchema=ajv.compile(JSON.parse(readFileSync(join(root,'schemas/configproof-v1.schema.json'))));
const fwsSchema=ajv.compile(JSON.parse(readFileSync(join(root,'schemas/js-framework-inventory-v2.schema.json'))));
const rows=[];const specs=[];
const add=(id,lane,source,expected,opts={})=>specs.push({id,lane,source,expected,opts});
const jpre="import {SignJWT} from 'jose';const builder=new SignJWT(payload);const opts={alg:'HS256'};\n";
const direct="import {SignJWT} from 'jose';new SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k)";
add('J01-contiguous-setter','jose',jpre+"builder.setProtectedHeader(opts);builder.sign(key)",[['jwt-signing','explicit',['HS256']]]);
add('J02-header-escape','jose',jpre+"builder.setProtectedHeader(opts);opaque(opts);builder.sign(key)",[]);
add('J03-conditional-setter','jose',jpre+"if(flag)builder.setProtectedHeader(opts);builder.sign(key)",[]);
add('J04-repeated-builder','jose',jpre+"builder.setProtectedHeader(opts);builder.sign(key);builder.sign(key)",[]);
add('J05-callback-capture','jose',jpre+"builder.setProtectedHeader(opts);consume(()=>builder.sign(key))",[]);
add('J06-closed-snapshot','jose',"import {CompactSign} from 'jose';const b=new CompactSign(p).setProtectedHeader({alg:'PS384'});b.sign(k)",[['jws-signing','explicit',['PS384']]]);
add('J07-export-options','jose',"import {SignJWT} from 'jose';export const opts={alg:'HS256'};new SignJWT(p).setProtectedHeader(opts).sign(k)",[['jwt-signing','unknown',[]]]);
add('J08-option-mutation','jose',"import {SignJWT} from 'jose';const opts={alg:'HS256'};Object.assign(opts,replacement);new SignJWT(p).setProtectedHeader(opts).sign(k)",[['jwt-signing','unknown',[]]]);
add('J09-prototype-escape','jose',"import {SignJWT} from 'jose';const alias=SignJWT;Reflect.set(alias.prototype,'sign',foreign);new SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k)",[]);
add('J10-unknown-namespace','jose',"import * as pkg from 'jose';pkg.unsupported();new pkg.SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k)",[]);
add('J11-independent-sibling','jose',"import * as pkg from 'jose';import {jwtVerify as check} from 'jose';pkg.unsupported();new pkg.SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k);check(t,k,{algorithms:['ES384']})",[['jwt-verification','explicit',['ES384']]]);
add('J12-indirect-eval','jose',"const bad=eval;bad(input);"+direct,[]);
add('J13-dead-eval','jose',"false&&eval(input);"+direct,[['jwt-signing','explicit',['RS256']]]);
add('J14-typed-js','jose',"const invalid: string='x';"+direct,[],{path:'x.js',partial:true});
add('J15-typed-ts','jose',"const valid: string='x';"+direct,[['jwt-signing','explicit',['RS256']]],{path:'x.ts'});
add('J16-alias-before-initializer','jose',"import {jwtVerify} from 'jose';alias(t,k);const alias=jwtVerify;",[]);
add('J17-nested-class-shadow','jose',"import {SignJWT} from 'jose';function f(SignJWT){new SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k)}",[]);
add('J18-mutable-alias','jose',"import {jwtVerify as check} from 'jose';const alias=check;opaque(alias);alias(t,k);",[]);
add('J19-bounded-depth','jose',"import {jwtVerify} from 'jose';"+'('.repeat(150)+"jwtVerify(t,k)"+')'.repeat(150),[],{partial:true});
add('J20-computed-global-eval','jose',"const e=globalThis['eval'];e(input);"+direct,[]);
add('J21-mock-member-alias','jose',"const mock=jest.mock;mock('jose');"+direct,[]);
add('J22-mock-object-alias','jose',"const j=jest;j.mock('jose');"+direct,[]);
add('J23-local-mock-shadow','jose',"const jest=local;const m=jest.mock;m('jose');"+direct,[['jwt-signing','explicit',['RS256']]]);
add('J24-unrelated-mock','jose',"vi['mock']('unrelated-provider');"+direct,[['jwt-signing','explicit',['RS256']]]);
add('J25-exported-class-alias','jose',"import {SignJWT} from 'jose';export const exported=SignJWT;new exported(p).setProtectedHeader({alg:'RS256'}).sign(k)",[]);
add('J26-unexported-class-alias','jose',"import {SignJWT} from 'jose';const local=SignJWT;new local(p).setProtectedHeader({alg:'RS256'}).sign(k)",[['jwt-signing','explicit',['RS256']]]);
add('J27-exported-origin-sibling','jose',"import {SignJWT,jwtVerify} from 'jose';export const exported=SignJWT;new SignJWT(p).setProtectedHeader({alg:'RS256'}).sign(k);jwtVerify(t,k,{algorithms:['ES384']})",[['jwt-verification','explicit',['ES384']]]);
const E="import express from 'express';const app=express();\n",H="import {createHash} from 'node:crypto';\n";
const roles=['express:app-declaration','express:route-declaration','express:route-provider-reference'];
const route="app.get('/inert',()=>createHash('sha512'));";
add('F01-alias-closed','framework',E+H+"const appAlias=app; const hashAlias=createHash; appAlias.get('/inert',()=>hashAlias('sha512'));",roles);
add('F02-app-prototype-write','framework',E+H+"const appAlias=app; Object.assign(appAlias.__proto__,replacement);"+route,['express:app-declaration']);
add('F03-import-prototype-escape','framework',E+H+"Object.assign(createHash.prototype,replacement);"+route,roles.slice(0,2));
add('F04-indirect-global-eval','framework',E+H+"const run=globalThis.eval;run(input);"+route,[],{partial:true});
add('F05-mock-crypto','framework',E+H+"jest.mock('node:crypto');"+route,['framework:test-replacement'],{partial:true});
add('F06-dead-branch','framework',E+H+"app.get('/inert',()=> {if(false)createHash('sha512');})",roles.slice(0,2));
add('F07-nested-callback','framework',E+H+"app.get('/inert',()=> {return ()=>createHash('sha512');})",roles.slice(0,2));
add('F08-false-method-alias','framework',E+"import {foreign} from 'node:crypto';const hash=foreign.createHash;app.get('/inert',()=>hash('sha512'));",roles.slice(0,2));
add('F09-valid-listen','framework',E+H+route+'app.listen(8080);',roles);
add('F10-unknown-namespace-member','framework',E+"import * as crypto from 'node:crypto';crypto.unsupported();app.get('/inert',()=>crypto.createHash('sha512'));",roles.slice(0,2));
add('F11-receiver-unknown-call','framework',E+H+"app.untrustedMethod();"+route,['express:app-declaration']);
add('F12-typed-js','framework',E+H+"const invalid: string='x';"+route,[],{path:'x.js',partial:true});
add('F13-typed-ts','framework',E+H+"const valid: string='x';"+route,roles,{path:'x.ts'});
add('F14-computed-global-eval','framework',E+H+"const run=globalThis['eval'];run(input);"+route,[],{partial:true});
add('F15-mock-member-alias','framework',E+H+"const mock=jest.mock;mock('node:crypto');"+route,[],{partial:true});
add('F16-mock-object-alias','framework',E+H+"const j=vi;j.mock('node:crypto');"+route,[],{partial:true});
add('F17-local-mock-shadow','framework',E+H+"const jest=local;const mock=jest.mock;mock('node:crypto');"+route,roles);
add('F18-dead-while','framework',E+H+"app.get('/inert',()=>{while(false){createHash('sha512')}});",roles.slice(0,2));
add('F19-dead-for','framework',E+H+"app.get('/inert',()=>{for(;false;){createHash('sha512')}});",roles.slice(0,2));
add('F20-unrelated-mock','framework',E+H+"vi['mock']('unrelated-provider');"+route,roles);
const verify="import {jwtVerify,compactVerify} from 'jose';";
add('C01-jwt-field','config',verify+"jwtVerify(t,k,{issuer:'iss',algorithms:['RS256']});",['algorithms','issuer']);
add('C02-compact-unsupported-claim','config',verify+"compactVerify(t,k,{issuer:'iss',algorithms:['RS256']});",['algorithms']);
add('C03-sign-verify-only-field','config',"import jwt from 'jsonwebtoken';jwt.sign(p,k,{algorithm:'HS256',ignoreExpiration:true});",['algorithm']);
add('C04-verify-sign-only-field','config',"import jwt from 'jsonwebtoken';jwt.verify(t,k,{algorithms:['HS512'],expiresIn:120});",['algorithms']);
add('C05-typed-js-policy','config',"import jwt from 'jsonwebtoken';const invalid: string='x';jwt.verify(t,k,{algorithms:['RS256']})",[],{language:'javascript',partial:true,cli:true});
add('C06-typed-ts-policy','config',"import jwt from 'jsonwebtoken';const valid: string='x';jwt.verify(t,k,{algorithms:['RS256']})",['algorithms'],{language:'typescript',cli:true});
const KP="import * as c from 'node:crypto';",KC="c.pbkdf2Sync(password,salt,rounds,32,'sha256');";
add('C07-numeric-const','config',KP+'const rounds=17321;'+KC,[['rounds','explicit']],{numeric:true});
add('C08-numeric-shadow','config',KP+'const rounds=17321;function scoped(rounds){'+KC+'}',[['rounds','uncertain']],{numeric:true});
add('C09-numeric-reassignment','config',KP+'let rounds=17321;rounds=opaque;'+KC,[['rounds','uncertain']],{numeric:true});
add('C10-numeric-tdz','config',KP+KC+'const rounds=17321;',[['rounds','uncertain']],{numeric:true});
add('C11-numeric-alias','config',KP+'const original=17321;const rounds=original;'+KC,[['rounds','explicit']],{numeric:true});
add('C12-numeric-escape','config',KP+'const rounds=17321;unknown(rounds);'+KC,[['rounds','uncertain']],{numeric:true});
add('C13-numeric-dynamic-eval','config',KP+'const rounds=17321;const run=eval;run(input);'+KC,[['rounds','uncertain']],{numeric:true,allowMissing:true});
add('C14-numeric-export','config',KP+'export const rounds=17321;'+KC,[['rounds','uncertain']],{numeric:true});
add('C15-numeric-computed-eval','config',KP+'const rounds=17321;const run=globalThis["eval"];run(input);'+KC,[['rounds','uncertain']],{numeric:true,allowMissing:true});
add('C16-numeric-local-member','config',KP+'const local=foreign;local.eval(input);const rounds=17321;'+KC,[['rounds','explicit']],{numeric:true});
const auth="import {createHash as rootImport} from 'node:crypto';";
add('A01-alias-binding','authority',auth+"const alias=rootImport;alias('sha512');",['public-lexical']);
add('A02-namespace-copy','authority',"import * as crypto from 'node:crypto';const alias=crypto.createHash;alias('sha512');",['public-lexical']);
add('A03-escaped-copy','authority',"import * as crypto from 'node:crypto';const alias=crypto.createHash;opaque(alias);alias('sha512');",[]);
add('A04-namespace-member-escape','authority',"import * as crypto from 'node:crypto';opaque(crypto.createHash);crypto.createHash('sha512');",[]);
add('A05-indirect-eval','authority',auth+"const run=eval;run(input);rootImport('sha512');",[]);
add('A06-root-definition','authority',auth+"const alias=rootImport;const finalAlias=alias;finalAlias('sha512');",['public-lexical']);
add('A07-receiver-transparent','authority',"import * as crypto from 'node:crypto';const h=crypto.createHash('sha512');(h).digest()",['public-lexical','public-const-receiver']);
add('A08-computed-global-eval','authority',auth+"const run=globalThis['eval'];run(input);rootImport('sha512');",[]);
add('A09-mock-member-alias','authority',auth+"const mock=jest.mock;mock('node:crypto');rootImport('sha512');",[]);
add('A10-mock-object-alias','authority',auth+"const j=vi;j.mock('node:crypto');rootImport('sha512');",[]);
add('A11-local-mock-shadow','authority',auth+"const jest=local;const mock=jest.mock;mock('node:crypto');rootImport('sha512');",['public-lexical']);
const home=mkdtempSync(join(tmpdir(),'qs-p7-library-skeptic-'));
try{
 for(const s of specs){
  if(select&&!select.has(s.id))continue;let result=[],status='fail',reason=null,extra={};
  try{
   if(s.lane==='jose'){
    const r=jose([{ordinal:1,path:s.opts.path??'x.ts',source:s.source}]);const f=r.rows[0];result=f.facts.map(x=>[x.detail.role,x.detail.algorithmState,x.detail.algorithms]);extra.contract=f.facts.every(x=>detailFamilyOk(x.family,x.operation,x.detail)&&x.provider==='node-jose');extra.partial=!s.opts.partial||f.status==='partial';
   }else if(s.lane==='framework'){
    const r=framework({version:2,files:[{path:s.opts.path??'x.ts',source:s.source}]});result=r.facts.map(x=>x.role);extra.contract=fwsSchema(r)&&r.deploymentEvidence==='not-collected'&&r.facts.every(x=>x.activation==='unknown');extra.partial=!s.opts.partial||r.status==='partial';
   }else if(s.lane==='config'){
    const lang=s.opts.language??'typescript',r=config(s.source,lang);const selector=x=>Array.from(s.source).slice(x.configStart,x.configEnd).join('');result=s.opts.numeric?r.facts.filter(x=>x.category==='iterations').map(x=>[selector(x),x.completeness]):r.facts.map(selector).sort();extra.partial=!s.opts.partial||r.status==='partial';extra.contract=true;
    if(s.opts.cli){const ext=lang==='javascript'?'js':'ts',file='inert.'+ext;writeFileSync(join(home,file),s.source);
     for(const restricted of [false,true]){const args=['scripts/recovery-inventory.mjs','--root',home,'--file',file,'--config-proof',...(restricted?['--redact']:[])];const p=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',timeout:30000,maxBuffer:2*1024*1024,env:{PATH:process.env.PATH??'',HOME:home,TMPDIR:home,TZ:'UTC',LANG:'C.UTF-8'}});let report;try{report=JSON.parse(p.stdout);}catch{} const key=restricted?'redacted':'local';extra[key]={exit:p.status,valid:!!report&&cfgSchema(report),privateLeak:restricted&&/\b(inert\.|invalid|valid|algorithms|sourceSha256)\b/.test(p.stdout??'')};extra.contract&&=extra[key].valid&&p.status===(s.opts.partial?2:0)&&!extra[key].privateLeak;if(!restricted)extra.contract&&=report.files.length===1&&report.files[0].facts.length===s.expected.length;}
    }
   }else{
    const r=await collectAuthorityFacts([{id:'inert',path:'x.ts',source:s.source,language:'typescript'}]);const restricted=restrictAuthorityReport(r);result=r.files[0].facts.filter(x=>x.proof.qualification!=='unresolved').map(x=>x.proof.qualification);extra.contract=r.authenticatedAuthority==='not-established'&&!JSON.stringify(restricted).includes('rootImport')&&!JSON.stringify(restricted).includes('lexicalBinding');if(s.id==='A06-root-definition')extra.contract&&=r.files[0].facts.filter(x=>x.proof.qualification!=='unresolved').every(x=>Array.from(s.source).slice(x.proof.definition.start,x.proof.definition.end).join('')===auth);extra.partial=true;
   }
   const expected=s.lane==='config'&&!s.opts.numeric?[...s.expected].sort():s.expected;
   if((JSON.stringify(result)===JSON.stringify(expected)||s.opts.allowMissing&&result.length===0)&&extra.contract&&extra.partial)status='pass';else reason='exact semantic count, schema, or closed status mismatch';
  }catch{reason='safe test exception';}
  rows.push({id:s.id,lane:s.lane,status,reason,expected:s.expected,observed:result,...extra,fixtureSha256:createHash('sha256').update(s.source).digest('hex')});
 }
}finally{rmSync(home,{recursive:true,force:true});}
console.log(JSON.stringify({rows,counts:{pass:rows.filter(r=>r.status==='pass').length,fail:rows.filter(r=>r.status==='fail').length}}));
process.exitCode=rows.some(x=>x.status==='fail')?1:0;

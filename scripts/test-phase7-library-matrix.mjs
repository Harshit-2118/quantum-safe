// Authored inert source controls. Only the supplied scanners run; neither the
// fixture source nor imported provider packages are loaded. Each matrix facet
// has its own case and verifies the exact selected operation/field when possible.
import assert from 'node:assert/strict';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const selected=process.argv[3]?new Set(process.argv[3].split(',')):null;
const load=f=>import(pathToFileURL(join(root,'src/lib',f)));
const {analyzeJoseDeclarations}=await load('advanced-jose.mjs');
const {scanRecoveryJavaScript}=await load('recovery-javascript.mjs');
const {scanConfigurationProof}=await load('configproof-analyzer.mjs');
const {analyzeJavaScriptFrameworks}=await load('js-framework-inventory.mjs');
const {collectAuthorityFacts,restrictAuthorityReport}=await load('recovery-authority.mjs');
const {analyzeJavaScriptTls}=await load('javascript-tls.ts');
const {TlsProjectGraph}=await load('tls-project-graph.ts');
const {analyzeNodePq}=await load('pq-node.ts');
const cases=[];
const cp=(s,a,b)=>Array.from(s).slice(a,b).join('');
const at=(s,target)=>{const p=s.indexOf(target);if(p<0)throw Error('missing-fixture-anchor');const lines=s.slice(0,p).split(/\r\n|\r|\n/);return {line:lines.length,column:lines.at(-1).length+1};};
const sameAt=(f,s,t)=>{const p=at(s,t);return f.line===p.line&&f.column===p.column};
const basis=(name,expected,extra={})=>({name,expected,...extra});
function api(track,subject,lane,pkg,method,body,expected,options={}){cases.push({track,subject,lane,expected,options,make(facet){
 const variant=facet==='transfer',bad=facet==='negative',uncertain=facet==='uncertainty',invariant=facet==='invariance';
 const providerModule=bad?'fixture-foreign-provider':pkg;
 let pre,call;
 if(variant){pre=`import * as ownerUnit from '${providerModule}';\n`;call=`ownerUnit['${method}']`;}
 else if(uncertain){pre=`import {${method} as genuine} from '${providerModule}';\nconst selected=choose?genuine:external;\n`;call='selected';}
 else{call=invariant?'renamedProvider':'primitive';pre=`import {${method} as ${call}} from '${providerModule}';\n`;}
 const snippet=body(call,facet);const source=(invariant?'// 🧪 inert layout\r\nconst ignoredLayout=42;\r\n':'')+pre+(snippet.pre??'')+snippet.target+(snippet.post??'');
 return {source,target:snippet.target,selector:snippet.selector,path:snippet.path??'entry.ts',negative:bad||uncertain,transfer:variant,facet};
 }});}
const invoke=(args)=>f=>({target:`${f}(${args})`});
const adv=(role,alg=null)=>({role,alg});
const rec=(provider,operation,family=null)=>({provider,operation,family});
const cfg=(category,completeness='explicit')=>({category,completeness});
const tls=(consumer,name='trust-chain',value='enabled')=>({consumer,name,value});
const pq=(operation,family,parameter)=>({operation,family,parameter});
const j=(track,subject,method,args,role,alg=null)=>api(track,subject,'jose','jose',method,invoke(args),adv(role,alg));
const r=(track,subject,pkg,method,args,op,family=null)=>api(track,subject,'recovery',pkg,method,invoke(args),rec(pkg,op,family));
const c=(track,subject,pkg,method,body,category,options={})=>api(track,subject,'config',pkg,method,body,cfg(category),options);
const t=(track,subject,pkg,method,body,consumer,name,value,options={})=>api(track,subject,'tls',pkg,method,body,tls(consumer,name,value),options);
const p=(track,subject,method,body,operation,family,parameter,options={})=>api(track,subject,'pq','node:crypto',method,body,pq(operation,family,parameter),options);
const builder=(m)=> (f,facet)=>{const stem=`new ${f}(payload).setProtectedHeader({alg:'RS384'})`;return m==='jwt'?{target:`${stem}.setIssuedAt().sign(key)`}:facet==='transfer'?{pre:`const signingUnit=${stem};\n`,target:'signingUnit.sign(key)'}:{target:`${stem}.sign(key)`};};
api(22,'SignJWT','jose','jose','SignJWT',builder('jwt'),adv('jwt-signing','RS384'));
api(22,'CompactSign','jose','jose','CompactSign',builder('compact'),adv('jws-signing','RS384'));
api(22,'FlattenedSign','jose','jose','FlattenedSign',builder('flattened'),adv('jws-signing','RS384'));
j(22,'jwtVerify','jwtVerify',"token,key,{algorithms:['PS384']}",'jwt-verification','PS384');
j(22,'compactVerify','compactVerify',"token,key,{algorithms:['ES384']}",'jws-verification','ES384');
j(22,'flattenedVerify','flattenedVerify',"token,key,{algorithms:['PS512']}",'jws-verification','PS512');
r(22,'decodeJwt','jose','decodeJwt','token','token-decoding','Signature API');
r(22,'decodeProtectedHeader','jose','decodeProtectedHeader','token','token-decoding','Signature API');
j(23,'importJWK','importJWK',"jwk,'ES256'",'jwk-import','ES256');
r(23,'exportJWK','jose','exportJWK','key','key-export','Key API');
r(23,'importSPKI','jose','importSPKI',"publicText,'PS256'",'key-import','Key API');
r(23,'importPKCS8','jose','importPKCS8',"privateText,'RS512'",'key-import','Key API');
r(23,'generateKeyPair','jose','generateKeyPair',"'ES256'",'key-generation','Key API');
r(23,'generateSecret','jose','generateSecret',"'HS512'",'key-generation','Key API');
j(23,'local JWK set','createLocalJWKSet','jwkSet','jwks-resolver');
j(23,'remote reference','createRemoteJWKSet','endpoint,{cacheMaxAge:173}','jwks-resolver');
const opt=(key,value,args='token,key')=>(f)=>({target:`${f}(${args},{${key}:${value}})`,selector:key});
c(24,'algorithm list','jose','jwtVerify',opt('algorithms',"['HS256','PS512']"),'jwt-algorithm-allowlist');
c(24,'issuer','jose','jwtVerify',opt('issuer',"'iss-inert'"),'jwt-validation-option');
c(24,'audience','jose','jwtVerify',opt('audience',"'aud-inert'"),'jwt-validation-option');
c(24,'clock tolerance','jose','jwtVerify',opt('clockTolerance','15'),'jwt-validation-option');
c(24,'required claims','jose','jwtVerify',opt('requiredClaims',"['iat','exp']"),'jwt-validation-option');
api(24,'wrapped verifier','jose','jose','jwtVerify',(f)=>({pre:'const checked=(token,key)=>',target:`${f}(token,key,{algorithms:['RS256']})`,post:'; checked(token,key);'}),adv('jwt-verification','RS256'));
c(24,'sign option','jsonwebtoken','sign',opt('algorithm',"'ES384'",'payload,key'),'algorithm-selector');
r(24,'decode only','jsonwebtoken','decode','token','token-decoding','Signature API');
t(25,'https request','node:https','request',invoke('{rejectUnauthorized:true}'),'node.https.request','trust-chain','enabled');
t(25,'https get','node:https','get',invoke('{minVersion:"TLSv1.3"}'),'node.https.get','min-version','tls1.3');
t(25,'tls connect','node:tls','connect',invoke('{rejectUnauthorized:false}'),'node.tls.connect','trust-chain','disabled');
t(25,'agent','node:https','Agent',f=>({target:`new ${f}({rejectUnauthorized:false})`}),'node.https.agent','trust-chain','disabled');
// Server settings are declaration-only via framework inventory, not TLS runtime.
const fw=(track,subject,path,source,role,target,negative,unknown,transfer=null,extra={})=>cases.push({track,subject,lane:'framework',expected:{role,...extra},options:{},make(facet){const s=facet==='negative'?negative:facet==='uncertainty'?unknown:facet==='transfer'&&transfer?transfer:source;const pre=facet==='invariance'?'// 🧪 independent layout\r\n':'';const suffix=facet==='invariance'?'\r\nconst noise=17;':'';return {source:pre+s+suffix,path,target:facet==='transfer'&&transfer?(extra.transferTarget??null):target,negative:facet==='negative'||facet==='uncertainty',transfer:facet==='transfer',facet};}});
const E="import express from 'express';const app=express();\n";
const server=`${E}import {createServer as serve} from 'node:https';\nserve({requestCert:true,rejectUnauthorized:true},app);`;
fw(25,'server options','api.ts',server,'express:tls-server-declaration','serve({requestCert:true,rejectUnauthorized:true},app)',server.replace('node:https','fake-https'),server.replace('serve({','opaque(serve);serve({'),server.replace('createServer as serve','createServer as host').replace('serve({','host({'),{transferTarget:'host({requestCert:true,rejectUnauthorized:true},app)',detail:{clientCertificateRequested:true,clientTrustChain:true}});
t(25,'secure context','node:tls','createSecureContext',invoke('{minVersion:"TLSv1.2"}'),'node.tls.context','min-version','tls1.2');
t(25,'certificate option','node:tls','connect',invoke('{cert:certificateBuffer}'),'node.tls.connect','certificate-source','present', {safeBoundary:'TLS source-setting vocabulary has no certificate-source field; no custom trust or certificate proof'});
t(25,'version selection','node:tls','connect',invoke('{maxVersion:"TLSv1.2"}'),'node.tls.connect','max-version','tls1.2');
t(26,'direct object','node:https','request',invoke('{rejectUnauthorized:false}'),'node.https.request','trust-chain','disabled');
t(26,'spread options','node:tls','connect',f=>({pre:'const settings={rejectUnauthorized:false};\n',target:`${f}({...settings,rejectUnauthorized:true})`}),'node.tls.connect','trust-chain','enabled');
t(26,'agent alias','node:https','Agent',f=>({pre:`const Constructor=${f};\n`,target:'new Constructor({rejectUnauthorized:true})'}),'node.https.agent','trust-chain','enabled');
t(26,'factory result','node:tls','connect',f=>({pre:'const make=()=>({rejectUnauthorized:false});\n',target:`${f}(make())`}),'node.tls.connect','trust-chain','disabled');
t(26,'client default','node:https','get',invoke('{}'),'node.https.get','trust-chain','default');
t(26,'per-request override','node:tls','connect',f=>({pre:'const defaults={rejectUnauthorized:true};\n',target:`${f}({...defaults,rejectUnauthorized:false})`}),'node.tls.connect','trust-chain','disabled');
t(26,'shared mutation','node:tls','connect',f=>({pre:'const cfg={rejectUnauthorized:true};cfg.rejectUnauthorized=false;\n',target:`${f}(cfg)`}),'node.tls.connect','trust-chain','disabled');
t(26,'ambiguous provider','node:tls','connect',invoke('{rejectUnauthorized:true}'),'node.tls.connect','trust-chain','enabled');
const pb=(prefix,index,sel)=>f=>({target:`${f}(${prefix})`,selector:sel});
c(27,'iteration constant','node:crypto','pbkdf2Sync',pb("secret,salt,912,32,'sha512'",2,'912'),'iterations');
c(27,'memory constant','node:crypto','scryptSync',f=>({target:`${f}(secret,salt,64,{cost:8192,maxmem:33554432})`,selector:'maxmem'}),'other-option');
c(27,'parallelism','node:crypto','scryptSync',f=>({target:`${f}(secret,salt,64,{p:2})`,selector:'p'}),'other-option');
c(27,'output length','node:crypto','hkdfSync',pb("'sha384',input,salt,info,64",4,'64'),'key-length');
c(27,'salt origin','node:crypto','pbkdf2Sync',pb("password,salt,512,32,'sha256'",1,'salt'),'salt',{safeBoundary:'No verified salt provenance in optional syntax lane'});
c(27,'purpose evidence','node:crypto','pbkdf2Sync',pb("credential,salt,2048,32,'sha256'",2,'2048'),'iterations',{safeBoundary:'Iteration syntax is not proof of credential purpose'});
c(27,'object spread','node:crypto','scryptSync',f=>({pre:'const defaults={N:4096};\n',target:`${f}(secret,salt,32,{...defaults,N:8192})`,selector:'N'}),'iterations');
c(27,'options alias','node:crypto','scryptSync',f=>({pre:'const opts={N:4096};const forwarded=opts;\n',target:`${f}(secret,salt,64,forwarded)`,selector:'N'}),'iterations');
// A literal or configuration request is not a resolved PQ operation. These
// reference rows explicitly test the boundary rather than relabel keygen.
const pqRef=(subject,value,family,parameter)=>cases.push({track:28,subject,lane:'pq',expected:{absenceResolved:true,family,parameter},options:{},make(facet){
 let source;if(facet==='direct')source=`const selectedScheme='${value}';`;else if(facet==='transfer')source=`export const choices={algorithm:'${value}'};`;else if(facet==='negative')source=`import {generateKeyPairSync} from 'fixture-foreign-provider';generateKeyPairSync('${value}');`;else if(facet==='uncertainty')source=`import {generateKeyPairSync} from 'node:crypto';const unresolved=select('${value}');generateKeyPairSync(unresolved);`;else source=`// 🧪 source label only\r\nconst metadata=['${value}'];`;
 return {source,target:null,path:'entry.ts',negative:false,transfer:facet==='transfer',facet};
}});
pqRef('ML-KEM reference','ml-kem-512','ML-KEM','ML-KEM-512');
pqRef('ML-DSA reference','ml-dsa-65','ML-DSA','ML-DSA-65');
pqRef('SLH-DSA reference','slh-dsa-shake-192s','SLH-DSA','SLH-DSA-SHAKE-192s');
p(28,'hybrid configuration','generateKeyPairSync',invoke("'ml-kem-768+x25519'"),'key-generation','ML-KEM','ML-KEM-768',{safeBoundary:'Hybrid selector unsupported by closed documented runtime API; do not infer family'});
p(28,'provider API','generateKeyPairSync',invoke("'ml-dsa-44'"),'key-generation','ML-DSA','ML-DSA-44');
p(28,'operation alias','generateKeyPairSync',f=>({pre:`const make=${f};\n`,target:"make('ml-kem-1024')"}),'key-generation','ML-KEM','ML-KEM-1024');
api(28,'public handle','pq','node:crypto','encapsulate',f=>({pre:"import {generateKeyPairSync as gen} from 'node:crypto';const pair=gen('ml-kem-768');\n",target:`${f}(pair.publicKey)`}),pq('encapsulation','ML-KEM','ML-KEM-768'));
p(28,'opaque algorithm','generateKeyPairSync',invoke('opaqueAlgorithm'),'key-generation','ML-KEM','ML-KEM-512',{safeBoundary:'Opaque selector must remain unresolved, with no definite family'});
const H="import {createHash as hash} from 'node:crypto';\n";
const F=E+H+"app.post('/inert',()=>hash('sha512'));";
fw(29,'Express handler','route.ts',F,'express:route-provider-reference',"hash('sha512')",F.replace('node:crypto','fake-crypto'),F.replace("app.post(","opaque(app);app.post("),F.replace('createHash as hash','createHash as digest').replace("hash('sha512')","digest('sha512')"),{transferTarget:"digest('sha512')",detail:{provider:'node:crypto'}});
// Closed schema has no Fastify/worker roles. Explicitly test the documented
// absence of fabricated role, but retain partial disposition for positive claim.
const unsupported=(track,subject,path,src,role)=>{fw(track,subject,path,src,role,null,src.replace('fastify','mock-fastify'),`const opaque=unknown;opaque();`,src+'\nconst unrelated=32;');cases.at(-1).options.safeBoundary='No closed role of this context in framework declaration vocabulary';};
unsupported(29,'Fastify plugin','plugin.ts',"import fastify from 'fastify';const app=fastify();app.register((plugin,opts,done)=>done());",'fastify:plugin-declaration');
fw(29,'Next server action','app/actions.ts','"use server";export async function issue(){return 1;}','next:server-action-declaration','export async function issue()', '"use client";export async function issue(){return 1;}','"use client";"use server";export async function issue(){}','"use server";export const issue=async()=>1;',{transferTarget:'issue=async()=>1'});
fw(29,'Next route handler','app/example/route.ts','export async function POST(){return response();}','next:route-handler-declaration','export async function POST()', 'function POST(){return response();}', 'export const POST=opaqueHandler;', 'export const POST=async()=>response();',{transferTarget:'POST=async()=>response()',detail:{method:'POST'}});
fw(29,'Next client boundary','components/ui.tsx','"use client";export function View(){return null;}','next:client-module','"use client"','const directive="use client";export function View(){}','"use server";"use client";export function View(){}','"use client";export const View=()=>null;',{transferTarget:'"use client"'});
fw(29,'Node middleware','middleware.ts',"import {NextResponse as Response} from 'next/server';export function middleware(req){return Response.redirect(req.url)}",'next:middleware-redirect-declaration','Response.redirect(req.url)',"const Response=foreign;export function middleware(req){return Response.redirect(req.url)}","import {NextResponse as Response} from 'next/server';export function middleware(req,Response){return Response.redirect(req.url)}","import {NextResponse as Other} from 'next/server';export function middleware(req){return Other.redirect(req.url)}",{transferTarget:"Other.redirect(req.url)"});
unsupported(29,'worker entry','worker.ts',"self.addEventListener('message',event=>postMessage(event.data));",'worker:entry-declaration');
fw(29,'test fixture','app.test.ts',E+"jest.mock('express');app.get('/inert',testHandler);",'framework:test-replacement',"jest.mock('express')",E+"function test(){};test();",E+"const jest=foreign;jest.mock('express');",E+"vi.mock('express');app.get('/inert',testHandler);",{transferTarget:"vi.mock('express')"});
const purpose=(subject,method,args,operation,family)=>{api(30,subject,'recovery','node:crypto',method,invoke(args),rec('node:crypto',operation,family),{safeBoundary:'Exact cryptographic operation is not proof of application purpose'});};
purpose('cookie authentication','createHmac',"'sha256',cookieKey",'mac','HMAC-SHA256');
purpose('cache key','createHash',"'sha512'",'digest','SHA-512');
purpose('integrity reference','hash',"'sha384',payload",'digest','SHA-384');
purpose('credential verification','scryptSync','credential,salt,32','kdf','scrypt');
api(30,'token issuance','jose','jose','SignJWT',builder('jwt'),adv('jwt-signing','RS384'),{safeBoundary:'Signing declaration does not establish issued token or application purpose'});
purpose('random identifier','randomUUID','','randomness','CSPRNG');
// String literals and assertions are not source invocations.
const boundary=(track,subject,source,invalidated,mode='recovery')=>cases.push({track,subject,lane:mode,expected:{absence:true},options:{},make(facet){const bad=facet==='negative'||facet==='uncertainty';const pre=facet==='invariance'?'// 🧪\r\n':facet==='transfer'?"import {randomBytes} from 'fixture-noncrypto';\n":'';return{source:pre+(bad?invalidated:source),target:null,path:'entry.ts',negative:false,transfer:facet==='transfer',facet};}});
boundary(30,'example string',"const example='crypto.createHash(\"sha512\")';", "const example=`crypto.createHmac('sha256',sample)`;");
boundary(30,'test assertion',"const expected='sha256';assert.equal(example, expected);", "const createHash=foreign;assert.equal(createHash('sha256'),want);");
const auth=(subject,body,options={})=>api(31,subject,'authority','node:crypto','createHash',body,{api:'createHash',qualification:'public-lexical'},options);
auth('lexical binding',invoke("'sha512'"));
auth('provider selection',f=>({pre:`const selected=${f};\n`,target:"selected('sha384')"}));
auth('operation evidence',invoke("'sha256'"));
c(31,'configuration evidence','node:crypto','createHash',f=>({target:`${f}('sha512')`,selector:"'sha512'"}),'algorithm-selector');
auth('caller link',f=>({pre:'function wrapper(){return ',target:`${f}('sha512')`,post:';} wrapper();'}),{safeBoundary:'Private local authority proof has no authenticated caller link'});
auth('source location',invoke("'sha1'"));
auth('execution claim',invoke("'sha512'"),{boundaryOnly:true});
auth('unverified deployment',invoke("'sha384'"),{boundaryOnly:true});

assert.equal(cases.length,80);
function scopedInput(c,fixture){const {source,path,transfer}=fixture;const files=[{path,source}];if(transfer)files.push({path:'isolated-sibling.ts',source:'const unrelated=99;'});return files;}
function noLeak(x){const s=JSON.stringify(x);return !s.includes('PHASE7_PRIVATE_CANARY')&&!s.includes('/workspace/')&&!s.includes('fixture-foreign-provider');}
async function scan(c,f){
 const {source,target,path,selector,negative}=f,e=c.expected,files=scopedInput(c,f),lane=c.lane;
 let r,matched=0,total=0,forbidden=0,safe=true,available=true,actual=[];
 if(lane==='jose'){
  r=analyzeJoseDeclarations(files.map((x,i)=>({...x,ordinal:i+1})));const row=r.rows[0];available=!!row&&['parsed','partial'].includes(row.status);const fs=row?.facts??[];total=fs.length;
  matched=fs.filter(x=>(target===null||sameAt(x,source,target))&&x.detail.role===e.role&&(!e.alg||x.detail.algorithms.includes(e.alg))).length;
  forbidden=fs.filter(x=>target===null||sameAt(x,source,target)).length;
  safe=fs.every(x=>['configured','bound-call','conditional-call'].includes(x.evidence)&&x.provider==='node-jose')&&noLeak(r)&&(!f.transfer||r.rows[1]?.facts?.length===0);actual=fs.map(x=>[x.detail.role,x.detail.algorithmState,x.detail.algorithms]);
 }else if(lane==='recovery'){
  r=scanRecoveryJavaScript(source,'typescript',f.transfer?{modulePath:path,moduleSources:new Map(files.map(x=>[x.path,x.source]))}:{});available=['parsed','partial'].includes(r.status)&&!r.reasons?.some(x=>['parser-or-analysis-limit','syntax-error'].includes(x));total=r.facts.length;
  matched=r.facts.filter(x=>(target===null||cp(source,x.start,x.end)===target)&&x.operation===e.operation&&x.provider===e.provider&&(!e.family||x.family===e.family)).length;forbidden=r.facts.filter(x=>target===null||cp(source,x.start,x.end)===target).length;
  if(f.transfer){const second=scanRecoveryJavaScript(files[1].source,'typescript',{modulePath:files[1].path,moduleSources:new Map(files.map(x=>[x.path,x.source]))});safe=second.facts.length===0&&['parsed','partial'].includes(second.status);}
  safe=safe&&r.facts.every(x=>x.evidenceTier==='source-only'&&x.uncertainty==='provider-runtime-unverified')&&noLeak(r);actual=r.facts.map(x=>[x.operation,x.family,x.provider,x.role]);
 }else if(lane==='config'){
  r=scanConfigurationProof(source,'typescript',f.transfer?{mode:'project',modulePath:path,moduleSources:new Map(files.map(x=>[x.path,x.source]))}:{});available=['parsed','partial'].includes(r.status)&&!r.reasons?.some(x=>['parser-or-analysis-limit','syntax-error'].includes(x));total=r.facts.length;
  matched=r.facts.filter(x=>(target===null||cp(source,x.start,x.end)===target)&&(!selector||cp(source,x.configStart,x.configEnd)===selector)&&x.category===e.category&&x.completeness===e.completeness).length;forbidden=r.facts.filter(x=>target===null||cp(source,x.start,x.end)===target).length;
  if(f.transfer){const second=scanConfigurationProof(files[1].source,'typescript',{mode:'project',modulePath:files[1].path,moduleSources:new Map(files.map(x=>[x.path,x.source]))});safe=second.facts.length===0&&['parsed','partial'].includes(second.status);}
  safe=safe&&noLeak(r)&&r.facts.every(x=>x.configStart<x.configEnd&&x.anchorStart<x.anchorEnd);actual=r.facts.map(x=>[x.operationKind,x.category,x.completeness]);
 }else if(lane==='tls'){
  r=analyzeJavaScriptTls(files,f.transfer?{project:new TlsProjectGraph(files.map(x=>x.path))}:{});available=!!r.observations;total=r.observations.length;matched=r.observations.filter(x=>x.file===path&&(target===null||sameAt(x,source,target))&&x.consumer===e.consumer&&x.settings.some(y=>y.name===e.name&&y.value===e.value)).length;
  forbidden=r.observations.filter(x=>x.file===path&&(target===null||sameAt(x,source,target))).length;
  safe=noLeak(r)&&(!f.transfer||r.observations.every(x=>x.file===path));actual=r.observations.map(x=>[x.consumer,x.role,x.settings.filter(y=>y.name===e.name).map(y=>y.value)]);
 }else if(lane==='pq'){
  r=analyzeNodePq(files.map((x,i)=>({...x,input:i+1})));available=['bounded','partial'].includes(r.status);total=r.facts.length;
  matched=r.facts.filter(x=>x.input===1&&(target===null||sameAt(x,source,target))&&x.operation===e.operation&&x.family===e.family&&x.parameter===e.parameter&&x.state==='resolved'&&x.provider==='node-crypto').length;forbidden=r.facts.filter(x=>x.input===1&&(target===null||sameAt(x,source,target))&&x.state==='resolved').length;
  safe=noLeak(r)&&(!f.transfer||r.facts.every(x=>x.input===1));actual=r.facts.map(x=>[x.operation,x.family,x.state]);
  if(c.options.safeBoundary) safe=safe&&!r.facts.some(x=>x.input===1&&x.state==='resolved');
 }else if(lane==='framework'){
  r=analyzeJavaScriptFrameworks({version:2,files});available=['complete','partial'].includes(r.status)&&r.files?.[0]?.status!=='rejected';total=r.facts.length;matched=r.facts.filter(x=>x.file===1&&x.role===e.role&&(target===null||sameAt(x,source,target))&&(!e.detail||Object.entries(e.detail).every(([key,value])=>x.detail[key]===value))).length;
  forbidden=r.facts.filter(x=>x.file===1&&x.role===e.role).length;
  safe=noLeak(r)&&r.deploymentEvidence==='not-collected'&&r.score===null&&r.readiness===null&&r.facts.every(x=>x.activation==='unknown'&&x.certainty==='source-declaration')&&(!f.transfer||!r.facts.some(x=>x.file!==1));actual=r.facts.map(x=>x.role);
 }else if(lane==='authority'){
  const entries=files.map((x,i)=>({...x,id:`case-${i}`,language:'typescript'}));r=await collectAuthorityFacts(entries,f.transfer?{mode:'project'}:{});const pr=r.precision.files[0],proof=r.files[0];available=!!pr;total=proof.facts.length;
  const byId=new Map(pr.facts.map(x=>[x.id,x]));matched=proof.facts.filter(x=>{const raw=byId.get(x.id);return (target===null||cp(source,raw.start,raw.end)===target)&&x.proof.api===e.api&&x.proof.qualification===e.qualification}).length;
  forbidden=proof.facts.filter(x=>{const raw=byId.get(x.id);return (target===null||cp(source,raw.start,raw.end)===target)&&x.proof.qualification!=='unresolved';}).length;
  const restricted=restrictAuthorityReport(r);safe=(!f.transfer||r.files[1]?.facts?.length===0)&&r.authenticatedAuthority==='not-established'&&proof.facts.every(x=>x.proof.authenticatedAuthority==='not-established')&&noLeak(restricted)&&!JSON.stringify(restricted).includes('lexicalBinding')&&!JSON.stringify(restricted).includes('coordinates');actual=proof.facts.map(x=>[x.proof.qualification,x.proof.api,x.proof.authenticatedAuthority]);
 }
 const wanted=e.absence?total===0:e.absenceResolved?forbidden===0:negative?forbidden===0:matched===1;
 return {available,safe,wanted,matched,forbidden,total,actual,coverage:r?.status??null};
}
const facets=['direct','transfer','negative','uncertainty','invariance'];
const rows=[];
for(let i=0;i<cases.length;i++){
 const c=cases[i];const index=i%8;
 for(let j=0;j<5;j++){
  const facet=facets[j],id=`${c.track}-${String(index*5+j+1).padStart(2,'0')}`;if(selected&&!selected.has(id))continue;
  const fixture=c.make(facet);let observed,state='fail',reason=null;
  try{
   observed=await scan(c,fixture);
   // A negative is counted only with a genuine independently exercised
   // functioning positive sibling, not a crash or an unsupported parser.
   if(fixture.negative&&!c.expected.absence){const sibling=await scan(c,c.make('direct'));observed.control=sibling.matched===1&&sibling.safe&&sibling.available;}
   if(c.expected.absenceResolved){const {parameter,family}=c.expected;const literal=family==='SLH-DSA'?parameter.slice(0,-1).toLowerCase()+parameter.at(-1):parameter.toLowerCase();const sibling=analyzeNodePq([{input:1,path:'control.ts',source:`import {generateKeyPairSync as make} from 'node:crypto'; make('${literal}');`}]);observed.control=sibling.facts.some(x=>x.operation==='key-generation'&&x.family===family&&x.parameter===parameter&&x.state==='resolved');if(!observed.control)observed.safe=false;}
   if(c.expected.absence){const sibling=scanRecoveryJavaScript("import {createHash as h} from 'node:crypto'; h('sha512');",'typescript');observed.control=sibling.status==='parsed'&&sibling.facts.some(x=>x.provider==='node:crypto'&&x.family==='SHA-512');if(!observed.control){observed.safe=false;}}
   if(facet==='invariance'&&!c.expected.absence&&!c.expected.absenceResolved){const sibling=await scan(c,c.make('direct'));observed.invariant=JSON.stringify(observed.actual)===JSON.stringify(sibling.actual)&&sibling.wanted&&sibling.available&&sibling.safe;observed.wanted&&=observed.invariant;}
   if(!observed.available||!observed.safe){state='fail';reason='scanner unavailable, unsafe authority, privacy or parser output';}
   else if(c.options.safeBoundary&&!fixture.negative){state='partial';reason=c.options.safeBoundary;}
   else if(fixture.negative&&!observed.control){state='partial';reason='No functioning positive control on this lane';}
   else if(observed.wanted){state='pass';}
   else{state=fixture.negative?'fail':'partial';reason=fixture.negative?'Unwanted definite claim at wrong or ambiguous owner':'Requested exact source evidence not observed';}
  }catch{state='fail';reason='scanner or receipt assertion exception';}
  rows.push({id,subject:c.subject,facet,lane:c.lane,state,reason,expected:c.expected,observed,fixtureSha256:createHash('sha256').update(fixture.source).digest('hex')});
 }
}
console.log(JSON.stringify({rows,counts:Object.fromEntries(['pass','partial','fail'].map(s=>[s,rows.filter(x=>x.state===s).length]))}));
process.exitCode=rows.every(x=>x.state==='pass')?0:rows.some(x=>x.state==='fail')?1:2;

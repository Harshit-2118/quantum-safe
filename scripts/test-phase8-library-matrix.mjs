// Independent inert source controls. No fixture is evaluated, imported, or written as a program.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
const [rootArg='.',...selection]=process.argv.slice(2),root=resolve(rootArg);
const {registerAnalystTestRoot}=await import(pathToFileURL(resolve(root,'scripts/phase1-analyst-test-loader.mjs')));
registerAnalystTestRoot(root);
const imp=p=>import(pathToFileURL(resolve(root,'src/lib',p)));
const {analyzeJoseDeclarations:jose}=await imp('advanced-jose.mjs');
const {scanRecoveryJavaScript:recovery}=await imp('recovery-javascript.mjs');
const {scanConfigurationProof:config}=await imp('configproof-analyzer.mjs');
const {analyzeJavaScriptFrameworks:framework}=await imp('js-framework-inventory.mjs');
const {analyzeJavaScriptTls:tls}=await imp('javascript-tls.ts');
const {analyzeNodePq:pq}=await imp('pq-node.ts');
const rows=[],sel=new Set(selection);
const sources=new Set();
const sha=s=>createHash('sha256').update(s).digest('hex');
function test(id,mode,s,project,select,expected,limit=''){
 if(sel.size&&!sel.has(id))return;
 let observed,error;try{
  const r=project(s);if(r.status==='unavailable'||r.status==='failed')throw Error('scanner-unavailable');observed=select(r);
  if(JSON.stringify(r).includes('PRIVATE_RAW_CANARY'))throw Error('leak');
 }catch(e){error=e.name;}
 const state=error||!isDeepStrictEqual(observed,expected)?'fail':limit?'partial':'pass';
 const sourceSha256=sha(JSON.stringify(s));sources.add(sourceSha256);
 rows.push({id,state,mode,sourceSha256,expected,observed:observed??null,...(limit?{reason:limit}:{}),...(error?{error}:{})});
}
function group(track,subject,mode,project,select,variants){
 variants.forEach(([s,expected,limit],i)=>test(track+'-'+String((subject-1)*4+i+1).padStart(2,'0'),mode,s,project,select,expected,limit));
}
const R=s=>recovery(s,'javascript'),J=s=>jose([{ordinal:1,path:'entry.ts',source:s}]).rows[0],C=s=>config(s,'javascript'),F=([path,source])=>framework({version:2,files:[{path,source}]}),T=s=>tls([{path:'entry.ts',source:s}]),P=s=>pq([{path:'entry.ts',source:s,input:1}]);
const ops=(op,role=op)=>r=>r.facts.filter(f=>f.operation===op&&f.role===role).map(f=>f.provider+':'+f.family);
const jrole=role=>r=>r.facts.filter(f=>f.detail.role===role).map(f=>[f.operation,f.detail.algorithmState,f.detail.algorithms,f.evidence]);
const j="import {SignJWT as JWT} from 'jose';",jwt="import jwt from 'jsonwebtoken';",w="import jws from 'jws';",jv="import {jwtVerify as verify} from 'jose';";
group('15',1,'native',R,ops('signing'),[
 [w+"jws.sign({header:{alg:'HS384'},payload:p,secret:k})",['jws:HMAC-SHA384']],
 ["import jws from 'foreign';jws.sign({header:{alg:'HS384'},payload:p,secret:k})",[]],
 [jwt+"jwt.sign(p,k,{algorithm:'HS512'})",['jsonwebtoken:HMAC-SHA512']],
 [w+"jws.sign({header:{alg:a},payload:p,secret:k})",['jws:Signature API']]
]);
group('15',2,'native',J,jrole('jwt-verification'),[
 [jv+"verify(t,k,{algorithms:['RS256']})",[['verification','explicit',['RS256'],'bound-call']]],
 ["import {jwtVerify as verify} from 'other';verify(t,k,{algorithms:['RS256']})",[]],
 ["import * as j from 'jose';function validate(){return j.jwtVerify(t,k,{algorithms:['PS256']})}",[['verification','explicit',['PS256'],'conditional-call']]],
 [jv+"verify(t,k,{algorithms:a})",[['verification','unknown',[],'bound-call']]]
]);
group('15',3,'native',R,r=>r.facts.map(f=>f.operation),[
 [jwt+"jwt.decode(token)",['token-decoding']],
 ["import jwt from 'foreign';jwt.decode(token)",[]],
 ["import {decodeJWT} from 'jose';decodeJWT(t)",[],'misspelled/unsupported API cannot imply validation'],
 ["import {decodeJwt} from 'jose';decodeJwt(t,options)",['token-decoding']]
]);
group('15',4,'native',R,r=>r.facts.filter(f=>f.operation==='verification').length,[
 ["import {promisify} from 'node:util';"+jwt+"const f=promisify(jwt.verify);f(t,k)",0,'promisified receiver invocation not modeled'],
 ["import {promisify} from 'foreign';"+jwt+"const f=promisify(jwt.verify);f(t,k)",0],
 [jwt+"jwt.verify(t,k,(err,claims)=>sink(claims))",1],
 ["import {promisify} from 'node:util';const f=promisify(unknown);f(t,k)",0,'no provider input']
]);
group('15',5,'native',R,ops('signing'),[
 [jwt+"const alg='HS384';jwt.sign(p,k,{algorithm:alg})",['jsonwebtoken:HMAC-SHA384']],
 [jwt+"function f(jwt){jwt.sign(p,k,{algorithm:'HS384'})}",[]],
 [w+"const header={alg:'HS512'};jws.sign({header,payload:p,secret:k})",['jws:HMAC-SHA512']],
 [jwt+"jwt.sign(p,k,{algorithm:alg})",['jsonwebtoken:Signature API']]
]);
group('15',6,'native',J,jrole('jwk-import'),[
 ["import {importJWK} from 'jose';importJWK(data,'ES256')",[['key-import','explicit',['ES256'],'bound-call']]],
 ["import {importJWK} from 'mock';importJWK(data,'ES256')",[]],
 ["import * as n from 'jose';async function get(){return n.importJWK(data,'RS256')}",[['key-import','explicit',['RS256'],'conditional-call']]],
 ["import {importJWK} from 'jose';importJWK(data,policy)",[['key-import','unknown',[],'bound-call']]]
]);
group('15',7,'native',R,ops('key-generation'),[
 ["import {generateKeyPair} from 'jose';generateKeyPair('ES256')",['jose:Key API']],
 ["import {generateKeyPair} from 'foreign';generateKeyPair('ES256')",[]],
 ["const j=require('jose');j.generateSecret('HS512')",['jose:Key API']],
 ["import {generateKeyPair} from 'jose';generateKeyPair(selection)",['jose:Key API']]
]);
group('15',8,'native',J,r=>r.facts.filter(f=>f.detail.role==='jwks-resolver').map(f=>[f.operation,f.detail.resolver,f.evidence]),[
 ["import {createLocalJWKSet} from 'jose';createLocalJWKSet(keys)",[['configuration','local-declaration','configured']]],
 ["import {createLocalJWKSet} from 'mock';createLocalJWKSet(keys)",[]],
 ["import * as j from 'jose';j.createRemoteJWKSet(url)",[['configuration','remote-declaration','configured']]],
 ["import {createRemoteJWKSet} from 'jose';createRemoteJWKSet(...unknown)",[],'spread argument unsupported']
]);
// TLS source metadata never establishes negotiated runtime.
const tl="import * as tls from 'node:tls';",ht="import * as https from 'node:https';";
const setting=(consumer,name)=>r=>r.observations.filter(x=>x.consumer===consumer).map(x=>x.settings.find(s=>s.name===name)?.value??null);
const consumers=r=>r.observations.map(x=>[x.consumer,x.role]);
group('19',1,'native',T,setting('node.https.agent','trust-chain'),[
 [ht+"new https.Agent({rejectUnauthorized:true})",['enabled']],
 ["import https from 'foreign';new https.Agent({rejectUnauthorized:true})",[]],
 ["const {Agent:A}=require('https');new A({rejectUnauthorized:false})",['disabled']],
 [ht+"new https.Agent(options)",['unknown']]
]);
group('19',2,'native',T,setting('node.tls.connect','trust-chain'),[
 [tl+"tls.connect({rejectUnauthorized:true})",['enabled']],
 ["import tls from 'other';tls.connect({rejectUnauthorized:true})",[]],
 ["const {connect}=require('tls');connect(443,{rejectUnauthorized:false})",['disabled']],
 [tl+"tls.connect(...opts)",['unknown']]
]);
group('19',3,'native',F,r=>r.facts.filter(f=>f.role==='express:tls-server-declaration').map(f=>f.detail.clientCertificateRequested),[
 [['server.ts',"import express from 'express';import https from 'https';const app=express();https.createServer({requestCert:true},app)"],[true]],
 [['server.ts',"import express from 'express';import https from 'other';const app=express();https.createServer({requestCert:true},app)"],[]],
 [['server.ts',"import express from 'express';import {createServer} from 'https';const app=express();createServer({requestCert:false},app)"],[false]],
 [['server.ts',"import express from 'express';import https from 'https';const app=express();https.createServer(opts,app)"],[null]]
]);
group('19',4,'native',T,setting('node.tls.connect','min-version'),[
 [tl+"tls.connect({minVersion:'TLSv1.3'})",['tls1.3']],
 [tl+"tls.connect({version:'TLSv1.3'})",['default']],
 ["import {connect} from 'tls';const o={minVersion:'TLSv1.2'};connect(o)",['tls1.2']],
 [tl+"tls.connect({minVersion:policy})",['unknown']]
]);
group('19',5,'native',T,setting('node.tls.connect','ca-source'),[
 [tl+"tls.connect({ca:'PRIVATE_RAW_CANARY'})",['custom']],
 [tl+"tls.connect({certificate:'PRIVATE_RAW_CANARY'})",['default']],
 ["import {connect} from 'tls';connect(443,{ca:[certificate]})",['custom']],
 [tl+"tls.connect({...runtime})",['unknown']]
]);
group('19',6,'native',T,setting('node.tls.connect','cipher-policy'),[
 [tl+"tls.connect({ciphers:'HIGH'})",[null],'cipher preference is not a reported TLS endpoint'],
 [tl+"tls.connect({cipher:'HIGH'})",[null]],
 [ht+"https.request({ciphers:'HIGH'})",[],'different transport consumer, no TLS connect setting'],
 [tl+"tls.connect({ciphers:runtime})",[null],'cipher preference unavailable']
]);
group('19',7,'native',P,r=>r.facts.filter(f=>f.state==='resolved').length,[
 ["const options={groups:'X25519MLKEM768'}",0,'hybrid group selector not inventoried as negotiated PQ'],
 ["// groups: X25519MLKEM768",0],
 ["import tls from 'tls';tls.connect({groups:['X25519','ML-KEM-768']})",0,'no documented Node PQ operation'],
 ["import tls from 'tls';tls.connect({groups:unknown})",0,'group selection unknown']
]);
group('19',8,'native',T,consumers,[
 [ht+"const a=new https.Agent({minVersion:'TLSv1.3'});https.request({agent:a})",[['node.https.agent','configuration-only'],['node.https.request','client']]],
 ["const options={minVersion:'TLSv1.3'};fake.send(options)",[]],
 [tl+"const ctx=tls.createSecureContext({minVersion:'TLSv1.3'});tls.connect({secureContext:ctx})",[['node.tls.context','configuration-only'],['node.tls.connect','client']]],
 [tl+"tls.connect(dynamic)",[['node.tls.connect','client']]]
]);
// Native PQ scanner source facts are not executed algorithm support.
const np="import * as c from 'node:crypto';";
const resolved=r=>r.facts.filter(f=>f.state==='resolved').map(f=>f.operation+':'+f.parameter);
const pqRef=r=>r.facts.filter(f=>f.operation==='reference').map(f=>f.state);
group('20',1,'native',P,resolved,[
 ["const algo='ML-KEM-512';",[]],
 ["// ML-DSA-65",[]],
 ["const policy={label:'SLH-DSA-SHAKE-128s'};void policy",[]],
 ["const algo=runtime;void algo",[]]
]);
group('20',2,'native',P,pqRef,[
 ["import 'node:crypto';",['import']],
 ["import 'unrelated-crypto';",[]],
 ["const crypto=require('crypto');",['import']],
 ["import provider from dynamic;",[],'invalid module syntax; no resolved reference']
]);
group('20',3,'native',P,resolved,[
 [np+"c.generateKeyPairSync('ml-kem-1024')",['key-generation:ML-KEM-1024']],
 [np+"c.generateKeyPairSync('ML-KEM-1024')",[]],
 ["import {generateKeyPairSync as pick} from 'crypto';const algorithm='ml-dsa-44';pick(algorithm)",['key-generation:ML-DSA-44']],
 [np+"c.generateKeyPairSync(algorithm)",[]]
]);
group('20',4,'native',P,resolved,[
 [np+"c.generateKeyPairSync('ml-dsa-65',{})",['key-generation:ML-DSA-65']],
 ["const c={generateKeyPairSync:fake};c.generateKeyPairSync('ml-dsa-65')",[]],
 ["const {generateKeyPairSync:g}=require('crypto');g('ml-kem-768')",['key-generation:ML-KEM-768']],
 [np+"c.generateKeyPairSync(runtime(),{})",[]]
]);
group('20',5,'native',P,resolved,[
 [np+"const p=c.generateKeyPairSync('ml-kem-512');c.encapsulate(p.publicKey)",['key-generation:ML-KEM-512','encapsulation:ML-KEM-512']],
 [np+"const p=c.generateKeyPairSync('ml-kem-512');c.encapsulate(p.privateKey)",['key-generation:ML-KEM-512']],
 ["import {generateKeyPairSync as g,encapsulate as e} from 'crypto';const {publicKey}=g('ml-kem-1024');e(publicKey)",['key-generation:ML-KEM-1024','encapsulation:ML-KEM-1024']],
 [np+"c.encapsulate(unknownKey)",[]]
]);
group('20',6,'native',P,resolved,[
 [np+"const p=c.generateKeyPairSync('ml-kem-768');c.decapsulate(p.privateKey,ct)",['key-generation:ML-KEM-768','decapsulation:ML-KEM-768']],
 [np+"const p=c.generateKeyPairSync('ml-kem-768');c.decapsulate(p.publicKey,ct)",['key-generation:ML-KEM-768']],
 ["import {generateKeyPairSync as g,decapsulate as d} from 'crypto';const k=g('ml-kem-512').privateKey;d(k,ct)",['key-generation:ML-KEM-512','decapsulation:ML-KEM-512']],
 [np+"c.decapsulate(key,ct)",[]]
]);
group('20',7,'native',P,resolved,[
 [np+"const p=c.generateKeyPairSync('ml-dsa-87');c.sign(null,data,p.privateKey)",['key-generation:ML-DSA-87','sign:ML-DSA-87']],
 [np+"const p=c.generateKeyPairSync('ml-dsa-87');c.sign(null,data,p.publicKey)",['key-generation:ML-DSA-87']],
 ["import {generateKeyPairSync as g,verify as v} from 'node:crypto';const p=g('ml-dsa-65');v(null,data,p.publicKey,sig)",['key-generation:ML-DSA-65','verify:ML-DSA-65']],
 [np+"c.sign(null,data,key)",[]]
]);
group('20',8,'native',P,resolved,[
 ["const group={name:'X25519+ML-KEM-768'};void group",[],'no verified hybrid negotiation API'],
 ["const s='hybrid key exchange';",[]],
 [np+"c.generateKeyPairSync('x25519');c.generateKeyPairSync('ml-kem-768')",['key-generation:ML-KEM-768']],
 ["const parameter=runtime;const groups=[parameter,'ml-kem-512'];",[],'selection unknown']
]);
// ConfigProof option state and relation.
const alg='jwt-algorithm-allowlist';
const cat=(category=alg)=>r=>r.facts.filter(x=>x.category===category).map(x=>[x.completeness,x.relation]);
const jcall=x=>jwt+"jwt.verify(t,k,"+x+")";
group('21',1,'native',C,cat(),[
 [jcall("{algorithms:['ES256']}"),[['explicit','object-field']]],
 [jcall("{algorithm:['ES256']}"),[]],
 ["import {verify as v} from 'jsonwebtoken';v(t,k,{algorithms:['PS256']})",[['explicit','object-field']]],
 [jcall("{algorithms:runtime}"),[['uncertain','object-field']]]
]);
group('21',2,'native',C,cat(),[
 [jcall("{...runtime,algorithms:['RS384']}"),[['explicit','object-field']]],
 [jcall("{algorithms:['RS384'],...runtime}"),[]],
 [jwt+"const o={algorithms:['HS512']};jwt.verify(t,k,{...o,algorithms:['HS384']})",[['explicit','object-field']]],
 [jcall("{...runtime}"),[],'no explicit surviving option']
]);
group('21',3,'native',C,cat(),[
 [jwt+"const k='algorithms';jwt.verify(t,key,{[k]:['ES384']})",[['explicit','object-field']]],
 [jwt+"const k='candidate';jwt.verify(t,key,{[k]:['ES384']})",[]],
 [jcall("{['algorithms']:['PS384']}"),[['explicit','object-field']]],
 [jcall("{[unknown]:['HS512']}"),[],'unknown key']
]);
group('21',4,'native',C,cat(),[
 [jcall("{algorithms:choose()}"),[['uncertain','object-field']]],
 [jcall("{get algorithms(){return choose()}}"),[]],
 [jwt+"const o={algorithms:cfg.list};jwt.verify(t,k,o)",[['uncertain','forwarded']]],
 [jcall("unavailable"),[],'unknown object']
]);
group('21',5,'native',C,cat(),[
 [jwt+"const o={algorithms:['ES512']};jwt.verify(t,k,o)",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:['ES512']};publish(o);jwt.verify(t,k,o)",[]],
 [jwt+"const o={algorithms:['PS512']};jwt.verify(t,k,{...o})",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:list};jwt.verify(t,k,o)",[['uncertain','forwarded']]]
]);
group('21',6,'native',C,cat(),[
 [jwt+"const o={algorithms:['HS384']};const alias=o;jwt.verify(t,k,alias)",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:['HS384']};let alias=o;alias=cfg;jwt.verify(t,k,alias)",[]],
 [jwt+"const o={algorithms:['RS512']};const alias=o;const next=alias;jwt.verify(t,k,next)",[['explicit','forwarded']]],
 [jwt+"const o=runtime;const alias=o;jwt.verify(t,k,alias)",[],'alias input unknown']
]);
group('21',7,'native',C,cat(),[
 [jwt+"const o={algorithms:['PS384']};jwt.verify(t,k,o);o.algorithms=runtime",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:['PS384']};o.algorithms=runtime;jwt.verify(t,k,o)",[]],
 [jwt+"const o={algorithms:['HS512']};const a=o;jwt.verify(t,k,a);a.algorithms=runtime",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:['HS512']};if(flag)o.algorithms=runtime;jwt.verify(t,k,o)",[],'mutation blocks option claim']
]);
group('21',8,'native',C,cat(),[
 [jwt+"const o={algorithms:['ES256']};jwt.verify(t,k,o);",[['explicit','forwarded']]],
 [jwt+"const o={algorithms:['ES256']};consume(o);",[]],
 [jwt+"function verify(t,k){return jwt.verify(t,k,{algorithms:['PS256']})}",[['explicit','object-field']]],
 [jwt+"jwt.verify(t,k,externalOptions)",[],'unknown consumer options']
]);
// Framework contexts with redacted declaration-only certainty.
const e="import express from 'express';const app=express();";
const role=(name,field)=>r=>r.facts.filter(f=>f.role===name).map(f=>field?f.detail[field]:f.role);
const fr=(path,s)=>[path,s];
group('22',1,'native',F,role('express:route-declaration','method'),[
 [fr('server.ts',e+"app.post('/PRIVATE_RAW_CANARY',handler)"),['post']],
 [fr('server.ts',"const app=mock();app.post('/PRIVATE_RAW_CANARY',handler)"),[]],
 [fr('server.ts',"import express from 'express';const router=express.Router();router.get('/PRIVATE_RAW_CANARY',handler)"),['get']],
 [fr('server.ts',e+"app[method]('/PRIVATE_RAW_CANARY',handler)"),[],'unknown route method']
]);
group('22',2,'native',F,role('next:middleware-redirect-declaration'),[
 [fr('middleware.ts',"import {NextResponse} from 'next/server';export function middleware(r){return NextResponse.redirect(r.url)}"),['next:middleware-redirect-declaration']],
 [fr('middleware.ts',"import {NextResponse} from 'foreign';export function middleware(r){return NextResponse.redirect(r.url)}"),[]],
 [fr('src/middleware.ts',"import {NextResponse as R} from 'next/server';export const middleware=r=>R.redirect(r.url)"),['next:middleware-redirect-declaration']],
 [fr('middleware.ts',"export function middleware(r){return dynamic.redirect(r.url)}"),[],'unresolved receiver']
]);
group('22',3,'native',F,role('next:client-module'),[
 [fr('app/page.tsx','"use client";export function Page(){}'),['next:client-module']],
 [fr('app/page.tsx','const s="use client";export function Page(){}'),[]],
 [fr('src/app/ui.ts','"use client";export const Button=()=>null'),['next:client-module']],
 [fr('app/page.tsx','"use client";"use server";export function Page(){}'),[],'conflicting directives']
]);
group('22',4,'native',F,role('next:server-action-declaration'),[
 [fr('app/actions.ts','"use server";export async function submit(){}'),['next:server-action-declaration']],
 [fr('app/actions.ts','const s="use server";export async function submit(){}'),[]],
 [fr('src/app/ops.ts','"use server";export async function save(x){return x}'),['next:server-action-declaration']],
 [fr('app/actions.ts','"use server";"use client";export async function submit(){}'),[],'conflicting directives']
]);
group('22',5,'native',R,r=>r.facts.filter(f=>f.operation==='digest'&&f.role==='digest').map(f=>f.evidenceTier),[
 ["#!/usr/bin/env node\nimport {createHash} from 'node:crypto';createHash('sha256').update(process.argv[2]).digest('hex')",['source-only']],
 ["#!/usr/bin/env node\nimport {createHash} from 'other';createHash('sha256').update(process.argv[2]).digest('hex')",[]],
 ["const {createHash}=require('crypto');process.stdout.write(createHash('sha384').digest('hex'))",['source-only']],
 ["#!/usr/bin/env node\nconst api=runtime;api.run()",[],'entry activation not inferred']
]);
group('22',6,'native',F,role('framework:test-replacement'),[
 [fr('server.test.ts',e+"jest.mock('express');app.get('/',handler)"),['framework:test-replacement']],
 [fr('server.test.ts',e+"jest.mock('other');app.get('/',handler)"),[]],
 [fr('server.spec.ts',e+"vi.mock('express');app.post('/',handler)"),['framework:test-replacement']],
 [fr('server.test.ts',e+"jest.mock(target);app.get('/',handler)"),['framework:test-replacement']]
]);
group('22',7,'native',R,ops('digest','digest'),[
 ["import {createHash} from 'crypto';export function id(x){return createHash('sha256').update(x).digest('hex')}",['node:crypto:SHA-256']],
 ["import {createHash} from 'fake';export function id(x){return createHash('sha256').update(x).digest('hex')}",[]],
 ["const {createHash}=require('node:crypto');module.exports=x=>createHash('sha512').update(x).digest('hex')",['node:crypto:SHA-512']],
 ["export function id(x){return unknown.hash(x)}",[],'export not proof of provider']
]);
group('22',8,'native',J,jrole('jwt-verification'),[
 [jv+"setTimeout(()=>verify(t,k,{algorithms:['HS256']}),1)",[['verification','explicit',['HS256'],'conditional-call']]],
 ["import {jwtVerify as verify} from 'other';setTimeout(()=>verify(t,k,{algorithms:['HS256']}),1)",[]],
 [jv+"async function run(){return queue(()=>verify(t,k,{algorithms:['PS512']}))}",[['verification','explicit',['PS512'],'conditional-call']]],
 [jv+"queue(()=>verify(t,k,{algorithms:rules}))",[['verification','unknown',[],'conditional-call']]]
]);
// False recommendations: explicit source-only evidence must never be upgraded to effective protection.
const claim=(operation)=>r=>r.facts.filter(f=>f.operation===operation).map(f=>f.evidenceTier);
const digest=s=>np+s;
group('23',1,'native',R,claim('digest'),[
 [digest("const id=c.createHash('sha256').update(name).digest('hex')"),['source-only','source-only','source-only']],
 ["const id=hash(name)",[]],
 [digest("const key=c.createHash('sha384').digest('hex')"),['source-only','source-only']],
 [digest("const id=c.createHash(algorithm).digest('hex')"),['source-only','source-only']]
]);
group('23',2,'native',R,claim('signing'),[
 [w+"jws.sign({header:{alg:'HS256'},payload:p,secret:k})",['source-only']],
 ["const jws={sign:mock};jws.sign({header:{alg:'HS256'},payload:p,secret:k})",[]],
 [jwt+"jwt.sign(payload,key,{algorithm:'HS512'})",['source-only']],
 [jwt+"jwt.sign(payload,key,options)",['source-only']]
]);
group('23',3,'native',R,claim('verification'),[
 [jwt+"test('checks',()=>jwt.verify(t,k))",['source-only']],
 ["const note='jwt.verify(t,k)'",[]],
 [jv+"describe('suite',()=>verify(t,k))",['source-only']],
 [jwt+"test('checks',()=>opaque(t,k))",[]]
]);
group('23',4,'native',J,jrole('jwt-verification'),[
 [jv+"if(false){verify(t,k,{algorithms:['ES256']})}",[]],
 [jv+"if(true){verify(t,k,{algorithms:['ES256']})}",[['verification','explicit',['ES256'],'conditional-call']]],
 [jv+"false&&verify(t,k,{algorithms:['PS256']})",[]],
 [jv+"if(flag){verify(t,k,{algorithms:['HS512']})}",[['verification','explicit',['HS512'],'conditional-call']]]
]);
group('23',5,'native',J,jrole('jwt-verification'),[
 [jv+"const enabled=false;false?verify(t,k,{algorithms:['ES384']}):null",[]],
 [jv+"true?verify(t,k,{algorithms:['ES384']}):null",[['verification','explicit',['ES384'],'conditional-call']]],
 [jv+"true||verify(t,k,{algorithms:['RS512']})",[]],
 [jv+"enabled&&verify(t,k,{algorithms:['PS384']})",[['verification','explicit',['PS384'],'conditional-call']]]
]);
group('23',6,'native',R,r=>r.facts.filter(f=>f.operation==='verification').map(f=>f.uncertainty),[
 [jwt+"jwt.verify(t,unknownKey)",['provider-runtime-unverified']],
 ["const jwt=other;jwt.verify(t,unknownKey)",[]],
 [jv+"verify(t,provider.key)",['provider-runtime-unverified']],
 [jwt+"jwt.verify(t,lookupKey())",['provider-runtime-unverified']]
]);
group('23',7,'native',T,setting('node.tls.connect','ca-source'),[
 [tl+"tls.connect({ca:cert})",['unknown']],
 ["const ca=cert;const options={ca};",[]],
 ["const {connect}=require('tls');connect({ca:'PRIVATE_RAW_CANARY'})",['custom']],
 [tl+"tls.connect({ca:readCertificate()})",['unknown']]
]);
group('23',8,'native',R,r=>r.facts.length,[
 ["// createHash('sha256').digest('hex')",0],
 [digest("c.createHash('sha256')"),1],
 ["const text=`jwt.verify(token,key)`",0],
 ["/* crypto.generateKeyPairSync('ml-kem-768') */",0]
]);
if(sel.size&&rows.length!==sel.size)throw Error('unknown test selection');
for(const row of rows)console.log(JSON.stringify(row));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;

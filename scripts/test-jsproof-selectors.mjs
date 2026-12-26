import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const w="import {subtle} from 'node:crypto'; ", j="const jwt=require('jsonwebtoken'); ";
const cases=[
 ['JPS01-fresh-object-helper',w+"const alg=()=>({name:'SHA-256'}); subtle.digest(alg(),data)",['SHA-256']],
 ['JPS02-helper-parameter-literal',w+"function alg(name){return {name:name}} subtle.digest(alg('SHA-384'),data)",['SHA-384']],
 ['JPS03-helper-nested-hmac',w+"const alg=()=>({name:'HMAC',hash:{name:'SHA-512'}}); subtle.sign(alg(),key,data)",['HMAC']],
 ['JPS04-helper-opaque-argument',w+"const alg=x=>({name:'SHA-256'}); subtle.digest(alg(opaque()),data)",['Digest API']],
 ['JPS05-helper-default-refused',w+"function alg(name='SHA-256'){return {name:name}} subtle.digest(alg(),data)",['Digest API']],
 ['JPS06-helper-return-alias',w+"const shared={name:'SHA-256'};const alg=()=>shared; subtle.digest(alg(),data)",['Digest API']],
 ['JPS07-helper-object-spread',w+"const alg=()=>({name:'SHA-256',...unknown}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS08-helper-object-computed',w+"const alg=()=>({name:'SHA-256',[unknown]:'SHA-512'}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS09-helper-object-duplicate',w+"const alg=()=>({name:'SHA-256',name:'SHA-512'}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS10-helper-other-sideeffect',w+"const alg=()=>({name:'SHA-256',x:opaque()}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS11-helper-async-unknown',w+"const alg=async()=>({name:'SHA-256'}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS12-helper-wrong-family',w+"const alg=()=>({name:'AES-GCM'}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS13-helper-opaque-hash',w+"const alg=()=>({name:'HMAC',hash:opaque()}); subtle.sign(alg(),key,data)",['Signature API']],
 ['JPS14-helper-captured-mutable',w+"let name='SHA-256'; name=unknown; const alg=()=>({name:name}); subtle.digest(alg(),data)",['Digest API']],
 ['JPS15-jwt-one-use-options',j+"const opts={algorithm:'HS256',expiresIn:60}; jwt.sign(payload,key,opts)",['HMAC-SHA256']],
 ['JPS16-jwt-one-use-options-rsa',j+"const opts={algorithm:'RS256'}; jwt.sign(payload,key,opts)",['RSA']],
 ['JPS17-jwt-options-mutation',j+"const opts={algorithm:'HS256'}; opts.algorithm=unknown; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS18-jwt-options-escape',j+"const opts={algorithm:'HS256'}; opaque(opts); jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS19-jwt-options-reuse',j+"const opts={algorithm:'HS256'}; jwt.sign(payload,key,opts); jwt.sign(payload,key,opts)",['Signature API','Signature API']],
 ['JPS20-jwt-options-spread',j+"const opts={algorithm:'HS256',...x}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS21-jwt-options-duplicate',j+"const opts={algorithm:'HS256',algorithm:'RS256'}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS22-jwt-options-computed',j+"const opts={algorithm:'HS256',[x]:'RS256'}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS23-jwt-options-foreign',"const jwt=require('./jsonwebtoken'); const opts={algorithm:'HS256'}; jwt.sign(payload,key,opts)",[]],
 ['JPS24-jwt-options-loop',j+"const opts={algorithm:'HS256'}; while(x)jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS25-jwt-options-captured',j+"const opts={algorithm:'HS256'}; function f(){jwt.sign(payload,key,opts)}",['Signature API']],
 ['JPS26-jwt-options-export',j+"export const opts={algorithm:'HS256'}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS27-jwt-options-export-alias',j+"const opts={algorithm:'HS256'}; export {opts}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS28-jwt-options-alias',j+"const opts={algorithm:'HS256'}; const alias=opts; jwt.sign(payload,key,alias)",['Signature API']],
 ['JPS29-jwt-options-verify-no-selection',j+"const opts={algorithm:'HS256'}; jwt.verify(payload,key,opts)",['Signature API']],
 ['JPS30-jwt-options-opaque-field',j+"const opts={algorithm:'HS256',extra:opaque()}; jwt.sign(payload,key,opts)",['Signature API']],
 ['JPS31-helper-captured-tdz',w+"subtle.digest(alg(),data); const name='SHA-256'; function alg(){return {name:name}}",['Digest API']],
 ['JPS32-helper-captured-before-call',w+"const name='SHA-256'; function alg(){return {name:name}} subtle.digest(alg(),data)",['SHA-256']],
 ['JPS33-helper-tdz-hash',w+"subtle.sign(alg(),key,data); const hash='SHA-512'; function alg(){return {name:'HMAC',hash:hash}}",['Signature API']],
 ['JPS34-helper-hmac-verify-key-digest',w+"const alg=()=>({name:'HMAC',hash:'SHA-384'}); subtle.verify(alg(),key,sig,data)",['HMAC']],
 ['JPS35-helper-hmac-import-meaningful-hash',w+"const alg=()=>({name:'HMAC',hash:'SHA-512'}); subtle.importKey('raw',data,alg(),false,['sign'])",['HMAC-SHA512']],
 ['JPS36-helper-hmac-generate-meaningful-hash',w+"const alg=()=>({name:'HMAC',hash:'SHA-256'}); subtle.generateKey(alg(),false,['sign'])",['HMAC-SHA256']],
 ['JPS37-helper-hmac-one-use-alias',w+"const alg=()=>({name:'HMAC',hash:'SHA-256'}); const selected=alg(); subtle.sign(selected,key,data)",['HMAC']],
];
const tests=cases.map(([id,source,want])=>{const r=scan(source,'javascript'),got=r.facts.map(f=>f.family);try{assert.deepEqual(got,want);for(const f of r.facts)assert.equal(f.evidenceTier,'source-only');return{id,status:'pass',coverage:r.status,count:got.length};}catch{return{id,status:'fail',coverage:r.status,got};}});
console.log(JSON.stringify({tests,passed:tests.filter(r=>r.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(r=>r.status==='fail')?1:0;

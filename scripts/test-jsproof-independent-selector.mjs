import {fileURLToPath as modulePath} from 'node:url';
// Independent post-exposure selector and canonical operation vocabulary review.
// Fixture strings parsed only. The historical direct HMAC-selector behavior is
// recorded separately, not silently regraded as runtime key-digest evidence.
import {pathToFileURL} from 'node:url';import {resolve} from 'node:path';import {createHash} from 'node:crypto';import {readFileSync} from 'node:fs';
const checkout=resolve(process.argv[2]??modulePath(new URL('..',import.meta.url))),worker=resolve(checkout,'src/lib/recovery-javascript.mjs');
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(worker).href);
const w="import {subtle} from 'node:crypto'; ",j="import jwt from 'jsonwebtoken'; ";
const cases=[
['JSSIR01-fresh-param',w+"const choose=x=>({name:x}); subtle.digest(choose('SHA-256'),d);",'SHA-256','digest'],
['JSSIR02-fresh-opaque',w+"const choose=x=>({name:'SHA-256'}); subtle.digest(choose(opaque()),d);",'Digest API','digest'],
['JSSIR03-fresh-mutable',w+"let n='SHA-256'; const choose=()=>({name:n}); subtle.digest(choose(),d);",'Digest API','digest'],
['JSSIR04-fresh-duplicate',w+"const choose=()=>({name:'SHA-256',name:'SHA-512'}); subtle.digest(choose(),d);",'Digest API','digest'],
['JSSIR05-fresh-spread',w+"const choose=()=>({name:'SHA-256',...opts}); subtle.digest(choose(),d);",'Digest API','digest'],
['JSSIR06-fresh-getter',w+"const choose=()=>({get name(){return 'SHA-256'}}); subtle.digest(choose(),d);",'Digest API','digest'],
['JSSIR07-fresh-hmac-import',w+"const choose=()=>({name:'HMAC',hash:'SHA-256'}); subtle.importKey('raw',k,choose(),false,uses);",'HMAC-SHA256','key-import'],
['JSSIR08-fresh-hmac-sign',w+"const choose=()=>({name:'HMAC',hash:'SHA-256'}); subtle.sign(choose(),k,d);",'HMAC','mac'],
['JSSIR09-fresh-hmac-verify',w+"const choose=()=>({name:'HMAC',hash:'SHA-512'}); subtle.verify(choose(),k,s,d);",'HMAC','mac'],
['JSSIR10-fresh-hmac-alias',w+"const choose=()=>({name:'HMAC',hash:'SHA-256'}); const opts=choose(); subtle.sign(opts,k,d);",'HMAC','mac'],
['JSSIR11-jwt-one-use',j+"const opt={algorithm:'HS256'}; jwt.sign(d,k,opt);",'HMAC-SHA256','signing'],
['JSSIR12-jwt-mutation',j+"const opt={algorithm:'HS256'}; opt.algorithm='RS256'; jwt.sign(d,k,opt);",'Signature API','signing'],
['JSSIR13-jwt-escape',j+"const opt={algorithm:'HS256'}; opaque(opt); jwt.sign(d,k,opt);",'Signature API','signing'],
['JSSIR14-jwt-duplicate',j+"const opt={algorithm:'HS256',algorithm:'RS256'}; jwt.sign(d,k,opt);",'Signature API','signing'],
['JSSIR15-jwt-export',j+"export const opt={algorithm:'HS256'}; jwt.sign(d,k,opt);",'Signature API','signing'],
['JSSIR16-jwt-loop',j+"const opt={algorithm:'HS256'}; while(flag) jwt.sign(d,k,opt);",'Signature API','signing'],
['JSSIR17-kem-encap',"const {mlKemEncapsulate:k}=require('internal/crypto/ml_kem'); k(key);",'ML-KEM','encapsulate'],
['JSSIR18-kem-decap',"const {mlKemDecapsulate:k}=require('internal/crypto/ml_kem'); k(key,cipher);",'ML-KEM','decapsulate'],
['JSSIR19-token-decode',"import jws from 'jws'; jws.decode(x);",'Signature API','token-decoding'],
['JSSIR20-fresh-hmac-generate',w+"const choose=()=>({name:'HMAC',hash:'SHA-384'}); subtle.generateKey(choose(),false,uses);",'HMAC-SHA384','key-generation'],
['JSSIR21-helper-tdz-capture',w+"const choose=()=>({name:n}); subtle.digest(choose(),d); const n='SHA-256';",'Digest API','digest'],
['JSSIR22-helper-tdz-arg',w+"const choose=x=>({name:x}); subtle.digest(choose(n),d); const n='SHA-256';",'Digest API','digest']
];
const tests=[];
for(const [id,source,family,operation] of cases){
 const r=await scan(source,'javascript'),got=r.facts.map(f=>[f.family,f.operation]),ok=got.length===1&&got[0][0]===family&&got[0][1]===operation&&r.facts[0].evidenceTier==='source-only';
 tests.push({id,state:ok?'pass':'fail',expected:[family,operation],observed:got,status:r.status});
}
const prior=await scan(w+"subtle.sign({name:'HMAC',hash:'SHA-256'},k,d);",'javascript');
const limitations=[{id:'JSSIR-L01-prior-direct-object-hmac-selector',state:'disputed',observed:prior.facts.map(f=>[f.family,f.operation]),reason:'Historical direct literal selector evidence is retained for compatibility; extra sign hash is not evidence of the selected key digest or runtime behavior.'}];
const failed=tests.filter(x=>x.state==='fail');
console.log(JSON.stringify({workerSha256:createHash('sha256').update(readFileSync(worker)).digest('hex'),tests,limitations,pass:tests.length-failed.length,fail:failed.length}));if(failed.length)process.exitCode=1;

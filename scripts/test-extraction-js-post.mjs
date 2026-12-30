import assert from 'node:assert/strict';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const checkout=process.argv[2]??fileURLToPath(new URL('..',import.meta.url));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(checkout,'src/lib/recovery-javascript.mjs')));
const c="const c=require('crypto'); ", w="import {subtle} from 'node:crypto'; ";
for(const [call,token] of [["id!()","id"],["id!!()","id"],["c.randomUUID!()","randomUUID"]]){
 const text="/* 😀 */\nimport {randomUUID as id} from 'node:crypto';"+c+call;
 const {facts}=scan(text,"typescript");
 assert.equal(facts.length,1);
 const f=facts[0], chars=Array.from(text);
 assert.equal(chars.slice(f.anchorStart,f.anchorEnd).join(""),token);
 assert.equal(chars.slice(f.start,f.end).join(""),call);
}
const cases=[
 ['optional-compare',c+"c?.timingSafeEqual(a,b);",['constant-time comparison']],
 ['optional-compare-alias',c+"const other=c; other?.timingSafeEqual(a,b);",['constant-time comparison']],
 ['optional-compare-local',"const c={timingSafeEqual:fn};c?.timingSafeEqual(a,b);",[]],
 ['optional-compare-shadow',c+"function f(c){c?.timingSafeEqual(a,b)}",[]],
 ['optional-compare-escape',c+"opaque(c);c?.timingSafeEqual(a,b);",[]],
 ['optional-compare-mutated',c+"c.timingSafeEqual=fn;c?.timingSafeEqual(a,b);",[]],
 ['optional-compare-arity',c+"c?.timingSafeEqual(a);",[]],
 ['optional-compare-chained',c+"c?.nested.timingSafeEqual(a,b);",[]],
 ['EJSP01-nested-wrapper-arg',c+"const f=x=>c.createHash; f(opaque(c))('sha256');",[]],
 ['EJSP02-wrapper-unrelated-arg',c+"const f=x=>c.createHash; f(opaque(other))('sha256');",['SHA-256']],
 ['EJSP03-wrapper-snapshot-arg',c+"const h=c.createHash; const f=x=>h; f(opaque(c))('sha256');",['SHA-256']],
 ['EJSP04-nested-receiver-escape',c+"const h=c.createHash('sha256'); h.digest(opaque(h));",['SHA-256']],
 ['EJSP05-nested-receiver-unrelated',c+"const h=c.createHash('sha256'); h.digest(opaque(other));",['SHA-256','SHA-256']],
 ['EJSP06-function-snapshot-before-arg',c+"c.createHash(opaque(c));",['Digest API']],
 ['EJSP07-helper-algorithm-substitution',c+"const make=a=>c.createHash(a); make('sha256').digest();",['Digest API','SHA-256']],
 ['EJSP08-helper-alg-unknown',c+"const make=a=>c.createHash(a); make(opaque()).digest();",['Digest API','Digest API']],
 ['EJSP09-helper-arg-shadow',c+"const make=a=>c.createHash(a); function f(a){make(a).digest()}",['Digest API','Digest API']],
 ['EJSP10-node-invalid-separators',c+"c.createHash('S_H-A_2-5-6');",['Digest API']],
 ['EJSP11-web-invalid-separators',w+"subtle.digest('S_H-A_2-5-6',b);",['Digest API']],
 ['EJSP12-node-common-alias',c+"c.createHash('SHA-256'); c.createHash('sha256'); c.createHash('SHA3-256');",['SHA-256','SHA-256','SHA3-256']],
 ['EJSP13-web-case-insensitive',w+"subtle.digest('sha-256',b); subtle.digest('SHA3-256',b);",['SHA-256','SHA3-256']],
 ['EJSP14-web-invalid-md5',w+"subtle.digest('MD5',b);",['Digest API']],
 ['EJSP15-web-invalid-sha224',w+"subtle.digest('SHA-224',b);",['Digest API']],
 // WebCrypto uses the key digest for sign/verify. See test-phase7-hmac-key.mjs.
 ['EJSP16-web-hmac-selector',w+"subtle.sign({name:'HMAC',hash:'SHA-512'},k,b);",['HMAC']],
 ['EJSP17-web-hmac-invalid-hash',w+"subtle.sign({name:'HMAC',hash:'M-D-5'},k,b);",['HMAC']],
 ['EJSP18-web-rsa-selector',w+"subtle.verify('RSASSA-PKCS1-v1_5',k,s,b);",['RSA']],
 ['EJSP19-web-explicit-aes',w+"subtle.encrypt('AES-GCM',k,b);",['AES-GCM']],
 ['EJSP20-web-invalid-aes',w+"subtle.encrypt('A_ES--GCM',k,b);",['Cipher API']],
];
const tests=cases.map(([id,s,expected])=>{
 const r=scan(s,'javascript'), got=r.facts.map(f=>f.family);
 try{assert.deepEqual(got,expected);for(const f of r.facts){assert.equal(f.evidenceTier,'source-only');assert.ok(f.anchorStart<f.anchorEnd&&f.start<=f.anchorStart&&f.anchorEnd<=f.end);}return {id,status:'pass',coverage:r.status,count:got.length};}
 catch{return {id,status:'fail',coverage:r.status,got};}
});
console.log(JSON.stringify({tests,passed:tests.filter(t=>t.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(t=>t.status==='fail')?1:0;

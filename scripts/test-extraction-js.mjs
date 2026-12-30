import assert from 'node:assert/strict';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]??fileURLToPath(new URL('..',import.meta.url));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const cr="const c=require('node:crypto'); ", sw="import {subtle} from 'node:crypto'; ";
const key="const {getCryptoKeyHandle:k, InternalCryptoKey:IK}=require('internal/crypto/keys'); ";
const family=f=>x=>x.family===f, provider=p=>x=>x.provider===p, op=o=>x=>x.operation===o;
const site=(s,p,f,o)=>({s,p,f,o});
const A=(id,source,expected,opts={})=>({id,source,expected,...opts});
const C=['node:crypto','SHA-256','digest'];
const web=['webcrypto','SHA-256','digest'];
const tests=[
 A('EJS01-parameter-return',cr+"const get=x=>x.createHash; get(c)('sha256');",[site('get(c)',...C)]),
 A('EJS02-return-foreign',cr+"const get=x=>x.createHash; get(fake)('sha256');",[]),
 A('EJS03-return-reassigned',cr+"let get=x=>x.createHash; get=fake; get(c)('sha256');",[]),
 A('EJS04-return-nested',cr+"function f(x){return x.createHash} function g(x){return f(x)} g(c)('sha256');",[site('g(c)',...C)]),
 A('EJS05-return-default',cr+"function f(x=c){return x.createHash} f()('sha256');",[]),
 A('EJS06-return-mutating',cr+"function f(x){x.createHash=fake; return x.createHash} f(c)('sha256');",[]),
 A('EJS07-parameter-write',cr+"function f(x){x=fake; return x.createHash} f(c)('sha256');",[]),
 A('EJS08-recursion',cr+"function a(x){return b(x)} function b(x){return a(x)} a(c)('sha256');",[]),
 A('EJS09-arrow-arg',cr+"const id=x=>x; id(c).createHash('sha256');",[site('createHash',...C)]),
 A('EJS10-shadow-parameter',cr+"const id=x=>x; function g(c){id(c).createHash('sha256')}",[]),
 A('EJS11-async-return',cr+"async function id(x){return x} id(c).createHash('sha256');",[]),
 A('EJS12-wrapper-escape',cr+"function get(){return c.createHash} opaque(c); get()('sha256');",[]),
 A('EJS13-wrapper-snapshot',cr+"const h=c.createHash; function get(){return h} opaque(c); get()('sha256');",[site('get()',...C)]),
 A('EJS14-algorithm-const',sw+"const a='SHA-256'; subtle.digest(a,b);",[site('digest',...web)]),
 A('EJS15-algorithm-rebound',sw+"let a='SHA-256'; a='AES-GCM'; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS16-algorithm-shadow',sw+"const a='SHA-256'; function f(a){subtle.digest(a,b)}",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS17-algorithm-typed',sw+"const a={name:'SHA-256' as const} satisfies Algorithm; subtle.digest(a,b);",[site('digest',...web)],{language:'typescript'}),
 A('EJS18-algorithm-object-write',sw+"const a={name:'SHA-256'}; a.name='SHA-512'; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS19-algorithm-object-escape',sw+"const a={name:'SHA-256'}; opaque(a); subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS20-algorithm-object-spread',sw+"const a={name:'SHA-256',...x}; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS21-algorithm-object-duplicate',sw+"const a={name:'SHA-256',name:'SHA-512'}; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS22-algorithm-branch-same',sw+"const a=x?'SHA-256':'SHA-256'; subtle.digest(a,b);",[site('digest',...web)]),
 A('EJS23-algorithm-branch-different',sw+"const a=x?'SHA-256':'SHA-512'; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS24-algorithm-typed-unknown',sw+"const a=x as 'SHA-256'; subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')],{language:'typescript'}),
 A('EJS25-algorithm-helper',sw+"const a=()=> 'SHA-256'; const id=x=>x; subtle.digest(id(a()),b);",[site('digest',...web)]),
 A('EJS26-algorithm-helper-opaque',sw+"const a=()=> x; subtle.digest(a(),b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS27-algorithm-shortcircuit-same',sw+"const a='SHA-256'??'SHA-256'; subtle.digest(a,b);",[site('digest',...web)]),
 A('EJS28-algorithm-too-early',sw+"subtle.digest(a,b); const a='SHA-256';",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS29-imported-webcrypto-escape',"import {webcrypto as w} from 'crypto'; opaque(w); w.subtle.digest('SHA-256',b);",[]),
 A('EJS30-direct-subtle-escape',sw+"opaque(subtle); subtle.digest('SHA-256',b);",[]),
 A('EJS31-webcrypto-unrelated',sw+"opaque(other); subtle.digest('SHA-256',b);",[site('digest',...web)]),
 A('EJS32-promisify-pbkdf2',cr+"const {promisify}=require('node:util'); const k=promisify(c.pbkdf2); k(a,b,n,l,d);",[site('k','node:crypto','PBKDF2','kdf')]),
 A('EJS33-promisify-wrong-util',cr+"const {promisify}=require('./util'); const k=promisify(c.pbkdf2); k(a,b,n,l,d);",[]),
 A('EJS34-promisify-sync',cr+"const {promisify}=require('util'); const k=promisify(c.pbkdf2Sync); k(a,b,n,l,d);",[]),
 A('EJS35-aes-life',cr+"const h=c.createCipheriv('aes-256-gcm',k,iv); h.update(d); h.final();",[site('createCipheriv','node:crypto','AES-GCM','encryption'),site('update','node:crypto','AES-GCM','encryption'),site('final','node:crypto','AES-GCM','encryption')]),
 A('EJS36-aes-shadow',"const c=require('./crypto'); c.createCipheriv('aes-256-gcm',k,iv).final();",[]),
 A('EJS37-aes-escape',cr+"const h=c.createCipheriv('aes-256-gcm',k,iv); opaque(h); h.final();",[site('createCipheriv','node:crypto','AES-GCM','encryption')]),
 A('EJS38-aes-decrypt',cr+"c.createDecipheriv('aes-192-cbc',k,iv).update(d);",[site('update','node:crypto','AES-CBC','decryption'),site('createDecipheriv','node:crypto','AES-CBC','decryption')]),
 A('EJS39-cipher-dynamic',cr+"c.createCipheriv(a,k,iv);",[site('createCipheriv','node:crypto','Cipher API','encryption')]),
 A('EJS40-x509-constructor',cr+"const x=new c.X509Certificate(data); x.verify(key);",[site('X509Certificate','node:crypto','X.509','certificate'),site('verify','node:crypto','X.509','certificate-validation')]),
 A('EJS41-x509-shadow',"const c=require('./crypto'); const x=new c.X509Certificate(data); x.verify(key);",[]),
 A('EJS42-x509-not-construct',cr+"c.X509Certificate(data);",[]),
 A('EJS43-x509-escape',cr+"const x=new c.X509Certificate(data); opaque(x); x.verify(key);",[site('X509Certificate','node:crypto','X.509','certificate')]),
 A('EJS44-internal-key-export',"const {kemHybridExportKey:e}=require('internal/crypto/kem_hybrids'); e(key,'jwk');",[site('e','internal/crypto/kem_hybrids','Hybrid KEM','key-export')]),
 A('EJS45-internal-key-export-foreign',"const {kemHybridExportKey:e}=require('./internal/crypto/kem_hybrids'); e(key,'jwk');",[]),
 A('EJS46-internal-key-export-shadow',"const {kemHybridExportKey:e}=require('internal/crypto/kem_hybrids'); function f(e){e(key,'jwk')}",[]),
 A('EJS47-internal-handle-jwk',key+"k(key).exportJwk(params,true);",[site('exportJwk','internal/crypto/keys','Key API','key-export')]),
 A('EJS48-internal-handle-foreign',"const {getCryptoKeyHandle:k}=require('./keys'); k(key).exportJwk(params,true);",[]),
 A('EJS49-internal-handle-escape',key+"const h=k(key); opaque(h); h.exportJwk(params,true);",[]),
 A('EJS50-internal-prepare',key+"new IK(handle,algorithm,mask,extractable);",[site('IK','internal/crypto/keys','Key API','configuration')]),
 A('EJS51-internal-prepare-not-construct',key+"IK(handle,algorithm,mask,extractable);",[]),
 A('EJS52-internal-prepare-rebound',"let {InternalCryptoKey:IK}=require('internal/crypto/keys'); IK=unknown; new IK(a,b,c,d);",[]),
 A('EJS53-property-pollution',cr+"c.constructor('sha256'); c.__proto__(); c.toString();",[]),
 A('EJS54-unverified-binding',"const {HmacJob}=internalBinding('crypto'); new HmacJob(a,b,c);",[],{status:'partial'}),
 A('EJS55-invalid-syntax',"import {createHash from 'crypto'; createHash('sha256');",[],{status:'partial'}),
 A('EJS56-comment-decoy',"/* const c=require('crypto'); */ c.createHash('sha256');",[]),
 A('EJS57-format',sw+"const a='SHA-256';\r\n\t/* 😀 */ subtle.digest(a,b);",[site('digest',...web)]),
 A('EJS58-algorithm-scope-write',sw+"const a={name:'SHA-256'}; function m(){a.name='SHA-512'} subtle.digest(a,b);",[site('digest','webcrypto','Digest API','digest')]),
 A('EJS59-local-object-lookalike',"const subtle={digest(){}}; const a='SHA-256'; subtle.digest(a,b);",[]),
 A('EJS60-dynamic-member',cr+"const a=unknown; c[a]('sha256');",[]),
 A('EJS61-optional-member',cr+"c?.createHash('sha256');",[]),
 A('EJS62-pure-forward-preserves',cr+"const f=x=>x.createHash; f(c)('sha256'); c.createHash('sha256');",[site('f(c)',...C),site('createHash',...C)]),
 A('EJS63-forward-after-escape',cr+"const f=x=>x.createHash; opaque(c); f(c)('sha256');",[]),
 A('EJS64-pure-receiver-forward',cr+"const h=c.createHash('sha256'); const f=x=>x; f(h); h.digest();",[site('createHash',...C),site('digest',...C)]),
 A('EJS65-distinct-helper-receivers',cr+"const make=()=>c.createHash('sha256'); const a=make(), b=make(); opaque(a); b.digest();",[site('createHash',...C),site('digest',...C)]),
 A('EJS66-post-escape-cipher',cr+"opaque(c); const h=c.createCipheriv('aes-128-gcm',k,iv); h.final();",[]),
 A('EJS67-pre-escape-cipher-snapshot',cr+"const make=c.createCipheriv; opaque(c); const h=make('aes-128-gcm',k,iv); h.final();",[site('make','node:crypto','AES-GCM','encryption'),site('final','node:crypto','AES-GCM','encryption')]),
 A('EJS68-post-escape-x509',cr+"opaque(c); const x=new c.X509Certificate(data); x.verify(key);",[]),
 A('EJS69-post-escape-key',cr+"opaque(c); const h=c.createPrivateKey(k); h.export();",[]),
 A('EJS70-pre-escape-key-snapshot',cr+"const make=c.createPrivateKey; opaque(c); const h=make(k); h.export();",[site('make','node:crypto','Key API','key-import'),site('export','node:crypto','Key API','key-export')]),
 A('EJS71-post-escape-hash',cr+"opaque(c); const h=c.createHash('sha256'); h.digest();",[]),
 A('EJS72-pre-escape-hash',cr+"const h=c.createHash('sha256'); opaque(c); h.digest();",[site('createHash',...C),site('digest',...C)]),
 A('EJS73-alias-require',"const req=require; const alias=req; alias('node:crypto').createHash('sha256');",[site('createHash',...C)]),
 A('EJS74-alias-require-shadow',"function f(require){const req=require; req('crypto').createHash('sha256')}",[]),
 A('EJS75-alias-require-write',"let req=require; req=fake; req('crypto').createHash('sha256');",[]),
 A('EJS76-alias-require-global-write',"const req=require; ({require}=fake); req('crypto').createHash('sha256');",[],{status:'partial'}),
 A('EJS77-constant-selector',cr+"const method='createHash'; c[method]('sha256');",[site('method',...C)]),
 A('EJS78-mutable-selector',cr+"let method='createHash'; method=unknown; c[method]('sha256');",[]),
 A('EJS79-computed-shadow',cr+"const method='createHash'; function f(method){c[method]('sha256')}",[]),
 // WebCrypto uses the key digest for sign/verify. See test-phase7-hmac-key.mjs.
 A('EJS80-hmac-typed-hash',sw+"const hash='SHA-256'; subtle.sign({name:'HMAC',hash:hash},k,b);",[site('sign','webcrypto','HMAC','mac')]),
 A('EJS81-node-digest-invalid-object',cr+"c.createHash({name:'SHA-256'});",[site('createHash','node:crypto','Digest API','digest')]),
 A('EJS82-cipher-update-returns-data',cr+"c.createCipheriv('aes-256-gcm',k,iv).update(d).final();",[site('update','node:crypto','AES-GCM','encryption'),site('createCipheriv','node:crypto','AES-GCM','encryption')]),
 A('EJS83-receiver-not-callable',cr+"const h=c.createHash('sha256'); h('sha256');",[site('createHash',...C)]),
 A('EJS84-empty-cipher',cr+"c.createCipheriv().final();",[]),
 A('EJS85-empty-cert',cr+"const x=new c.X509Certificate(); x.verify(key);",[]),
 A('EJS86-empty-internal-prepare',key+"new IK();",[]),
 A('EJS87-late-helper-const',cr+"get(c)('sha256'); const get=x=>x.createHash;",[]),
 A('EJS88-late-direct-binding',"c.createHash('sha256'); const c=require('node:crypto');",[]),
 A('EJS89-late-destructured-binding',"h('sha256'); const {createHash:h}=require('node:crypto');",[]),
 A('EJS90-late-captured-binding',"function get(){return c.createHash} get()('sha256'); const c=require('node:crypto');",[]),
 A('EJS91-captured-before-invoke',"function get(){return c.createHash} const c=require('node:crypto'); get()('sha256');",[site('get()',...C)]),
 A('EJS92-recursion-cap',cr+"function f(){return f()} f()('sha256');",[],{status:'partial'}),
 A('EJS93-selector-budget',sw+"const a0='SHA-256';"+Array.from({length:15},(_,i)=>"const a"+(i+1)+"=x?a"+i+":a"+i+";").join('')+"subtle.digest(a15,b);",[site('digest','webcrypto','Digest API','digest')],{status:'partial'}),
 A('EJS94-internal-hkdf-validation',"const v=require('internal/crypto/hkdf'); v.validateHkdfDeriveBitsLength(l,a);",[site('validateHkdfDeriveBitsLength','internal/crypto/hkdf','HKDF','configuration')]),
 A('EJS95-internal-pbkdf2-validation',"const {validatePbkdf2DeriveBits:v}=require('internal/crypto/pbkdf2'); v(a,l);",[site('v','internal/crypto/pbkdf2','PBKDF2','configuration')]),
 A('EJS96-internal-argon2-validation',"const v=require('internal/crypto/argon2'); v.validateArgon2DeriveBitsLength(l);",[site('validateArgon2DeriveBitsLength','internal/crypto/argon2','Argon2','configuration')]),
 A('EJS97-internal-validation-foreign',"const v=require('./internal/crypto/hkdf'); v.validateHkdfDeriveBitsLength(l,a);",[]),
 A('EJS98-internal-validation-mutation',"const v=require('internal/crypto/hkdf'); v.validateHkdfDeriveBitsLength=fake; v.validateHkdfDeriveBitsLength(l,a);",[]),
 A('EJS99-jose-key-import',"import {importJWK as i} from 'jose'; i(jwk,alg);",[site('i','jose','Key API','key-import')]),
 A('EJS100-jose-key-export',"import * as j from 'jose'; j.exportJWK(k);",[site('exportJWK','jose','Key API','key-export')]),
 A('EJS101-jose-key-foreign',"import {importJWK as i} from './jose'; i(jwk,alg);",[]),
 A('EJS102-jose-key-shadow',"import {importJWK as i} from 'jose'; function f(i){i(jwk,alg)}",[]),
 A('EJS103-web-random',cr+"c.getRandomValues(a); c.webcrypto.randomUUID();",[site('getRandomValues','node:crypto','CSPRNG','randomness'),site('randomUUID','node:crypto','CSPRNG','randomness')]),
 A('EJS104-web-random-foreign',"const c=require('./crypto'); c.getRandomValues(a); c.webcrypto.randomUUID();",[]),
 A('EJS105-reexport-web-escape',"import {w} from './api.js'; opaque(w); w.subtle.digest('SHA-256',b);",[],{options:{modulePath:'x.js',moduleSources:new Map([['api.js',"export {webcrypto as w} from 'node:crypto';"]])}}),
 A('EJS106-reexport-web-positive',"import {w} from './api.js'; w.subtle.digest('SHA-256',b);",[site('digest',...web)],{options:{modulePath:'x.js',moduleSources:new Map([['api.js',"export {webcrypto as w} from 'node:crypto';"]])}}),
 A('EJS107-spread-factory-rejected',cr+"c.createHash(...args).digest();",[]),
 A('EJS108-node-cap',";".repeat(50003),[],{status:'partial'}),
 A('EJS109-source-cap'," ".repeat(512*1024+1),[],{status:'rejected'}),
 A('EJS110-policy-config-only',"const {validateHkdfDeriveBitsLength:v}=require('internal/crypto/hkdf'); // v(l,a)",[]),

 A('EJS111-container-key-escape',cr+"const k=c.createPrivateKey(x); const bag={k}; opaque(bag); k.export();",[site('createPrivateKey','node:crypto','Key API','key-import')]),
 A('EJS112-container-cipher-escape',cr+"const h=c.createCipheriv('aes-128-gcm',k,iv); const bag=[h]; opaque(bag); h.final();",[site('createCipheriv','node:crypto','AES-GCM','encryption')]),
 A('EJS113-container-cert-escape',cr+"const x=new c.X509Certificate(d); const bag={x}; const alias=bag; opaque(alias); x.verify(key);",[site('X509Certificate','node:crypto','X.509','certificate')]),
 A('EJS114-container-unescaped',cr+"const x=new c.X509Certificate(d); const bag={x}; x.verify(key);",[site('X509Certificate','node:crypto','X.509','certificate'),site('verify','node:crypto','X.509','certificate-validation')]),
 A('EJS115-container-esm-namespace',"import * as c from 'node:crypto'; const bag={c}; opaque(bag); c.createHash('sha256');",[]),
 A('EJS116-container-unrelated',cr+"const h=c.createCipheriv('aes-128-gcm',k,iv); const bag={other}; opaque(bag); h.final();",[site('createCipheriv','node:crypto','AES-GCM','encryption'),site('final','node:crypto','AES-GCM','encryption')]),
 A('EJS117-container-before',cr+"const h=c.createCipheriv('aes-128-gcm',k,iv); const bag={h}; h.final(); opaque(bag);",[site('createCipheriv','node:crypto','AES-GCM','encryption'),site('final','node:crypto','AES-GCM','encryption')]),

];
const rows=[];
for(const {id,source,expected,language='javascript',status,options} of tests){
 let r=scan(source,language,options), got=r.facts.map(f=>site(Array.from(source).slice(f.anchorStart,f.anchorEnd).join(''),f.provider,f.family,f.operation));
 try{
  assert.deepEqual(got,expected);
  if(status)assert.equal(r.status,status);
  for(const f of r.facts){assert.equal(f.evidenceTier,'source-only');assert.ok(f.start<=f.anchorStart&&f.anchorStart<f.anchorEnd&&f.anchorEnd<=f.end);}
  rows.push({id,status:'pass',coverage:r.status,count:got.length});
 }catch{rows.push({id,status:'fail',coverage:r.status,got});}
}
console.log(JSON.stringify({tests:rows,passed:rows.filter(r=>r.status==='pass').length,total:rows.length}));
process.exitCode=rows.some(r=>r.status==='fail')?1:0;

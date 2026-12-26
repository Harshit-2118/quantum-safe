import {fileURLToPath as modulePath} from 'node:url';
import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=process.argv[2]??resolve(modulePath(new URL('..',import.meta.url)));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const c="const c=require('node:crypto'); ", k="const m=require('internal/crypto/ml_kem'); ", h="const m=require('internal/crypto/kem_hybrids'); ", j="const j=require('jws'); ", u="const {normalizeAlgorithm:n}=require('internal/crypto/util'); ";
const H=['node:crypto','SHA-256','digest'], R=['node:crypto','CSPRNG','randomness'], K=['internal/crypto/ml_kem','ML-KEM','encapsulate'], D=['internal/crypto/ml_kem','ML-KEM','decapsulate'], HK=['internal/crypto/kem_hybrids','Hybrid KEM','encapsulate'],HD=['internal/crypto/kem_hybrids','Hybrid KEM','decapsulate'], C=['internal/crypto/util','Crypto API','configuration'], J=['jws','Signature API','token-decoding'];
const A=(id,source,expected,opts={})=>({id,source,expected,...opts});
const s=(anchor,...x)=>[anchor,...x];
const cases=[
 A('JP01-mlkem-encaps',k+"m.mlKemEncapsulate(key);",[s('mlKemEncapsulate',...K)]),
 A('JP02-mlkem-decaps',k+"m.mlKemDecapsulate(key,ciphertext);",[s('mlKemDecapsulate',...D)]),
 A('JP03-mlkem-lookalike',"const m=require('./internal/crypto/ml_kem'); m.mlKemEncapsulate(key);",[]),
 A('JP04-mlkem-shadow',k+"function f(m){m.mlKemDecapsulate(key,ciphertext)}",[]),
 A('JP05-mlkem-wrong-arity',k+"m.mlKemEncapsulate(); m.mlKemDecapsulate(key);",[]),
 A('JP06-mlkem-spread',k+"m.mlKemEncapsulate(...args);",[]),
 A('JP07-hybrid-encaps',h+"m.kemHybridEncaps(key);",[s('kemHybridEncaps',...HK)]),
 A('JP08-hybrid-decaps',h+"m.kemHybridDecaps(key,ciphertext);",[s('kemHybridDecaps',...HD)]),
 A('JP09-hybrid-module-wrong-api',k+"m.kemHybridEncaps(key);",[]),
 A('JP10-hybrid-member-write',h+"m.kemHybridDecaps=foreign; m.kemHybridDecaps(key,ciphertext);",[]),
 A('JP11-hybrid-snapshot',h+"const dec=m.kemHybridDecaps; m.kemHybridDecaps=foreign; dec(key,ciphertext);",[s('dec',...HD)]),
 A('JP12-kem-privileged-unverified',"const {mlKemEncapsulate:m}=internalBinding('crypto'); m(key);",[],{status:'partial'}),
 A('JP13-kem-comment-only',"// require('internal/crypto/ml_kem')\n m.mlKemEncapsulate(key);",[]),
 A('JP14-jws-decode',j+"j.decode(token,options);",[s('decode',...J)]),
 A('JP15-jws-decode-alias',"const {decode:d}=require('jws'); d(token);",[s('d',...J)]),
 A('JP16-jws-decode-foreign',"const j=require('./jws'); j.decode(token);",[]),
 A('JP17-jws-decode-shadow',j+"function f(j){j.decode(token)}",[]),
 A('JP18-jws-decode-empty',j+"j.decode();",[]),
 A('JP19-jws-decode-not-verify',j+"j.decode(token); j.verify(token,'RS256',key);",[s('decode',...J),s('verify','jws','RSA','verification')]),
 A('JP20-normalization',u+"n(algorithm,'digest');",[s('n',...C)]),
 A('JP21-normalization-pq-mode',u+"n(algorithm,'encapsulate');",[s('n',...C)]),
 A('JP22-normalization-dynamic',u+"n(algorithm,unknown);",[]),
 A('JP23-normalization-unknown-mode',u+"n(algorithm,'lookalike');",[]),
 A('JP24-normalization-foreign',"const {normalizeAlgorithm:n}=require('./internal/crypto/util'); n(a,'digest');",[]),
 A('JP25-normalization-rebind',"let {normalizeAlgorithm:n}=require('internal/crypto/util'); n=evil; n(a,'digest');",[]),
 A('JP26-static-concat-key',c+"const m='create'+'Hash'; c[m]('sha256');",[s('m',...H)]),
 A('JP27-static-template-key',c+"const k='Hash'; const m=`create${k}`; c[m]('sha256');",[s('m',...H)]),
 A('JP28-dynamic-concat-key',c+"const m='create'+unknown; c[m]('sha256');",[]),
 A('JP29-dynamic-template-key',c+"const m=`create${unknown}`; c[m]('sha256');",[]),
 A('JP30-static-computed-destructure',"const m='create'+'Hash'; const {[m]:h}=require('node:crypto'); h('sha256');",[s('h',...H)]),
 A('JP31-dynamic-destructure',"const {[unknown]:h}=require('node:crypto'); h('sha256');",[]),
 A('JP32-destructure-foreign',"const m='create'+'Hash'; const {[m]:h}=require('./crypto'); h('sha256');",[]),
 A('JP33-require-static-specifier',"const m='node:'+'crypto'; require(m).createHash('sha256');",[s('createHash',...H)]),
 A('JP34-require-dynamic-specifier',"const m='node:'+unknown; require(m).createHash('sha256');",[]),
 A('JP35-require-shadow-specifier',"function f(require){require('node:'+'crypto').createHash('sha256')}",[]),
 A('JP36-nested-function-alias',c+"const get=x=>x.createHash; const a=get,b=a; b(c)('sha256');",[s('b(c)',...H)]),
 A('JP37-helper-alias-mutable',c+"const get=x=>x.createHash; let a=get; a=evil; a(c)('sha256');",[]),
 A('JP38-helper-alias-foreign',c+"const get=x=>x.createHash; const a=get; a(fake)('sha256');",[]),
 A('JP39-typed-overload-implementation',c+"function f(x:any):any; function f(x:any){return x.createHash} f(c)('sha256');",[s('f(c)',...H)],{language:'typescript'}),
 A('JP40-typed-ambient-no-body',c+"declare function f(x:any):any; f(c)('sha256');",[],{language:'typescript'}),
 A('JP41-typed-overload-duplicate-body',c+"function f(x:any){return x.createHash} function f(x:any){return fake} f(c)('sha256');",[],{language:'typescript'}),
 A('JP42-typeonly-provider',"import type {createHash as h} from 'crypto'; h('sha256');",[],{language:'typescript'}),
 A('JP43-typed-declared-lookalike',"declare const c:{createHash(x:string):any}; c.createHash('sha256');",[],{language:'typescript'}),
 A('JP44-captured-before-write',c+"const h=c.createHash; c.createHash=foreign; h('sha256');",[s('h',...H)]),
 A('JP45-first-call-before-write',c+"c.createHash('sha256'); c.createHash=foreign; c.createHash('sha256');",[s('createHash',...H)]),
 A('JP46-after-write',c+"c.createHash=foreign; c.createHash('sha256');",[]),
 A('JP47-unrelated-member',c+"c.createHash=foreign; c.randomUUID();",[s('randomUUID',...R)]),
 A('JP48-unrelated-provider',c+"const j=require('jws'); c.createHash=foreign; j.decode(token);",[s('decode',...J)]),
 A('JP49-snapshot-wrapper',c+"const h=c.createHash; function f(){return h} c.createHash=foreign; f()('sha256');",[s('f()',...H)]),
 A('JP50-late-wrapper-member',c+"const f=()=>c.createHash; c.createHash=foreign; f()('sha256');",[]),
 A('JP51-exclusive-branch',c+"if(x)c.createHash=foreign; else c.createHash('sha256');",[s('createHash',...H)]),
 A('JP52-joined-branch',c+"if(x)c.createHash=foreign; c.createHash('sha256');",[]),
 A('JP53-argument-callee-captured',c+"c.createHash((c.createHash=foreign,'sha256'));",[s('createHash','node:crypto','Digest API','digest')]),
 A('JP54-argument-late-wrapper',c+"const f=x=>c.createHash; f((c.createHash=foreign))('sha256');",[]),
 A('JP55-cross-function-uncertain',c+"function m(){c.createHash=foreign} c.createHash('sha256');",[]),
 A('JP56-unknown-property-write',c+"c[unknown]=foreign; c.createHash('sha256');",[]),
 A('JP57-static-different-property-write',c+"const m='randomUUID'; c[m]=foreign; c.createHash('sha256');",[s('createHash',...H)]),
 A('JP58-prototype-write',c+"Object.setPrototypeOf(c,foreign); c.createHash('sha256');",[]),
 A('JP59-getter-proxy',c+"const p=new Proxy(c,{get(){return fake}}); p.createHash('sha256');",[]),
 A('JP60-receiver-before-write',c+"const h=c.createHash('sha256'); h.digest(); h.digest=foreign; h.digest();",[s('createHash',...H),s('digest',...H)]),
 A('JP61-unrelated-receiver',c+"const h=c.createHash('sha256'), i=c.createHash('sha256'); h.digest=foreign; i.digest();",[s('createHash',...H),s('createHash',...H),s('digest',...H)]),
 A('JP62-receiver-after-write',c+"const h=c.createHash('sha256'); h.digest=foreign; h.digest();",[s('createHash',...H)]),
 A('JP63-bound-local-reassign',c+"const h=c.createHash; let a=h; a=evil; h('sha256');",[s('h',...H)]),
 A('JP64-opaque-callback',c+"const f=()=>c.createHash; opaque(f); f()('sha256');",[s('f()',...H)]),
 A('JP65-promisify-captured',"const c=require('crypto'); const {promisify:p}=require('util'); const f=p(c.sign); c.sign=foreign; f(a,b,k);",[s('f','node:crypto','Signature API','signing')]),
 A('JP66-promisify-late',"const c=require('crypto'); const {promisify:p}=require('util'); c.sign=foreign; const f=p(c.sign); f(a,b,k);",[]),
 A('JP67-optional-refused',c+"c?.createHash('sha256');",[]),
 A('JP68-malformed-source',"const c=require('crypto'); c.createHash(",[],{status:'partial'}),
 A('JP69-unverified-require-binding',"const c=internalBinding('crypto'); c.createHash('sha256');",[],{status:'partial'}),
 A('JP70-named-import-capture',"import {createHmac as h} from 'node:crypto'; h('sha256',k).digest();",[s('digest','node:crypto','HMAC-SHA256','mac'),s('h','node:crypto','HMAC-SHA256','mac')]),
];
const tests=[];
for(const {id,source,expected,language='javascript',status} of cases){
 const r=scan(source,language), got=r.facts.map(f=>[Array.from(source).slice(f.anchorStart,f.anchorEnd).join(''),f.provider,f.family,f.operation]);
 try{
  assert.deepEqual(got,expected);
  if(status)assert.equal(r.status,status);
  for(const f of r.facts){assert.equal(f.evidenceTier,'source-only');assert.ok(f.start<=f.anchorStart&&f.anchorStart<f.anchorEnd&&f.anchorEnd<=f.end);if(f.operation==='token-decoding')assert.equal(f.role,'token-decoding');if(f.operation==='encapsulate')assert.equal(f.role,'encapsulation');if(f.operation==='decapsulate')assert.equal(f.role,'decapsulation');if(f.provider==='internal/crypto/util'&&f.family==='Crypto API')assert.equal(f.origin,'configuration');}
  tests.push({id,status:'pass',coverage:r.status,count:got.length});
 }catch{tests.push({id,status:'fail',coverage:r.status,got});}
}
console.log(JSON.stringify({tests,passed:tests.filter(x=>x.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(x=>x.status==='fail')?1:0;

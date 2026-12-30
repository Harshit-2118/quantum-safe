import assert from 'node:assert/strict';
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
const cases=[
 ['node-alias',"import {createHash as make} from 'node:crypto'; const h=make('sha256'); h.update(x); h.digest();",3,['SHA-256']],
 ['cjs-key',"const {createPrivateKey: key}=require('crypto'); key(x);",1,['Key API']],
 ['jws',"const jws=require('jws'); jws.sign(x); jws.verify(x, y, z);",2,['Signature API']],
 ['chain',"import * as crypto from 'node:crypto'; crypto.createHmac('sha384', k).update(d).digest();",3,['HMAC-SHA384']],
 ['const-alias',"import c from 'node:crypto'; const cc=c; cc.timingSafeEqual(a,b);",1,['constant-time comparison']],
 ['promisify',"import * as c from 'node:crypto'; import {promisify as p} from 'node:util'; const f=p(c.sign); f(a,b,c);",1,['Signature API']],
 // WebCrypto uses the key digest for sign/verify. See test-phase7-hmac-key.mjs.
 ['webcrypto',"import {webcrypto as w} from 'node:crypto'; w.subtle.sign({name:'HMAC',hash:'SHA-256'},k,d);",1,['HMAC']],
 ['webcrypto-spread',"import {webcrypto as w} from 'crypto'; w.subtle.digest({name:'SHA-256',...unknown},d);",1,['Digest API']],
 ['webcrypto-repeat',"import {subtle} from 'node:crypto'; subtle.digest('SHA-256', d); subtle.digest('SHA-512', d);",2,['SHA-256','SHA-512']],
 ['webcrypto-wrong-family',"import {subtle} from 'node:crypto'; subtle.encrypt('SHA-256',k,d);",1,['Cipher API']],
 ['internal-explicit',"const k=require('internal/crypto/hkdf'); k.hkdfDeriveBits(a,b,c);",1,['HKDF']],
 ['privileged-no-authority',"const {HKDFJob}=internalBinding('crypto'); new HKDFJob(a,b);",0,[]],
 ['privileged-lookalike',"function internalBinding(x){return x} const {HKDFJob}=internalBinding('crypto'); new HKDFJob(a,b);",0,[]],
 ['foreign-module',"const c=require('fake-crypto'); c.createHash('sha256');",0,[]],
 ['shadow-require',"function f(require){const c=require('crypto'); c.createHash('sha256');}",0,[]],
 ['shadow-owner',"import c from 'crypto'; function f(c){c.createHash('sha256')}",0,[]],
 ['shadow-alias',"const c=require('crypto'); function f(){const c={createHash(){}}; c.createHash('sha256')}",0,[]],
 ['dynamic-owner',"const c=require('crypto'); c.createHash=other; c.createHash('sha256');",0,[]],
 ['alias-mutation',"const c=require('crypto'); const d=c; d['createHash']=other; c.createHash('sha256');",0,[]],
 ['global-require-mutation',"require=other; const c=require('crypto'); c.createHash('sha256');",0,[]],
 ['provider-mutation',"const c=require('crypto'); Object.assign(c,{createHash:other}); c.createHash('sha256');",0,[]],
 ['eval',"const c=require('crypto'); eval(code); c.createHash('sha256');",0,[]],
 ['unsupported-spread',"import c from 'crypto'; c.createHash(...args);",0,[]],
 ['comments',"// require('crypto').createHash('sha256')\nconst s=\"crypto.sign(a,b,c)\";",0,[]],
 ['unicode',"const emoji='🦄';\r\nimport c from 'node:crypto';\r\n\tc.hash('sha256',d); c.hash('sha512',d);",2,['SHA-256','SHA-512']],
 ['dynamic-unknown',"import c from 'node:crypto'; c.createHash(name);",1,['Digest API']],
 ['private-unknown-sign',"import c from 'node:crypto'; c.sign(null,d,k);",1,['Signature API']],
 ['malformed',"import c from 'node:crypto'; c.createHash(",0,[]],
 ['typed-import',"import type * as c from 'node:crypto'; c.createHash('sha256');",0,[],'typescript'],
 ['key-object-instance',"import {KeyObject as K} from 'node:crypto'; if (!(x instanceof K)) throw Error();",1,['Key API']],
 ['key-object-lookalike',"class KeyObject {}; if (!(x instanceof KeyObject)) throw Error();",0,[]],
 ['key-object-shadow',"import {KeyObject} from 'crypto'; function f(KeyObject){return x instanceof KeyObject}",0,[]],
 ['jws-literal-alg',"const jws=require('jws'); jws.sign({header:{alg:'HS256'},payload:data}); jws.verify(token,'RS256',key);",2,['HMAC-SHA256','RSA']],
 ['jws-alg-opaque',"const jws=require('jws'); jws.sign({header:{alg:'HS256',...h}}); jws.verify(token,x,key);",2,['Signature API']],
 ['jwt-allowlist',"const jwt=require('jsonwebtoken'); jwt.verify(token,key,{algorithms:['HS256','RS256']});",2,['Signature API']],
 ['jwt-unknown-allowlist',"const jwt=require('jsonwebtoken'); jwt.verify(token,key,{algorithms:['HS256',...x]});",1,['Signature API']],
 ['key-preparation',"const {prepareSecretKey}=require('internal/crypto/keys'); prepareSecretKey(k);",1,['Key API']],
 ['key-preparation-lookalike',"function prepareSecretKey(k){return k} prepareSecretKey(k);",0,[]],
 ['key-usage-validation',"const {validateKeyUsages}=require('internal/crypto/webcrypto_util'); validateKeyUsages(a,b,c);",1,['Key API']],
 ['key-usage-shadow',"const {validateKeyUsages}=require('internal/crypto/webcrypto_util'); function f(validateKeyUsages){validateKeyUsages(a,b,c)}",0,[]],
 ['hmac-impossible-cipher',"import c from 'node:crypto'; c.createHmac('AES-GCM',k).digest();",2,['HMAC']],
 ['hash-impossible-cipher',"import c from 'node:crypto'; c.createHash('AES-GCM').digest();",2,['Digest API']],
 ['webcrypto-impossible-sign',"import {subtle} from 'crypto'; subtle.sign('AES-GCM',k,d);",1,['Signature API']],
 ['webcrypto-valid-sign',"import {subtle} from 'crypto'; subtle.sign('RSA-PSS',k,d);",1,['RSA-PSS']],
 ['webcrypto-impossible-derive',"import {subtle} from 'crypto'; subtle.deriveBits('AES-GCM',k,256);",1,['KDF API']],
 ['webcrypto-valid-derive',"import {subtle} from 'crypto'; subtle.deriveBits('HKDF',k,256);",1,['HKDF']],
 ['webcrypto-impossible-verify',"import {subtle} from 'crypto'; subtle.verify('RSA-OAEP',k,s,d);",1,['Signature API']],
 ['webcrypto-valid-mac-verify',"import {subtle} from 'crypto'; subtle.verify({name:'HMAC',hash:'SHA-384'},k,s,d);",1,['HMAC']],
 ['declaration-control',"import c from 'node:crypto'; c.createHash('sha256');",0,[],'typescript',{declaration:true}],
];
const receipt={tests:[],assertions:0};
for(const [id,source,n,families,language='javascript',opts={}] of cases){
 try{
  const r=scan(source,language,opts);
  assert.equal(r.facts.length,n);receipt.assertions++;
  assert.deepEqual([...new Set(r.facts.map(x=>x.family))].sort(),[...families].sort());receipt.assertions++;
  for(const x of r.facts){
    assert.equal(x.evidenceTier,'source-only');assert.ok(x.start<=x.anchorStart&&x.anchorEnd<=x.end);
    assert.ok([...source].slice(x.anchorStart,x.anchorEnd).length>0);receipt.assertions+=3;
  }
  if(id==='unicode'){
    const selectors=r.facts.map(x=>[...source].slice(x.anchorStart,x.anchorEnd).join(''));
    assert.deepEqual(selectors,['hash','hash']);assert.notEqual(r.facts[0].start,r.facts[1].start);receipt.assertions+=2;
  }
  if(id==='webcrypto-valid-mac-verify'){assert.equal(r.facts[0].operation,'mac');assert.equal(r.facts[0].role,'mac-verification');receipt.assertions+=2;}
  if(id==='malformed'){assert.equal(r.status,'partial');receipt.assertions++;}
  receipt.tests.push({id,status:'pass'});
 }catch(e){receipt.tests.push({id,status:'fail',message:e.message.slice(0,200)});}
}
console.log(JSON.stringify(receipt));
process.exitCode=receipt.tests.some(x=>x.status==='fail')?1:0;

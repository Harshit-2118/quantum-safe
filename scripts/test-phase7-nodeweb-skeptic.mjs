// Skeptical source-only boundary cases. No target source execution.
import {resolve,dirname} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??resolve(dirname(fileURLToPath(import.meta.url)),'..'));
const load=x=>import(pathToFileURL(resolve(root,'src/lib',x)).href);
const {scanRecoveryJavaScript:scan}=await load('recovery-javascript.mjs');
const {collectRecoveryFacts,restrictRecoveryReport}=await load('recovery-inventory.mjs');
const tests=[];
const c="import * as c from 'node:crypto';",h=c+"const h=c.createHash('sha512');",j="import * as j from 'jose';";
const clone="const clone=h.copy();",cloneCall='clone.digest()';
function probe(id,source,call,expected,language='javascript',options={},expectReason=null){tests.push({id,source,call,expected,language,options,expectReason});}
const d=(family,operation,role=operation,provider='node:crypto',origin='call')=>({family,operation,role,provider,origin});
const sha=x=>createHash('sha256').update(x).digest('hex');
const cp=s=>Array.from(s);
for(const [id,body,call,want] of [
 ['copy-closed',h+clone,cloneCall,d('SHA-512','digest')],
 ['copy-before-late-mutation',h+clone+'h.digest=alien;',cloneCall,d('SHA-512','digest')],
 ['copy-before-late-escape',h+clone+'opaque(h);',cloneCall,d('SHA-512','digest')],
 ['copy-after-array-escape',h+'opaque([h]);'+clone,cloneCall,null],
 ['copy-after-conditional-escape',h+'opaque(flag?h:other);'+clone,cloneCall,null],
 ['copy-after-mutation',h+'h.copy=alien;'+clone,cloneCall,null],
 ['copy-after-aliased-mutation',h+'const alias=h;alias.copy=alien;'+clone,cloneCall,null],
 ['copy-clone-mutation',h+clone+'clone.digest=alien;',cloneCall,null],
 ['copy-dynamic-owner',"const c=unknown;const h=c.createHash('sha512');"+clone,cloneCall,null],
 ['copy-invalidated-factory',c+"c.createHash=alien;const h=c.createHash('sha512');"+clone,cloneCall,null],
 ['copy-receiver-branch',h+'const p=flag?h:unknown;const clone=p.copy();',cloneCall,null],
 ['copy-reassigned',c+"let h=c.createHash('sha512');h=alien;"+clone,cloneCall,null],
 ['copy-chain',h+'const clone=h.copy().copy();',cloneCall,d('SHA-512','digest')],
 ['copy-detached',h+'const f=h.copy;const clone=f();',cloneCall,null],
 ['digest-detached',h+'const f=h.digest;','f()',null],
 ['digest-destructured',h+'const {digest:f}=h;','f()',null],
 ['digest-reattached',h+'const f=h.digest;const box={digest:f};','box.digest()',null],
 ['digest-opaque-return',h+'const box=opaque(h);','box.digest()',null],
 ['tag-escape',h+'opaque\`x\${h}\`;','h.digest()',null],
 ['throw-escape',h+'try{throw h}catch(x){opaque(x)}','h.digest()',null],
 ['logical-escape',h+'opaque(flag&&h);','h.digest()',null],
 ['indirect-eval',h+'const indirect=eval;indirect(code);','h.digest()',null],
 ['dh-generic',c,'c.diffieHellman({privateKey:k,publicKey:p})',d('Key API','kdf','key-derivation')],
 ['dh-wrong-arity',c,'c.diffieHellman()',null],
 ['encapsulate-generic',c,'c.encapsulate(peer)',d('Key API','encapsulate','encapsulation')],
 ['decapsulate-generic',c,'c.decapsulate(key,blob)',d('Key API','decapsulate','decapsulation')],
 ['ecdh-config',c,"c.createECDH('prime256v1')",d('ECDH','key-agreement','key-exchange-configuration','node:crypto','configuration')],
 ['ecdh-no-generation',c+"const r=c.createECDH(curve);",'r.computeSecret(peer)',d('ECDH','kdf','key-derivation')],
 ['ecdh-foreign',"import * as c from 'other';const r=c.createECDH(curve);",'r.computeSecret(peer)',null],
 ['aead-setaad',c+"const r=c.createCipheriv('aes-128-gcm',key,iv);",'r.setAAD(header)',d('AES-GCM','encryption','configuration','node:crypto','configuration')],
 ['aead-cbc-tag',c+"const r=c.createCipheriv('aes-128-cbc',key,iv);",'r.getAuthTag()',null],
 ['aead-gettag',c+"const r=c.createCipheriv('aes-128-gcm',key,iv);",'r.getAuthTag()',d('AES-GCM','encryption','configuration','node:crypto','configuration')],
 ['aead-wrong-direction',c+"const r=c.createCipheriv('aes-128-gcm',key,iv);",'r.setAuthTag(tag)',null],
 ['web-subtle-alias-mutated',c+"const r=c.subtle;c.webcrypto.subtle.digest=alien;",'r.digest("SHA-512",data)',null],
 ['web-subtle-reverse-mutated',c+"const r=c.webcrypto.subtle;c.subtle.digest=alien;",'r.digest("SHA-512",data)',null],
 ['web-object-escape',c+"const r=c.subtle;opaque(c.webcrypto);",'r.digest("SHA-512",data)',null],
 ['web-hmac-hash-not-key',c,'c.subtle.sign({name:"HMAC",hash:"SHA-512"},key,data)',d('HMAC','mac','mac-signing','webcrypto')],
 ['web-derive-shorthand',c,'c.subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt,info},key,128)',d('HKDF','kdf','key-derivation','webcrypto')],
 ['web-derive-spread',c,'c.subtle.deriveBits({name:"HKDF",salt,...info},key,128)',d('KDF API','kdf','key-derivation','webcrypto')],
 ['web-derive-duplicate',c,'c.subtle.deriveBits({name:"HKDF",name:"PBKDF2",salt},key,128)',d('KDF API','kdf','key-derivation','webcrypto')],
 ['web-exported-algo',c+'export const algorithm={name:"AES-GCM"};','c.subtle.generateKey(algorithm,false,uses)',d('Key API','key-generation','key-generation','webcrypto')],
 ['jwt-decode',"import jwt from 'jsonwebtoken';",'jwt.decode(token)',d('Signature API','token-decoding','token-decoding','jsonwebtoken')],
 ['jose-wrong-sign',j,'j.sign(token,key)',null],
 ['jwt-wrong-verify',"import jwt from 'jsonwebtoken';",'jwt.jwtVerify(token,key)',null],
 ['jose-decode',j,'j.decodeProtectedHeader(token)',d('Signature API','token-decoding','token-decoding','jose')],
 ['jose-constructor-only',j,'new j.SignJWT(payload)',d('Signature API','configuration','signature-configuration','jose','configuration')],
 ['jose-builder-config',j+"const builder=new j.CompactSign(bytes);","builder.setProtectedHeader({alg:'PS256'})",d('RSA-PSS','configuration','signature-configuration','jose','configuration')],
 ['jose-builder-sign',j+"const builder=new j.CompactSign(bytes).setProtectedHeader({alg:'PS256'});",'builder.sign(key)',d('Signature API','signing','signing','jose')],
 ['jose-builder-mutation',j+"const builder=new j.CompactSign(bytes);builder.sign=alien;",'builder.sign(key)',null],
 ['jose-builder-escape',j+"const builder=new j.CompactSign(bytes);opaque(builder);",'builder.sign(key)',null],
 ['jose-header-getter',j+"const builder=new j.SignJWT(payload);","builder.setProtectedHeader({get alg(){return 'PS256'}})",d('Signature API','configuration','signature-configuration','jose','configuration')],
 ['jose-header-spread',j+"const builder=new j.SignJWT(payload);","builder.setProtectedHeader({alg:'PS256',...m})",d('Signature API','configuration','signature-configuration','jose','configuration')],
 ['promisify-mutation',c+"const u=require('util');u.promisify=other;const f=u.promisify(c.pbkdf2);","f(a,b,17,32,'sha256')",null],
 ['promisify-alias-mutation',c+"const u=require('util');const v=require('node:util');v.promisify=other;const f=u.promisify(c.pbkdf2);","f(a,b,17,32,'sha256')",null],
 ['promisify-escape',c+"const u=require('util');opaque(u);const f=u.promisify(c.pbkdf2);","f(a,b,17,32,'sha256')",null],
 ['promisify-positive',c+"const u=require('util');const f=u.promisify(c.pbkdf2);","f(a,b,17,32,'sha256')",d('PBKDF2','kdf','key-derivation')],
 ['copy-prototype-escape',h+'opaque(h.constructor.prototype);'+clone,cloneCall,null],
 ['copy-dynamic-member-escape',h+'const unknown=h[key];'+clone,cloneCall,null],
 ['copy-exported-receiver',c+"export const h=c.createHash('sha512');"+clone,cloneCall,null],
 ['exported-alias',c+"const h=c.createHash('sha512');export {h as exposed};"+clone,cloneCall,null],
 ['copy-property-assignment',h+'box.receiver=h;'+clone,cloneCall,null],
 ['copy-unrelated-property-assignment',h+'box.receiver=unrelated;'+clone,cloneCall,d('SHA-512','digest')],
 ['subtle-exported-alias',c+"export const r=c.subtle;",'r.digest("SHA-512",data)',null],
 ['subtle-exported-import',"import {subtle as r} from 'node:crypto'; export {r};",'r.digest("SHA-512",data)',null],
 ['subtle-dynamic-member',c+"const r=c.subtle;const x=r[unknown];",'r.digest("SHA-512",data)',null],
 ['promise-pair-ed25519',c+"const u=require('node:util');const run=u.promisify(c.generateKeyPair);","run('ed25519')",d('Ed25519','key-generation')],
 ['promise-pair-ed448',c+"const u=require('node:util');const run=u.promisify(c.generateKeyPair);","run('ed448')",d('Ed448','key-generation')],
 ['promise-pair-x25519',c+"const u=require('util');const run=u.promisify(c.generateKeyPair);","run('x25519')",d('X25519','key-generation')],
 ['promise-pair-x448',c+"const u=require('util');const run=u.promisify(c.generateKeyPair);","run('x448')",d('X448','key-generation')],
 ['promise-pair-required-options',c+"const u=require('node:util');const run=u.promisify(c.generateKeyPair);","run('rsa')",d('Key API','key-generation')],
 ['promise-pair-no-adapter',c,"c.generateKeyPair('ed25519')",d('Key API','key-generation')],
 ['promise-pair-foreign-adapter',c+"const u=require('foreign-util');const run=u.promisify(c.generateKeyPair);","run('ed25519')",null],
 ['promise-pair-mutated-adapter',c+"const u=require('node:util'); u.promisify=alien; const run=u.promisify(c.generateKeyPair);","run('x448')",null],
 ['promise-pair-unknown-selector',c+"const u=require('node:util');const run=u.promisify(c.generateKeyPair);","run(dynamic)",d('Key API','key-generation')],
 ['jws-shorthand',"import {sign as run} from 'jws';","run({header:{alg:'HS256'},payload,secret})",d('HMAC-SHA256','signing','signing','jws')],
 ['jws-shorthand-rsa',"import * as run from 'jws';","run.sign({header:{alg:'RS256'},payload,privateKey})",d('RSA','signing','signing','jws')],
 ['jws-shorthand-foreign',"import {sign as run} from 'foreign';","run({header:{alg:'HS256'},payload,secret})",null],
 ['jws-shorthand-dynamic',"import {sign as run} from 'jws';","run({header:{alg:dynamic},payload,secret})",d('Signature API','signing','signing','jws')],
 ['jws-unknown-spread',"import {sign as run} from 'jws';","run({header:{alg:'HS256'},payload,...secret})",d('Signature API','signing','signing','jws')],
 ['jws-duplicate-header',"import {sign as run} from 'jws';","run({header:{alg:'HS256'},header,payload,secret})",d('Signature API','signing','signing','jws')],
 ['jws-computed-header',"import {sign as run} from 'jws';","run({['header']:{alg:'HS256'},payload,secret})",d('Signature API','signing','signing','jws')],
 ['jws-getter-alg',"import {sign as run} from 'jws';","run({header:{get alg(){return 'HS256'}},payload,secret})",d('Signature API','signing','signing','jws')],
 ['global-eval-computed',c+"globalThis['eval'](code);","c.hash('sha256',data)",null],
 ['global-eval-aliased',c+"const g=globalThis;const execute=g.eval;execute(code);","c.hash('sha256',data)",null],
 ['indirect-eval-comma',c+"(0,eval)(code);","c.hash('sha256',data)",null],
 ['local-globalThis',c+"const globalThis={eval(){}};globalThis.eval(code);","c.hash('sha256',data)",d('SHA-256','digest')],
 ['jest-direct-mock',c+"jest.mock('node:crypto');","c.hash('sha256',data)",null],
 ['jest-alias-mock',c+"const alias=jest;alias.mock('crypto');","c.hash('sha256',data)",null],
 ['jest-extracted-mock',c+"const mock=jest.mock;mock('node:crypto');","c.hash('sha256',data)",null],
 ['vi-computed-mock',c+"vi['doMock']('node:crypto');","c.hash('sha256',data)",null],
 ['vi-globalThis-mock',c+"globalThis['vi'].mock('node:crypto');","c.hash('sha256',data)",null],
 ['jest-local-mock',c+"const jest={mock(){}};jest.mock('node:crypto');","c.hash('sha256',data)",d('SHA-256','digest')],
 ['jest-unrelated-provider',c+"jest.mock('unrelated');","c.hash('sha256',data)",d('SHA-256','digest')],
 ['copy-async-await',h+'async function release(){opaque(h)};await release();'+clone,cloneCall,null],
 ['copy-async-unawaited',h+'async function release(){opaque(h)};release();'+clone,cloneCall,null],
 ['copy-async-uninvoked',h+'async function release(){opaque(h)};'+clone,cloneCall,d('SHA-512','digest')],
 ['copy-generator-next',h+'function* release(){opaque(h);yield 1}const iterator=release();iterator.next();'+clone,cloneCall,null],
 ['copy-generator-next-through-alias',h+'function* release(){opaque(h);yield 1}const iterator=release();const alias=iterator;alias.next();'+clone,cloneCall,null],
 ['copy-generator-unconsumed',h+'function* release(){opaque(h);yield 1}const iterator=release();'+clone,cloneCall,d('SHA-512','digest')],
 ['copy-generator-late-next',h+'function* release(){opaque(h);yield 1}const iterator=release();'+clone,cloneCall,d('SHA-512','digest')],
 ['copy-generator-unknown-consumer',h+'function* release(){opaque(h);yield 1}const iterator=release();unknown(iterator);'+clone,cloneCall,null],
 ['copy-callback-array',h+'function release(){opaque(h)};unknown([release]);'+clone,cloneCall,null],
 ['copy-callback-inline',h+'Promise.resolve().then(()=>opaque(h));'+clone,cloneCall,null],
 ['copy-callback-uninvoked',h+'const release=()=>opaque(h);'+clone,cloneCall,d('SHA-512','digest')],
 ['copy-callback-nested-use',h+'async function release(){opaque(h)};function finish(){const clone=h.copy();clone.digest()};await release();finish();','clone.digest()',null],
 ['adapter-function-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque(raw);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-function-alias-escape',c+"const raw=c.generateKeyPair;const alias=raw;const u=require('node:util');opaque(alias);const run=u.promisify(raw);","run('ed448')",null],
 ['adapter-function-array-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque([raw]);const run=u.promisify(raw);","run('x25519')",null],
 ['adapter-function-object-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');const box={raw};opaque(box);const run=u.promisify(raw);","run('x448')",null],
 ['adapter-function-property-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');box.raw=raw;const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-function-symbol-write',c+"const raw=c.generateKeyPair;const u=require('node:util');raw[u.promisify.custom]=fake;const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-function-namespace-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque(c);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-function-direct-call',c+"const raw=c.generateKeyPair;opaque(raw);","raw('ed25519',done)",d('Ed25519','key-generation')],
 ['adapter-function-late-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');const run=u.promisify(raw);opaque(raw);","run('ed25519')",d('Ed25519','key-generation')],
 ['adapter-function-repeat',c+"const raw=c.generateKeyPair;const u=require('node:util');const first=u.promisify(raw);const run=u.promisify(raw);","run('ed25519')",d('Ed25519','key-generation')],
 ['adapter-function-export-escape',c+"export const raw=c.generateKeyPair;const u=require('node:util');await pause();const run=u.promisify(raw);","run('x448')",null],
 ['adapter-unrelated-function-escape',c+"const raw=c.generateKeyPair;opaque(c.randomBytes);const u=require('node:util');const run=u.promisify(raw);","run('ed448')",d('Ed448','key-generation')],
 ['copy-returned-arrow-call',h+'const build=()=>()=>opaque(h);const callback=build();callback();'+clone,cloneCall,null],
 ['copy-returned-arrow-opaque',h+'const build=()=>()=>opaque(h);const callback=build();unknown(callback);'+clone,cloneCall,null],
 ['copy-returned-arrow-unused',h+'const build=()=>()=>opaque(h);const callback=build();'+clone,cloneCall,d('SHA-512','digest')],
 ['copy-callback-object-method',h+'const obj={cb:()=>opaque(h)};obj.cb();'+clone,cloneCall,null],
 ['copy-generator-for-of',h+'function* release(){opaque(h);yield 1}for(const _ of release()){}'+clone,cloneCall,null],
 ['copy-generator-spread',h+'function* release(){opaque(h);yield 1}const values=[...release()];'+clone,cloneCall,null],
 ['copy-generator-destructure',h+'function* release(){opaque(h);yield 1}const [value]=release();'+clone,cloneCall,null],
 ['adapter-closure-return',c+"const raw=c.generateKeyPair;const u=require('node:util');const read=()=>raw;opaque(read);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-inline',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque(()=>raw);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-named',c+"const raw=c.generateKeyPair;const u=require('node:util');function read(){return raw;}opaque(read);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-object',c+"const raw=c.generateKeyPair;const u=require('node:util');const read=()=>({value:raw});opaque(read);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-container',c+"const raw=c.generateKeyPair;const u=require('node:util');const container={read:()=>raw};opaque(container);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-inline-result',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque((()=>raw)());const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-nested',c+"const raw=c.generateKeyPair;const u=require('node:util');opaque(()=>()=>raw);const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-direct-forward',c+"const raw=c.generateKeyPair;const u=require('node:util');const read=()=>raw;const forwarded=read();const run=u.promisify(forwarded);","run('ed25519')",d('Ed25519','key-generation')],
 ['adapter-closure-unused',c+"const raw=c.generateKeyPair;const u=require('node:util');const read=()=>raw;const run=u.promisify(raw);","run('ed25519')",d('Ed25519','key-generation')],
 ['adapter-closure-late-escape',c+"const raw=c.generateKeyPair;const u=require('node:util');const read=()=>raw;const run=u.promisify(raw);opaque(read);","run('ed25519')",d('Ed25519','key-generation')],
 ['adapter-closure-exported-const',c+"const raw=c.generateKeyPair;const u=require('node:util');export const read=()=>raw;const run=u.promisify(raw);","run('ed25519')",null],
 ['adapter-closure-exported-function',c+"const raw=c.generateKeyPair;const u=require('node:util');export function read(){return raw;}const run=u.promisify(raw);","run('ed25519')",null],
 ['optional-compare-positive',c,'c?.timingSafeEqual(a,b)',d('constant-time comparison','comparison')],
 ['optional-compare-alias',c+'const alias=c;','alias?.timingSafeEqual(a,b)',d('constant-time comparison','comparison')],
 ['optional-compare-wrong-owner',"import * as c from 'foreign';",'c?.timingSafeEqual(a,b)',null],
 ['optional-compare-mutated',c+'c.timingSafeEqual=alien;','c?.timingSafeEqual(a,b)',null],
 ['optional-compare-escaped',c+'opaque(c);','c?.timingSafeEqual(a,b)',null],
 ['private-binding-refusal',"const c=internalBinding('crypto');",'c.createHash("sha256")',null]
])probe(id,body+' '+call+';'+(id==='copy-generator-late-next'?'iterator.next();':''),call,want,'javascript',{},id==='private-binding-refusal'?'privileged-binding-unverified':null);
for(const [id,path,bridge,text,want] of [
 ['module-js','entry.js','bridge.js',"export {createHash as h} from 'node:crypto';",d('SHA-256','digest','digest-configuration','node:crypto','configuration')],
 ['module-typed-js-invalid','entry.js','bridge.js',"export type {createHash as h} from 'node:crypto';",null],
 ['module-cts','entry.ts','bridge.cts',"export {createHash as h} from 'node:crypto';",d('SHA-256','digest','digest-configuration','node:crypto','configuration')],
 ['module-ts-bridge','entry.ts','bridge.ts',"export {createHash as h} from 'node:crypto';",d('SHA-256','digest','digest-configuration','node:crypto','configuration')],
]){
 const spec='./'+(id==='module-ts-bridge'?'bridge.js':bridge);
 const call="h('sha256')",source="import {h} from '"+spec+"';"+call+";";
 probe(id,source,call,want,path.endsWith('.js')?'javascript':'typescript',{modulePath:path,moduleSources:new Map([[path,source],[bridge,text]])});
}
probe('typed-js-rejected',c+"const owner: unknown=c; c.hash('sha256',x);","c.hash('sha256',x)",null,'javascript',{},'syntax-error');
probe('typed-ts-accepted',c+"const owner: unknown=c; c.hash('sha256',x);","c.hash('sha256',x)",d('SHA-256','digest'),'typescript');

const rows=[];
for(const t of tests){
 const result=scan(t.source,t.language,t.options),hit=result.facts.filter(f=>cp(t.source).slice(f.start,f.end).join('')===t.call);
 let ok=(result.status==='parsed'||result.status==='partial')&&!result.reasons.includes('parser-or-analysis-limit')&&(!t.expectReason||result.reasons.includes(t.expectReason))&&
   (t.expected===null?hit.length===0:hit.length===1&&Object.entries(t.expected).every(([k,v])=>hit[0][k]===v));
 if(t.expected!==null)ok&&=hit[0]?.evidenceTier==='source-only'&&hit[0].uncertainty==='provider-runtime-unverified'&&hit[0].anchorStart>=hit[0].start&&hit[0].anchorEnd<=hit[0].end;
 // Also pass through the production inventory collector and redactor where no
 // explicit module map was required. A schema rejection cannot be a pass.
 if(!t.options.moduleSources){
   const report=await collectRecoveryFacts([{id:'inert',path:t.language==='typescript'?'entry.ts':'entry.js',source:t.source}],{mode:'isolated'});
   const f=report.files[0],redacted=restrictRecoveryReport(report);
   ok&&=!f.reasons.includes('source-worker-contract-rejected')&&f.facts.length===result.facts.length&&
       !JSON.stringify(redacted).includes('entry.')&&!JSON.stringify(redacted).includes('anchorStart');
 }
 rows.push({id:t.id,state:ok?'pass':'fail',expected:t.expected,parser:result.status,reasons:result.reasons,observed:hit.map(x=>({family:x.family,operation:x.operation,role:x.role,provider:x.provider,origin:x.origin})),fixture:sha(t.source)});
}
console.log(JSON.stringify({rows,pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}));
process.exitCode=rows.some(x=>x.state==='fail')?1:0;

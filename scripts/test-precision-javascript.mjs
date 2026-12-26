import assert from 'node:assert/strict';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const checkout=process.argv[2]??fileURLToPath(new URL('..',import.meta.url));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(checkout,'src/lib/recovery-javascript.mjs')));
const cases=[
 ['PREC-JS01-var-import',"var c=require('crypto'); c.createHash('sha256');",1,'SHA-256'],
 ['PREC-JS02-let-destructure',"let {createHash:h}=require('crypto'); h('sha512');",1,'SHA-512'],
 ['PREC-JS03-late-rebind',"let c=require('crypto'); c={createHash:x}; c.createHash('sha256');",0],
 ['PREC-JS04-branch-rebind',"let c=require('crypto'); if(a)c=x; c.createHash('sha256');",0],
 ['PREC-JS05-destructured-write',"let {createHash:h}=require('crypto'); ({h}=x); h('sha256');",0],
 ['PREC-JS06-for-write',"let h=require('crypto').createHash; for(h of xs){} h('sha256');",0],
 ['PREC-JS07-wrapper-return',"const c=require('crypto'); function getHash(){return c.createHash} getHash()('sha256');",1,'SHA-256'],
 ['PREC-JS08-arrow-return',"const c=require('crypto'); const get=()=>c.createHash; get()('sha512');",1,'SHA-512'],
 ['PREC-JS09-wrapper-parameters',"const c=require('crypto'); function getHash(c){return c.createHash} getHash()('sha256');",0],
 ['PREC-JS10-async-wrapper',"const c=require('crypto'); async function getHash(){return c.createHash} getHash()('sha256');",0],
 ['PREC-JS11-wrapper-multistatement',"const c=require('crypto'); function getHash(){if(x)return c.createHash; return y} getHash()('sha256');",0],
 ['PREC-JS12-wrapper-rebound',"const c=require('crypto'); let get=()=>c.createHash; get=()=>y; get()('sha256');",0],
 ['PREC-JS13-recursive-wrapper',"function a(){return b()} function b(){return a()} a()('sha256');",0],
 ['PREC-JS14-optional-chain',"const c=require('crypto'); c?.createHash.call(null,'sha256'); c?.createHash('sha256');",0],
 ['PREC-JS15-optional-propagation',"const c=require('crypto'); c?.webcrypto.subtle.digest('SHA-256',d);",0],
 ['PREC-JS16-generated-random',"const {randomUUID:uuid,getRandomValues:fill}=require('internal/crypto/random'); uuid(); fill(a);",2,'CSPRNG'],
 ['PREC-JS17-foreign-random',"const {randomUUID:uuid}=require('./random'); uuid();",0],
 ['PREC-JS18-receiver-mutation',"const c=require('crypto'); let alias=c; alias.createHash=x; alias=y; c.createHash('sha256');",0],
 ['PREC-JS19-false-prototype',"const c=require('crypto'); c.toString(); c.constructor(); c.__proto__();",0],
 ['PREC-JS20-type-import',"import type { createHash } from 'crypto'; createHash('sha256');",0],
 ['PREC-JS21-format-nonbmp',"const s='😀';\r\n\tvar c=require('crypto');\r\n\tc.createHash('sha256');",1,'SHA-256'],
 ['PREC-JS22-foreign-wrapper',"const c=require('./crypto'); const f=()=>c.createHash; f()('sha256');",0],
 ['PREC-JS23-wrapper-shadow',"const c=require('crypto'); const f=()=>c.createHash; function g(f){f()('sha256')}",0],
 ['PREC-JS24-caller-only',"const c=require('crypto'); const f=()=>c.createHash('sha256'); f().digest();",2,'SHA-256'],
 ['PREC-JS25-typeof-no-call',"const c=require('crypto'); typeof c.createHash;",0],
];
const reexports=[
 ['PREC-JS26-named-reexport',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export {createHash as h} from 'node:crypto';"},1],
 ['PREC-JS27-namespace-reexport',"import * as b from './bridge.js'; b.h('sha256');",{'bridge.js':"export {createHash as h} from 'node:crypto';"},1],
 ['PREC-JS28-chain-reexport',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export {g as h} from './other.js';",'other.js':"export {createHash as g} from 'crypto';"},1],
 ['PREC-JS29-import-export',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"import {createHash as g} from 'crypto'; export {g as h};"},1],
 ['PREC-JS30-star-refused',"import {createHash} from './bridge.js'; createHash('sha256');",{'bridge.js':"export * from 'crypto';"},0],
 ['PREC-JS31-conflict-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export {createHash as h} from 'crypto'; export {createHmac as h} from 'crypto';"},0],
 ['PREC-JS32-missing-refused',"import {h} from './bridge.js'; h('sha256');",{'other.js':"export {createHash as h} from 'crypto';"},0],
 ['PREC-JS33-cycle-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export {h} from './other.js';",'other.js':"export {h} from './bridge.js';"},0],
 ['PREC-JS34-foreign-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export {createHash as h} from 'foreign';"},0],
 ['PREC-JS35-mutation-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"import * as c from 'crypto'; c.createHash=x; export {createHash as h} from 'crypto';"},0],
 ['PREC-JS36-project-ns-mutation',"import * as b from './bridge.js'; b.h=evil; b.h('sha256');",{'bridge.js':"export {createHash as h} from 'crypto';"},0],
 ['PREC-JS37-project-shadow',"import {h} from './bridge.js'; function f(h){h('sha256')}",{'bridge.js':"export {createHash as h} from 'crypto';"},0],
 ['PREC-JS38-side-effect-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"import './mutate.js'; export {createHash as h} from 'crypto';"},0],
 ['PREC-JS39-type-only-refused',"import {h} from './bridge.js'; h('sha256');",{'bridge.js':"export type {createHash as h} from 'crypto';"},0],
 ['PREC-JS40-default-explicit',"import h from './bridge.js'; h('sha256');",{'bridge.js':"export {createHash as default} from 'node:crypto';"},1],
];
const tests=[];
for(const [id,source,count,family] of cases){
 const r=scan(source,id==='PREC-JS20-type-import'?'typescript':'javascript');
 try {
  assert.equal(r.facts.length,count);
  if(family)assert.ok(r.facts.every(f=>f.family===family));
  for(const f of r.facts){assert.equal(f.evidenceTier,'source-only'); assert.ok(f.start<=f.anchorStart&&f.anchorEnd<=f.end);assert.ok(Array.from(source).slice(f.anchorStart,f.anchorEnd).length);}
  if(id==='PREC-JS21-format-nonbmp')assert.equal(Array.from(source).slice(r.facts[0].anchorStart,r.facts[0].anchorEnd).join(''),'createHash');
  tests.push({id,status:'pass'});
 }catch{tests.push({id,status:'fail',count:r.facts.length,families:r.facts.map(f=>f.family)});}
}
for(const [id,source,files,count] of reexports){
 const options={modulePath:'main.js',moduleSources:new Map(Object.entries(files))};
 const r=scan(source,'javascript',options),isolated=scan(source,'javascript');
 try{
  assert.equal(r.facts.length,count);assert.equal(isolated.facts.length,0);
  for(const f of r.facts){assert.equal(f.provider,'node:crypto');assert.equal(f.family,'SHA-256');assert.equal(f.evidenceTier,'source-only');}
  const moved={modulePath:'moved/main.js',moduleSources:new Map(Object.entries(files).map(([k,v])=>['moved/'+k,v]))};
  assert.deepEqual(scan(source,'javascript',moved).facts,r.facts);
  assert.equal(scan(source,'javascript',{modulePath:'other/main.js',moduleSources:options.moduleSources}).facts.length,0);
  tests.push({id,status:'pass'});
 }catch{tests.push({id,status:'fail',count:r.facts.length});}
}
console.log(JSON.stringify({tests,passed:tests.filter(t=>t.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(t=>t.status==='fail')?1:0;

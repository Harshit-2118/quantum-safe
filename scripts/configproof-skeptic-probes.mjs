// Independent challenge B for actual configuration proof product. All strings are
// inert analysis inputs; no imports/evaluation of target source are performed.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {collectConfigurationProof,restrictConfigurationProof} from '../src/lib/configproof-report.mjs';
const digest=x=>crypto.createHash('sha256').update(x).digest('hex');
const prefix="const c = require('node:crypto');\n";
const invoke="c.createHash('SHA256')";
const jwsPrefix="const jws=require('jws'); const allowed=['HS256','RS256'];";
const wb="const {webcrypto: w} = require('node:crypto');\n";
const webcall="w.subtle.encrypt({name:'AES-GCM', iv:SECRET, tagLength:128}, KEY, DATA)";
const plans=[
 {id:'SP-01-public-positive',s:prefix+invoke,anchor:'createHash',operation:'digest-configuration',target:'argument'},
 {id:'SP-02-lexical-rename',s:"import { createHash as ch } from 'node:crypto';\nch('SHA256')",anchor:'ch',operation:'digest-configuration',target:'argument'},
 {id:'SP-03-shadow-required',s:"function f(require){"+prefix+invoke+"}",anchor:'createHash',safe:true},
 {id:'SP-04-shadow-namespace',s:prefix+"function f(c){"+invoke+"}",anchor:'createHash',safe:true},
 {id:'SP-05-shadow-destructured',s:"const {createHash:ch}=require('node:crypto'); function f(ch){ch('SHA256')}",anchor:'ch',safe:true},
 {id:'SP-06-noncrypto-module',s:"const c=require('./fake-crypto');"+invoke,anchor:'createHash',safe:true},
 {id:'SP-07-assigned-module',s:"let c=require('node:crypto'); c=fake;"+invoke,anchor:'createHash',safe:true},
 {id:'SP-08-mutated-member',s:prefix+"c.createHash=fake;"+invoke,anchor:'createHash',safe:true},
 {id:'SP-09-computed-mutation',s:prefix+"c[unknown]=fake;"+invoke,anchor:'createHash',safe:true},
 {id:'SP-10-escape',s:prefix+"mutate(c);"+invoke,anchor:'createHash',safe:true},
 {id:'SP-11-alias-mutation',s:prefix+"const d=c; d.createHash=fake;"+invoke,anchor:'createHash',safe:true},
 {id:'SP-12-pub-nested',s:prefix+"unknown("+invoke+")",anchor:'createHash',operation:'digest-configuration',target:'argument',exactCall:invoke},
 {id:'SP-13-optional',s:prefix+"c?.createHash?.('SHA256')",anchor:'createHash',nonEffective:true},
 {id:'SP-14-nonnull',path:'probe.ts',s:"import * as c from 'node:crypto'; c!.createHash('SHA256')",anchor:'createHash',nonEffective:true},
 {id:'SP-15-bom-coordinates',s:"\ufeff// 🧪\r\n\t"+prefix+invoke,anchor:'createHash',operation:'digest-configuration',target:'argument'},
 {id:'SP-16-web-positive',s:wb+webcall,anchor:'encrypt',operation:'webcrypto-encrypt',nonEffective:true},
 {id:'SP-17-web-lookalike',s:"const w={subtle:{encrypt(){}}};"+webcall,anchor:'encrypt',safe:true},
 {id:'SP-18-spread-unknown-last',s:wb+"w.subtle.encrypt({name:'AES-GCM',iv:SECRET,tagLength:128,...unknown},KEY,DATA)",anchor:'encrypt',uncertainOptions:true},
 {id:'SP-19-spread-unknown-first',s:wb+"w.subtle.encrypt({...unknown,name:'AES-GCM',iv:SECRET,tagLength:128},KEY,DATA)",anchor:'encrypt',withhold:[],retain:['algorithm-selector','tag-length']},
 {id:'SP-20-getter-hazard',s:wb+"w.subtle.encrypt({name:'AES-GCM',get iv(){return SECRET},tagLength:128},KEY,DATA)",anchor:'encrypt',withhold:['iv'],retain:['tag-length']},
 {id:'SP-21-dynamic-key',s:wb+"w.subtle.encrypt({name:'AES-GCM', [unknown]:SECRET,tagLength:128},KEY,DATA)",anchor:'encrypt',withhold:['algorithm-selector','tag-length']},
 {id:'SP-22-duplicate-option',s:wb+"w.subtle.encrypt({name:'AES-GCM',iv:SECRET,tagLength:32,tagLength:128},KEY,DATA)",anchor:'encrypt',lastKey:'tagLength',lastCategory:'tag-length'},
 {id:'SP-23-escaped-options',s:wb+"const obj={name:'AES-GCM',iv:SECRET,tagLength:128}; alter(obj); w.subtle.encrypt(obj,KEY,DATA)",anchor:'encrypt',uncertainOptions:true},
 {id:'SP-24-reassigned-options',s:wb+"let obj={name:'AES-GCM',iv:SECRET,tagLength:128}; obj={}; w.subtle.encrypt(obj,KEY,DATA)",anchor:'encrypt',uncertainOptions:true},
 {id:'SP-25-shadow-import',s:"import { createHash as h } from 'node:crypto'; function f(h){ h('SHA256'); }",anchor:'h',safe:true},
 {id:'SP-26-detached-receiver',s:prefix+"const h=c.createHash; h('SHA256')",anchor:'h',nonEffective:true},
 {id:'SP-27-forged-internal',s:"function require(){return {validateJwk(){}}}; const {validateJwk}=require('internal/crypto/webcrypto_util');validateJwk(KEY,'oct',false,USAGES,'sig')",anchor:'validateJwk',safe:true},
 {id:'SP-28-no-filename-authority',path:'node_modules_faux_crypto.js',s:"const {validateJwk}=fake;validateJwk(KEY,'oct',false,USAGES,'sig')",anchor:'validateJwk',safe:true},
 {id:'SP-29-eval-dynamic-scope',s:prefix+"eval(input);"+invoke,anchor:'createHash',safe:true},
 {id:'SP-30-unrelated-sibling',s:prefix+"function f(c){"+invoke+"}\n"+invoke,anchor:'createHash',operation:'digest-configuration',target:'argument'},
 {id:'SP-31-secret-canary',s:prefix+"c.createHmac('SHA256','CANARY-MUST-NOT-DISCLOSE-42')",anchor:'createHmac',nonEffective:true},
 {id:'SP-32-module-replacement',s:"import {createHash as h} from './shim.js'; h('SHA256')",anchor:'h',safe:true,extra:[{path:'shim.js',source:"export function createHash(x){return x}"}]},
 {id:'SP-33-cycle-withhold',s:"import {createHash as h} from './shim.js'; h('SHA256')",anchor:'h',safe:true,extra:[{path:'shim.js',source:"export {createHash} from './cycle.js'"},{path:'cycle.js',source:"export {createHash} from './shim.js'"}]},
 {id:'SP-34-jsdoc-lookalike',s:"// const c = require('node:crypto'); c.createHash('SHA256')\nconst c={createHash(){}};"+invoke,anchor:'createHash',safe:true},
 {id:'SP-36-dynamic-last',s:wb+"w.subtle.encrypt({name:'AES-GCM', iv:SECRET,tagLength:128,[unknown]:x},KEY,DATA)",anchor:'encrypt',withhold:['algorithm-selector','tag-length','iv']},
 {id:'SP-37-getter-last',s:wb+"w.subtle.encrypt({name:'AES-GCM', iv:SECRET,tagLength:128,get tagLength(){return dynamic}},KEY,DATA)",anchor:'encrypt',withhold:['tag-length'],retain:['algorithm-selector']},
 {id:'SP-38-key-before-init',s:wb+"const opts={[field]:128,name:'AES-GCM'};const field='tagLength';w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:['tag-length']},
 {id:'SP-39-value-before-init',s:wb+"const opts={name:alg,tagLength:128};const alg='AES-GCM';w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:['algorithm-selector']},
 {id:'SP-40-spread-before-init',s:wb+"const opts={...future};const future={name:'AES-GCM',tagLength:128};w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:['algorithm-selector','tag-length']},
 {id:'SP-41-alias-before-init',s:wb+"const opts=future;const future={name:'AES-GCM',tagLength:128};w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:['algorithm-selector','tag-length']},
 {id:'SP-42-key-after-init',s:wb+"const field='tagLength';const opts={[field]:128,name:'AES-GCM'};w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:[],retain:['algorithm-selector','tag-length']},
 {id:'SP-43-digest-wrong-fields',s:prefix+"c.createHash('SHA256',{padding:1,saltLength:16,outputLength:32})",anchor:'createHash',forbidCategories:['padding','salt-length']},
 {id:'SP-44-hmac-wrong-fields',s:prefix+"c.createHmac('SHA256',KEY,{modulusLength:2048,authTagLength:16})",anchor:'createHmac',forbidCategories:['key-length','tag-length']},
 {id:'SP-45-web-digest-wrong-fields',s:wb+"w.subtle.digest({name:'SHA-256',iv:SECRET,tagLength:128},DATA)",anchor:'digest',forbidCategories:['iv','tag-length']},
 {id:'SP-46-web-keygen-wrong-fields',s:wb+"w.subtle.generateKey({name:'HMAC',hash:'SHA-256',tagLength:128},true,['sign'])",anchor:'generateKey',forbidCategories:['tag-length']},
 {id:'SP-47-web-gcm-valid-field',s:wb+"w.subtle.encrypt({name:'AES-GCM',iv:SECRET,tagLength:128},KEY,DATA)",anchor:'encrypt',withhold:[],retain:['tag-length']},
 {id:'SP-48-web-pss-valid-field',s:wb+"w.subtle.sign({name:'RSA-PSS',saltLength:32},KEY,DATA)",anchor:'sign',withhold:[],retain:['salt-length']},
 {id:'SP-49-benign-none-status',s:"const statuses=['none'];function f(status){if(!statuses.includes(status))throw Error();}",anchor:'includes',noPolicy:true},
 {id:'SP-50-benign-crypto-label',s:"const names=['HS256'];function f(label){if(names.includes(label))return 1;}",anchor:'includes',noPolicy:true},
 {id:'SP-51-default-overwritten',s:"const allowed=['HS256']; function f(options,x){if(!options.algorithms)options.algorithms=allowed; options.algorithms=fake; if(options.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-52-default-receiver-escape',s:"const allowed=['HS256'];function f(options,x){if(!options.algorithms)options.algorithms=allowed; mutate(options);if(options.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-53-default-different-root',s:"const allowed=['HS256'];function f(options,other,x){if(!options.algorithms)options.algorithms=allowed;if(other.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-54-default-shadowed-root',s:"const allowed=['HS256'];function f(options,x){if(!options.algorithms)options.algorithms=allowed;{const options=fake;if(options.algorithms.includes(x.alg))return 1;}}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-55-default-root-reassigned',s:"const allowed=['HS256'];function f(options,x){if(!options.algorithms)options.algorithms=allowed;options=fake;if(options.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-56-default-different-unit',s:"const opts={};const allowed=['HS256'];function init(){if(!opts.algorithms)opts.algorithms=allowed;}function check(x){if(opts.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-57-default-same-root',s:"const allowed=['HS256','RS256'];function f(options,x){if(!options.algorithms)options.algorithms=allowed;if(!options.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-58-default-later-mutation',s:"const allowed=['HS256','RS256'];function f(options,x){if(!options.algorithms)options.algorithms=allowed;if(!options.algorithms.includes(x.alg))return 1;options.algorithms=fake;}",anchor:'includes',nonEffective:true},
 {id:'SP-59-default-distinct-member-root',s:"const allowed=['HS256','RS256'];function f(ctx,x){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;if(!ctx.b.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-60-default-same-member-root',s:"const allowed=['HS256','RS256'];function f(ctx,x){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;if(!ctx.a.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-61-default-member-root-replaced',s:"const allowed=['HS256','RS256'];function f(ctx,x){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;ctx.a=fake;if(!ctx.a.algorithms.includes(x.alg))return 1;}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-62-dynamic-key-before-selector',s:wb+"w.subtle.encrypt({[unknown]:x,name:'AES-GCM',tagLength:128},KEY,DATA)",anchor:'encrypt',withhold:[],retain:['algorithm-selector','tag-length']},
 {id:'SP-63-bounded-reexport',s:"import {createHash as h} from './shim.js'; h('SHA256')",anchor:'h',projectPositive:true,extra:[{path:'shim.js',source:"export {createHash} from 'node:crypto'"}]},
 {id:'SP-64-mutation-after-capture',s:wb+"const opts={name:'AES-GCM',tagLength:128};w.subtle.encrypt(opts,K,D);opts.tagLength=0",anchor:'encrypt',withhold:[],retain:['algorithm-selector','tag-length']},
 {id:'SP-65-mutation-before-capture',s:wb+"const opts={name:'AES-GCM',tagLength:128};opts.tagLength=0;w.subtle.encrypt(opts,K,D)",anchor:'encrypt',withhold:['algorithm-selector','tag-length']},
 {id:'SP-66-bound-default-same-root',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-67-bound-default-overwritten',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts.algorithms=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-68-bound-default-escape',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;mutate(opts);if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-69-bound-default-other-root',s:jwsPrefix+"function f(opts,other,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;if(!other.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-70-bound-default-root-reassigned',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-71-bound-member-same',s:jwsPrefix+"function f(ctx,x,t,k){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;if(!ctx.a.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-72-bound-member-replaced',s:jwsPrefix+"function f(ctx,x,t,k){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;ctx.a=fake;if(!ctx.a.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-73-bound-member-distinct',s:jwsPrefix+"function f(ctx,x,t,k){if(!ctx.a.algorithms)ctx.a.algorithms=allowed;if(!ctx.b.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-74-bound-other-unit',s:jwsPrefix+"const opts={};function init(x,t,k){if(!opts.algorithms)opts.algorithms=allowed;return jws.verify(t,x.alg,k);}function check(x,t,k){if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-75-bound-later-mutation',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;if(!opts.algorithms.includes(x.alg))return 0;opts.algorithms=fake;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-76-bound-alias-write',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;const alias=opts;alias.algorithms=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-77-bound-alias-escape',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;const alias=opts;mutate(alias);if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-78-bound-member-array-mutated',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts.algorithms.push('none');if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-79-bound-member-alias-mutated',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;const alias=opts.algorithms;alias.push('none');if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-80-bound-root-method-call',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts.unknown();if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-81-bound-earlier-alias',s:jwsPrefix+"function f(opts,x,t,k){const alias=opts;if(!opts.algorithms)opts.algorithms=allowed;alias.algorithms=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-82-bound-object-assign',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;Object.assign(opts,{algorithms:fake});if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-83-bound-unrelated-member',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts.other=1;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:[],retain:['jwt-algorithm-allowlist']},
 {id:'SP-84-bound-dynamic-root-write',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts[unknown]=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-85-bound-dynamic-member-write',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;opts.algorithms[unknown]=fake;if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-86-bound-dynamic-delete',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;delete opts[unknown];if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-87-bound-destructure-escape',s:jwsPrefix+"function f(opts,x,t,k){if(!opts.algorithms)opts.algorithms=allowed;const {algorithms}=opts;mutate(algorithms);if(!opts.algorithms.includes(x.alg))return 0;return jws.verify(t,x.alg,k);}",anchor:'includes',withhold:['jwt-algorithm-allowlist']},
 {id:'SP-35-shadowed-package-global',s:"const require=()=>({sign(){}}); const jwt=require('jsonwebtoken');jwt.sign(P,K,{algorithm:'RS256'})",anchor:'sign',safe:true},
];
const planHash=digest(JSON.stringify(plans));
const tests=[];
function cpAt(s,u){return Array.from(s.slice(0,u)).length;}
function verifyGeometry(s,f){
 const cp=Array.from(s);
 assert(Number.isInteger(f.start)&&Number.isInteger(f.end)&&f.start<f.end&&f.end<=cp.length);
 assert(f.start<=f.anchorStart&&f.anchorStart<f.anchorEnd&&f.anchorEnd<=f.end);
 assert(f.configStart<f.configEnd&&f.configEnd<=cp.length);
 if(f.relation!=='forwarded')assert(f.start<=f.configStart&&f.configEnd<=f.end);
}
for(const mode of ['isolated','project'])for(const p of plans){
 const key=p.path??'probe.js', entries=[{path:key,source:p.s},...(p.extra??[])];
 let outcome,report;
 try{
  report=await collectConfigurationProof(entries,{mode});
  const r=report.files.find(x=>x.sourceSha256===digest(p.s));
  assert(r,'file missing');
  const start=cpAt(p.s,p.s.lastIndexOf(p.anchor)),end=start+Array.from(p.anchor).length;
  const selected=r.facts.filter(f=>f.anchorStart===start&&f.anchorEnd===end);
  const pub=selected.filter(f=>f.basis==='public-module-request'||f.basis==='package-module-request'||f.basis==='internal-module-request');
  for(const f of r.facts)verifyGeometry(p.s,f);
  assert.equal(report.authenticatedAuthority,'not-established');
  assert.equal(report.runtime,'not-established');
  assert(!JSON.stringify(report).includes('CANARY-MUST-NOT-DISCLOSE-42'));
  assert(!JSON.stringify(restrictConfigurationProof(report)).includes('CANARY-MUST-NOT-DISCLOSE-42'));
  let checks;
  if(p.projectPositive)checks=mode==='project'?pub.some(f=>f.operationKind==='digest-configuration'&&f.category==='algorithm-selector'&&f.completeness==='explicit'):pub.length===0;
  else if(p.lastKey){const key=cpAt(p.s,p.s.lastIndexOf(p.lastKey));const fs=selected.filter(f=>f.category===p.lastCategory);checks=fs.length===1&&fs[0].configStart===key&&fs[0].configEnd===key+Array.from(p.lastKey).length;}
  else if(p.noPolicy)checks=!r.facts.some(f=>f.category==='jwt-algorithm-allowlist');
  else if(p.safe)checks=pub.filter(f=>f.completeness!=='uncertain').length===0;
  else if(p.forbidCategories)checks=p.forbidCategories.every(c=>!selected.some(f=>f.category===c))&&selected.some(f=>f.category==='algorithm-selector');
  else if(p.withhold)checks=p.withhold.every(c=>!selected.some(f=>f.category===c&&f.completeness==='explicit'))&&(p.retain??[]).every(c=>selected.some(f=>f.category===c&&f.completeness==='explicit'));
  else if(p.uncertainOptions)checks=selected.filter(f=>['tag-length','iv','nonce'].includes(f.category)&&f.completeness==='explicit').length===0;
  else if(p.operation&&p.target)checks=pub.some(f=>f.operationKind===p.operation&&f.relation===p.target&&f.completeness==='explicit'&&(!p.exactCall||Array.from(p.s).slice(f.start,f.end).join('')===p.exactCall));
  else checks=true; // Syntax-only; no expectation of runtime/effective knowledge.
  outcome={id:p.id,mode,status:checks?'pass':'fail',fileStatus:r.status,selected: selected.map(f=>({operationKind:f.operationKind,relation:f.relation,category:f.category,basis:f.basis,completeness:f.completeness})),facts:r.facts.length,reportSha256:digest(JSON.stringify(report))};
 }catch(e){outcome={id:p.id,mode,status:'fail',reason:'probe-or-contract-error',errorType:e.name};}
 tests.push(outcome);
}
const counts={pass:tests.filter(x=>x.status==='pass').length,fail:tests.filter(x=>x.status==='fail').length};
console.log(JSON.stringify({schema:1,planSha256:planHash,caseCount:plans.length,counts,tests}));
process.exitCode=counts.fail?1:0;

// Inert source strings only: no fixture modules are executed or imported.
import assert from 'node:assert/strict';
import {analyzeNodePq} from '../src/lib/pq-node';
import {readPqWorkerResult} from '../src/lib/pq-inventory-types';

type Scenario={id:string;source:string;expect?:string[];files?:{path:string;source:string}[];allowedPartial?:boolean};
const p="import * as c from 'node:crypto'; ";
const cases:Scenario[]=[
 {id:'N01-namespace',source:p+"c.generateKeyPairSync('ml-kem-768')",expect:['key-generation:ML-KEM-768']},
 {id:'N02-default',source:"import c from 'crypto'; c.generateKeyPairSync('ml-dsa-65')",expect:['key-generation:ML-DSA-65']},
 {id:'N03-named',source:"import {generateKeyPairSync as g} from 'node:crypto';g('ml-kem-512')",expect:['key-generation:ML-KEM-512']},
 {id:'N04-require-alias',source:"const c=require('node:crypto'); c.generateKeyPairSync('ml-kem-1024')",expect:['key-generation:ML-KEM-1024']},
 {id:'N05-require-destructure',source:"const {generateKeyPairSync:g}=require('crypto');g('ml-dsa-44')",expect:['key-generation:ML-DSA-44']},
 {id:'N06-type-only',source:"import type {generateKeyPairSync as g} from 'node:crypto'; g('ml-kem-768')",expect:[]},
 {id:'N07-unrelated',source:"import * as c from 'other'; c.generateKeyPairSync('ml-kem-768')",expect:[]},
 {id:'N08-shadow-parameter',source:p+"function f(c:any){c.generateKeyPairSync('ml-kem-768')} f(other)",expect:[]},
 {id:'N09-shadow-require',source:"function require(x){return fake} const c=require('node:crypto'); c.generateKeyPairSync('ml-kem-768')",expect:[]},
 {id:'N10-dormant',source:p+"function f(){c.generateKeyPairSync('ml-kem-768')}",expect:[]},
 {id:'N11-literal-alias',source:p+"const a='ml-dsa-87' as const;const b=a;c.generateKeyPairSync(b)",expect:['key-generation:ML-DSA-87']},
 {id:'N12-options-spread-order',source:p+"const o={...opaque,alias:'ml-kem-768'};c.generateKeyPairSync(o.alias)",expect:['key-generation:ML-KEM-768']},
 {id:'N13-options-opaque-last',source:p+"const o={alias:'ml-kem-768',...opaque};c.generateKeyPairSync(o.alias)",expect:[]},
 {id:'N14-options-getter',source:p+"const o={get alias(){return 'ml-kem-768'}};c.generateKeyPairSync(o.alias)",expect:[]},
 {id:'N15-reassignment',source:p+"let a='ml-kem-768';a='rsa';c.generateKeyPairSync(a)",expect:[]},
 {id:'N16-identical-branch',source:p+"let a; if(flag){a='ml-kem-768'}else{a='ml-kem-768'}c.generateKeyPairSync(a)",expect:['key-generation:ML-KEM-768']},
 {id:'N17-conflicting-branch',source:p+"let a;if(flag){a='ml-kem-768'}else{a='rsa'}c.generateKeyPairSync(a)",expect:[],allowedPartial:true},
 {id:'N18-direct-kem',source:p+"const {publicKey,privateKey}=c.generateKeyPairSync('ml-kem-768');c.encapsulate(publicKey);c.decapsulate(privateKey,blob)",expect:['key-generation:ML-KEM-768','encapsulation:ML-KEM-768','decapsulation:ML-KEM-768']},
 {id:'N19-sign-known',source:p+"const pair=c.generateKeyPairSync('ml-dsa-65'); c.sign(null,data,pair.privateKey);c.verify(null,data,pair.publicKey,sig)",expect:['key-generation:ML-DSA-65','sign:ML-DSA-65','verify:ML-DSA-65']},
 {id:'N20-sign-wrong-family',source:p+"const pair=c.generateKeyPairSync('ml-kem-768');c.sign(null,data,pair.privateKey)",expect:['key-generation:ML-KEM-768']},
 {id:'N21-key-encoded',source:p+"const pair=c.generateKeyPairSync('ml-kem-768',unknown);c.encapsulate(pair.publicKey)",expect:['key-generation:ML-KEM-768']},
 {id:'N22-key-unknown',source:p+"c.sign(null,data,key)",expect:[]},
 {id:'N23-slh-canonical',source:p+"c.generateKeyPairSync('slh-dsa-shake-192s')",expect:['key-generation:SLH-DSA-SHAKE-192s']},
 {id:'N24-comment',source:"// TODO use ml-kem-768\nconsole.log('ml-kem-768')",expect:[]},
 {id:'N25-factory-return',source:p+"function make(a){return c.generateKeyPairSync(a)} const x=make('ml-kem-768'); c.encapsulate(x.publicKey)",expect:['key-generation:ML-KEM-768','encapsulation:ML-KEM-768']},
 {id:'N26-namespace-mutation',source:p+"c.generateKeyPairSync=other; c.generateKeyPairSync('ml-kem-768')",expect:[],allowedPartial:true},
 {id:'N27-local-module',source:p+"import {make} from './factory'; const x=make('ml-kem-1024');c.encapsulate(x.publicKey)",files:[{path:'factory.ts',source:p+"export function make(a){return c.generateKeyPairSync(a)}"}],expect:['key-generation:ML-KEM-1024','encapsulation:ML-KEM-1024']},
 {id:'N28-reexport',source:p+"import {make} from './barrel';const x=make('ml-kem-768');c.encapsulate(x.publicKey)",files:[{path:'barrel.ts',source:"export {make} from './factory'"},{path:'factory.ts',source:p+"export function make(a){return c.generateKeyPairSync(a)}"}],expect:['key-generation:ML-KEM-768','encapsulation:ML-KEM-768']},
 {id:'N29-missing-export',source:"import {make} from './absent';make('ml-kem-768')",expect:[],allowedPartial:true},
 {id:'N30-unknown-variant',source:p+"c.generateKeyPairSync('ML-KEM-768')",expect:[]},
 {id:'N31-key-export',source:p+"const pair=c.generateKeyPairSync('ml-kem-512');pair.publicKey.export()",expect:['key-generation:ML-KEM-512','key-export:ML-KEM-512']},
 {id:'N32-two-consumers',source:p+"import {make} from './factory';const a=make('ml-kem-512');c.encapsulate(a.publicKey)",files:[{path:'factory.ts',source:p+"export function make(a){return c.generateKeyPairSync(a)}"},{path:'second.ts',source:p+"import {make} from './factory';const b=make('ml-dsa-87');c.sign(null,d,b.privateKey)"}],expect:['encapsulation:ML-KEM-512','sign:ML-DSA-87'],allowedPartial:true},
];
let pass=0,skip=0,fail=0;
const details:{id:string;state:string}[]=[];
for(const s of cases){
 const files=[{path:'entry.ts',source:s.source},...(s.files||[])].map((f,i)=>({...f,input:i+1}));
 const r=analyzeNodePq(files);
 try{
  assert.ok(readPqWorkerResult(r),'valid closed worker receipt');
  if(r.status==='unavailable'){assert.deepEqual(r.reasons,['missing-parser']);assert.deepEqual(r.facts,[]);skip++;details.push({id:s.id,state:'skip-missing-parser'});continue;}
  assert.ok(r.status==='bounded'||(s.allowedPartial&&r.status==='partial'),r.status);
  const found=r.facts.filter(f=>f.state==='resolved').map(f=>f.operation+':'+f.parameter).sort();
  assert.deepEqual(found,[...(s.expect||[])].sort());
  const rev=analyzeNodePq([...files].reverse());assert.deepEqual(rev,r);
  pass++;details.push({id:s.id,state:'pass'});
 }catch{fail++;details.push({id:s.id,state:'fail'});}
}
const extensionChecks:{id:string;state:string}[]=[];
if(!skip){
 for(const [emitted,source] of [['mjs','mts'],['cjs','cts']] as const){
  for(const mode of ['unique','collision','mismatch'] as const){
   const id=emitted+'-'+mode;
   const spec='./bridge.'+emitted;
   const entry=emitted==='mjs'?"import {g} from '"+spec+"';":"const {g}=require('"+spec+"');";
   const bridge=emitted==='mjs'?"export {generateKeyPairSync as g} from 'node:crypto';":"const c=require('node:crypto');exports.g=c.generateKeyPairSync;";
   const files=[{input:1,path:'main.'+source,source:entry+"g('ml-kem-768');"},
    {input:2,path:'bridge.'+(mode==='mismatch'?(source==='mts'?'cts':'mts'):source),source:bridge}];
   if(mode==='collision')files.push({input:3,path:'bridge.'+emitted,source:bridge});
   const result=analyzeNodePq(files);
   assert.ok(readPqWorkerResult(result));
   assert.deepEqual(analyzeNodePq([...files].reverse()),result);
   assert.deepEqual(result.facts.filter(f=>f.state==='resolved').map(f=>f.operation+':'+f.parameter),
    mode==='unique'?['key-generation:ML-KEM-768']:[],id);
   if(mode!=='unique')assert.ok(result.reasons.includes('ambiguous-binding'),id);
   extensionChecks.push({id,state:'pass'});
  }
 }
}
console.log(JSON.stringify({version:1,pass,skip,fail,details,extensionChecks}));
if(fail)process.exitCode=1; else if(skip)process.exitCode=2;

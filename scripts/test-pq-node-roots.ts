// Inert source strings only; provider APIs and fixture code are never executed.
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {createNodeProjectResolver,validateNodeProjectConfig,type NodeProjectConfig,type NodeResolution} from '../src/lib/pq-node-roots';
import {analyzeNodePq} from '../src/lib/pq-node';
import {readPqWorkerResult} from '../src/lib/pq-inventory-types';
const base=():NodeProjectConfig=>({roots:['.'],aliases:{},packages:{}});
const ali=(aliases:NodeProjectConfig['aliases'],roots=['.']):NodeProjectConfig=>({roots,aliases,packages:{}});
const pkg=(packages:NodeProjectConfig['packages']):NodeProjectConfig=>({roots:['.'],aliases:{},packages});
const local=(path:string):NodeResolution=>({status:'resolved',origin:'local',path});
const native:NodeResolution={status:'resolved',origin:'node-crypto'};
const state=(status:NodeResolution['status']):NodeResolution=>({status});
type Pure={id:string;paths:string[];specifier:string;expected:NodeResolution;config?:NodeProjectConfig;from?:string;incomplete?:boolean};
const tests:Pure[]=[
 {id:'NR01-mjs-unique',paths:['app.ts','lib.mts'],specifier:'./lib.mjs',expected:local('lib.mts')},
 {id:'NR02-mjs-collision',paths:['app.ts','lib.mts','lib.mjs'],specifier:'./lib.mjs',expected:state('ambiguous')},
 {id:'NR03-mjs-mismatch',paths:['app.ts','lib.ts'],specifier:'./lib.mjs',expected:state('missing')},
 {id:'NR04-cjs-unique',paths:['app.ts','lib.cts'],specifier:'./lib.cjs',expected:local('lib.cts')},
 {id:'NR05-cjs-collision',paths:['app.ts','lib.cts','lib.cjs'],specifier:'./lib.cjs',expected:state('ambiguous')},
 {id:'NR06-cjs-mismatch',paths:['app.ts','lib.mts'],specifier:'./lib.cjs',expected:state('missing')},
 {id:'NR07-js-unique',paths:['app.ts','lib.ts'],specifier:'./lib.js',expected:local('lib.ts')},
 {id:'NR08-js-collision',paths:['app.ts','lib.ts','lib.js'],specifier:'./lib.js',expected:state('ambiguous')},
 {id:'NR09-js-tsx-collision',paths:['app.ts','lib.ts','lib.tsx'],specifier:'./lib.js',expected:state('ambiguous')},
 {id:'NR10-index',paths:['app.ts','lib/index.ts'],specifier:'./lib',expected:local('lib/index.ts')},
 {id:'NR11-index-collision',paths:['app.ts','lib/index.ts','lib.ts'],specifier:'./lib',expected:state('ambiguous')},
 {id:'NR12-explicit-ts',paths:['app.ts','lib.ts','lib.js'],specifier:'./lib.ts',expected:local('lib.ts')},
 {id:'NR13-declaration-only',paths:['app.ts','lib.d.ts'],specifier:'./lib.js',expected:state('unsupported')},
 {id:'NR14-exact-alias',paths:['app.ts','src/lib.ts'],specifier:'@lib',config:ali({'@lib':['src/lib']},['src']),expected:local('src/lib.ts')},
 {id:'NR15-wildcard',paths:['app.ts','src/foo/bar.ts'],specifier:'@/foo/bar',config:ali({'@/*':['src/*']},['src']),expected:local('src/foo/bar.ts')},
 {id:'NR16-overlap-alias',paths:['app.ts','src/foo.ts'],specifier:'@/foo',config:ali({'@/*':['src/*'],'@/foo':['src/foo']}),expected:state('ambiguous')},
 {id:'NR17-two-targets',paths:['app.ts','src/foo.ts','alt/foo.ts'],specifier:'@/foo',config:ali({'@/*':['src/*','alt/*']}),expected:state('ambiguous')},
 {id:'NR18-visible-missing-target',paths:['app.ts','src/foo.ts'],specifier:'@/foo',config:ali({'@/*':['src/*','alt/*']}),expected:state('ambiguous')},
 {id:'NR19-both-missing',paths:['app.ts'],specifier:'@/foo',config:ali({'@/*':['src/*','alt/*']}),expected:state('missing')},
 {id:'NR20-no-alias-config',paths:['app.ts','src/foo.ts'],specifier:'@/foo',expected:state('unsupported')},
 {id:'NR21-shadow-bare-crypto',paths:['app.ts','src/crypto.ts'],specifier:'crypto',config:ali({crypto:['src/crypto']}),expected:local('src/crypto.ts')},
 {id:'NR22-node-crypto-invariant',paths:['app.ts','src/crypto.ts'],specifier:'node:crypto',config:ali({crypto:['src/crypto']}),expected:native},
 {id:'NR23-shadow-crypto-missing',paths:['app.ts'],specifier:'crypto',config:ali({crypto:['src/crypto']}),expected:state('missing')},
 {id:'NR24-local-name-not-shadow',paths:['app.ts','crypto.ts'],specifier:'crypto',expected:native},
 {id:'NR25-runtime-package',paths:['app.ts','pkg/index.ts'],specifier:'@local/pkg',config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'runtime'}}),expected:local('pkg/index.ts')},
 {id:'NR26-type-package',paths:['app.ts','pkg/index.d.ts'],specifier:'@local/pkg',config:pkg({'@local/pkg':{entry:'pkg/index.d.ts',kind:'type-only'}}),expected:state('unsupported')},
 {id:'NR27-browser-package',paths:['app.ts','pkg/index.ts'],specifier:'@local/pkg',config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'browser'}}),expected:state('unsupported')},
 {id:'NR28-development-package',paths:['app.ts','pkg/index.ts'],specifier:'@local/pkg',config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'development'}}),expected:state('unsupported')},
 {id:'NR29-ambiguous-package',paths:['app.ts','pkg/index.ts'],specifier:'@local/pkg',config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'ambiguous'}}),expected:state('ambiguous')},
 {id:'NR30-package-alias-conflict',paths:['app.ts','pkg/index.ts'],specifier:'crypto',config:{roots:['.'],aliases:{crypto:['pkg/index.ts']},packages:{crypto:{entry:'pkg/index.ts',kind:'runtime'}}},expected:state('ambiguous')},
 {id:'NR31-escape',paths:['app.ts'],specifier:'../irrelevant',expected:state('out-of-scope')},
 {id:'NR32-traversal-target',paths:['app.ts'],specifier:'@/foo',config:ali({'@/*':['../secret/*']}),expected:state('malformed')},
 {id:'NR33-root-overlap',paths:['app.ts'],specifier:'node:crypto',config:ali({},['src','src/sub']),expected:state('malformed')},
 {id:'NR34-root-case',paths:['app.ts'],specifier:'node:crypto',config:ali({},['src','SRC']),expected:state('malformed')},
 {id:'NR35-index-case',paths:['app.ts','lib.ts','LIB.ts'],specifier:'./lib',expected:state('ambiguous')},
 {id:'NR36-incomplete',paths:['app.ts','lib.ts'],specifier:'./lib',incomplete:true,expected:state('excluded')},
 {id:'NR37-incomplete-node-builtin',paths:['app.ts'],specifier:'node:crypto',incomplete:true,expected:native},
 {id:'NR38-node-modules-excluded',paths:['app.ts','node_modules/lib.ts'],specifier:'node:crypto',expected:state('ambiguous')},
 {id:'NR39-missing-caller',paths:['app.ts'],from:'missing.ts',specifier:'node:crypto',expected:state('out-of-scope')},
 {id:'NR40-invalid-extension',paths:['app.ts','lib.ts'],specifier:'./lib.css',expected:state('unsupported')},
 {id:'NR41-root-index',paths:['app.ts','index.ts'],specifier:'./',expected:local('index.ts')},
 {id:'NR42-wildcard-traversal',paths:['app.ts','src/lib.ts'],specifier:'@/../lib',config:ali({'@/*':['src/*']}),expected:state('unsupported')},
 {id:'NR43-node-prefix-unmappable',paths:['app.ts'],specifier:'node:crypto',config:ali({'node:crypto':['lib.ts']}),expected:state('malformed')},
 {id:'NR44-alias-case-conflict',paths:['app.ts'],specifier:'@/foo',config:ali({'@X/*':['src/*'],'@x/*':['src/*']}),expected:state('malformed')},
 {id:'NR49-incomplete-bare-crypto',paths:['app.ts'],specifier:'crypto',incomplete:true,expected:state('excluded')},
 {id:'NR45-unselected-package-subpath',paths:['app.ts','pkg/index.ts'],specifier:'@local/pkg/subpath',config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'runtime'}}),expected:state('unsupported')},
];
type Parser={id:string;files:{path:string;source:string}[];expected:string[];config?:NodeProjectConfig;partial?:boolean};
const p="import * as c from 'node:crypto';";
const g="export const g=()=>c.generateKeyPairSync('ml-kem-768');";
const f=(path:string,source:string)=>({path,source});
const call="const x=g();";
const parsers:Parser[]=[
 {id:'NB01-relative-mjs',files:[f('a.ts',"import {g} from './lib.mjs';"+call),f('lib.mts',p+g)],expected:['key-generation:ML-KEM-768']},
 {id:'NB02-extension-collision',files:[f('a.ts',"import {g} from './lib.mjs';"+call),f('lib.mts',p+g),f('lib.mjs',"export const g=()=>other;")],expected:[],partial:true},
 {id:'NB03-exact-alias',files:[f('a.ts',"import {g} from '@lib';"+call),f('src/lib.ts',p+g)],config:ali({'@lib':['src/lib']},['src']),expected:['key-generation:ML-KEM-768']},
 {id:'NB04-wildcard-alias',files:[f('a.ts',"import {g} from '@/lib';"+call),f('src/lib.ts',p+g)],config:ali({'@/*':['src/*']},['src']),expected:['key-generation:ML-KEM-768']},
 {id:'NB05-alias-overlap',files:[f('a.ts',"import {g} from '@/lib';"+call),f('src/lib.ts',p+g)],config:ali({'@/*':['src/*'],'@/lib':['src/lib']},['src']),expected:[],partial:true},
 {id:'NB06-local-bare-shadow',files:[f('a.ts',"import {generateKeyPairSync as g} from 'crypto';g('ml-kem-768')"),f('src/crypto.ts',"export const generateKeyPairSync=()=>other;")],config:ali({crypto:['src/crypto']}),expected:[]},
 {id:'NB07-node-crypto-invariant',files:[f('a.ts',"import {generateKeyPairSync as g} from 'node:crypto';g('ml-kem-768')"),f('src/crypto.ts',"export const generateKeyPairSync=()=>other;")],config:ali({crypto:['src/crypto']}),expected:['key-generation:ML-KEM-768']},
 {id:'NB08-explicit-package',files:[f('a.ts',"import {g} from '@local/pkg';"+call),f('pkg/index.ts',p+g)],config:pkg({'@local/pkg':{entry:'pkg/index.ts',kind:'runtime'}}),expected:['key-generation:ML-KEM-768']},
 {id:'NB09-type-package',files:[f('a.ts',"import {g} from '@local/pkg';"+call),f('pkg/index.d.ts',"export declare const g: any;")],config:pkg({'@local/pkg':{entry:'pkg/index.d.ts',kind:'type-only'}}),expected:[],partial:true},
 {id:'NB10-namespace-reexport',files:[f('a.ts',"import {crypto} from './barrel';crypto.generateKeyPairSync('ml-kem-768')"),f('barrel.ts',"export * as crypto from 'node:crypto';")],expected:['key-generation:ML-KEM-768']},
 {id:'NB11-anonymous-default',files:[f('a.ts',"import g from './factory';"+call),f('factory.ts',p+"export default function(){return c.generateKeyPairSync('ml-kem-768')}")],expected:['key-generation:ML-KEM-768']},
 {id:'NB12-cjs-object',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');module.exports={g:()=>c.generateKeyPairSync('ml-kem-768')}")],expected:['key-generation:ML-KEM-768']},
 {id:'NB13-cjs-direct-callable',files:[f('a.cjs',"const g=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');module.exports=()=>c.generateKeyPairSync('ml-kem-768')")],expected:['key-generation:ML-KEM-768']},
 {id:'NB14-cjs-property',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');module.exports.g=()=>c.generateKeyPairSync('ml-kem-768')")],expected:['key-generation:ML-KEM-768']},
 {id:'NB15-cjs-shadow',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');const module={exports:{}};module.exports.g=()=>c.generateKeyPairSync('ml-kem-768')")],expected:[],partial:true},
 {id:'NB16-cjs-mutated',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');module.exports={g:()=>c.generateKeyPairSync('ml-kem-768')};module.exports.g=other;")],expected:[],partial:true},
 {id:'NB17-cjs-cycle',files:[f('a.cjs',"const g=require('./factory.cjs');g()"),f('factory.cts',"const x=require('./a.cjs');module.exports=x")],expected:[],partial:true},
 {id:'NB18-star-unknown',files:[f('a.ts',"import {g} from './barrel';g()"),f('barrel.ts',"export * from './factory';"),f('factory.ts',p+g)],expected:[],partial:true},
 {id:'NB19-tuple-return',files:[f('a.ts',p+"function keys(){const x=c.generateKeyPairSync('ml-kem-768');return [x.publicKey,x.privateKey]}const [pub,priv]=keys();c.encapsulate(pub);c.decapsulate(priv,blob)")],expected:['key-generation:ML-KEM-768','encapsulation:ML-KEM-768','decapsulation:ML-KEM-768']},
 {id:'NB20-callback',files:[f('a.ts',p+"c.generateKeyPair('ml-kem-768',{},(err,pub,priv)=>{c.encapsulate(pub); c.decapsulate(priv,blob);})")],expected:['key-generation:ML-KEM-768','encapsulation:ML-KEM-768','decapsulation:ML-KEM-768']},
 {id:'NB21-callback-encoded',files:[f('a.ts',p+"c.generateKeyPair('ml-kem-768',opts,(err,pub,priv)=>c.encapsulate(pub))")],expected:['key-generation:ML-KEM-768'],partial:true},
 {id:'NB22-reassigned-import',files:[f('a.ts',"import {generateKeyPairSync as g} from 'node:crypto';g=other;g('ml-kem-768')")],expected:[],partial:true},
 {id:'NB23-type-export-only',files:[f('a.ts',"import type {g} from './factory';g('ml-kem-768')"),f('factory.ts',"export type {g} from 'node:crypto'")],expected:[]},
 {id:'NB25-broken-emitted-file',files:[f('a.ts',"import {g} from './lib.js';g()"),f('lib.ts',p+g),f('lib.js',"const broken = ;")],expected:[],partial:true},
 {id:'NB26-mjs-mismatch',files:[f('a.ts',"import {g} from './lib.mjs';g()"),f('lib.cts',p+g)],expected:[],partial:true},
 {id:'NB27-cjs-collision',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.cts',"const c=require('node:crypto');exports.g=()=>c.generateKeyPairSync('ml-kem-768')"),f('factory.cjs',"exports.g=()=>other")],expected:[],partial:true},
 {id:'NB28-cjs-mismatch',files:[f('a.cjs',"const {g}=require('./factory.cjs');g()"),f('factory.mts',p+g)],expected:[],partial:true},
 {id:'NB29-unbound-eval',files:[f('a.ts',p+"eval(unknown);c.generateKeyPairSync('ml-kem-768')")],expected:[],partial:true},
 {id:'NB24-unrelated-tuple',files:[f('a.ts',p+"function x(){return [other,other]}const [pub,priv]=x();c.encapsulate(pub)")],expected:[]},
];
type CaseResult={id:string;status:'pass'|'fail'|'skip';fidelity:'native-pure-resolver'|'native-node-parser'};
const results:CaseResult[]=[];
for(const c of tests){
 const run=(paths:string[])=>createNodeProjectResolver(paths,c.config||base(),c.incomplete).resolve(c.from||'app.ts',c.specifier);
 try{assert.deepEqual(run(c.paths),c.expected);assert.deepEqual(run([...c.paths].reverse()),c.expected);
  results.push({id:c.id,status:'pass',fidelity:'native-pure-resolver'});
 }catch{results.push({id:c.id,status:'fail',fidelity:'native-pure-resolver'});}
}
function extra(id:string,fn:()=>void){
 try{fn();results.push({id,status:'pass',fidelity:'native-pure-resolver'});}
 catch{results.push({id,status:'fail',fidelity:'native-pure-resolver'});}
}
extra('NR46-accessor-config',()=>{
 let invoked=false;const invalid=Object.defineProperty({roots:['.'],packages:{}},'aliases',{get(){invoked=true;return {}},enumerable:true});
 assert.equal(validateNodeProjectConfig(invalid),false);assert.equal(invoked,false);
});
extra('NR47-budget-recovery',()=>{
 const r=createNodeProjectResolver(['app.ts','lib.ts'],base());for(let i=0;i<4096;i++)assert.deepEqual(r.resolve('app.ts','./lib'),local('lib.ts'));
 assert.deepEqual(r.resolve('app.ts','./lib'),state('limit'));assert.equal(r.stats().cacheHits,4095);
 assert.deepEqual(createNodeProjectResolver(['app.ts','lib.ts'],base()).resolve('app.ts','./lib'),local('lib.ts'));
});
extra('NR48-overlimit-files',()=>{assert.equal(createNodeProjectResolver(Array.from({length:129},(_,i)=>'s'+i+'.ts'),base()).resolve('app.ts','node:crypto').status,'limit')});
for(const c of parsers){
 const inputs=c.files.map((x,i)=>({...x,input:i+1}));
 try{
  const result=analyzeNodePq(inputs,c.config||base());assert.ok(readPqWorkerResult(result));
  if(result.status==='unavailable'){
   assert.deepEqual(result.reasons,['missing-parser']);assert.deepEqual(result.facts,[]);
   results.push({id:c.id,status:'skip',fidelity:'native-node-parser'});continue;
  }
  assert.ok(result.status==='bounded'||c.partial&&result.status==='partial');
  assert.deepEqual(result.facts.filter(x=>x.state==='resolved').map(x=>x.operation+':'+x.parameter).sort(),[...c.expected].sort());
  assert.deepEqual(analyzeNodePq([...inputs].reverse(),c.config||base()),result);
  results.push({id:c.id,status:'pass',fidelity:'native-node-parser'});
 }catch{results.push({id:c.id,status:'fail',fidelity:'native-node-parser'});}
}
type TimedStats = ReturnType<ReturnType<typeof createNodeProjectResolver>["stats"]> & {ms:number};
const benchmark:{files:number;runs:TimedStats[]}[]=[];
for(const files of [8,32,128]){
 const names=['app.ts',...Array.from({length:files-1},(_,i)=>'src/m'+i+'.ts')];
 const runs:TimedStats[]=[];
 for(let repeat=0;repeat<3;repeat++){
  const start=performance.now(),r=createNodeProjectResolver(names,ali({'@/*':['src/*']}));
  for(let i=0;i<files-1;i++)for(let j=0;j<3;j++)assert.equal(r.resolve('app.ts','@/m'+i).status,'resolved');
  runs.push({ms:Math.round((performance.now()-start)*1000)/1000,...r.stats()});
 }
 benchmark.push({files,runs});
}
results.sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0);
const pass=results.filter(x=>x.status==='pass').length,skip=results.filter(x=>x.status==='skip').length,fail=results.filter(x=>x.status==='fail').length;
console.log(JSON.stringify({version:1,pass,fail,skip,results,benchmark}));
if(fail)process.exitCode=1;else if(skip)process.exitCode=2;

// Offline developer verification. Fixture source is parsed, never executed.
// Cache demonstration is an intermediate synthetic suite only, not a product,
// final replay or release cache.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync,readdirSync,statSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {collectRecoveryFacts} from '../src/lib/recovery-inventory.mjs';
const require=createRequire(import.meta.url);
const ts=require('typescript'),Ajv=require('ajv');
const hash=v=>createHash('sha256').update(v).digest('hex');
const python=process.argv[2];
const fixtures=[
  {id:'p',group:'local',path:'example.py',source:'import hashlib\nresult=hashlib.sha256(payload)\n',language:'python'},
  {id:'j',group:'local',path:'example.js',source:'import {createHash} from "node:crypto";\nconst h=createHash("sha256");',language:'javascript'},
  {id:'n',group:'local',path:'ordinary.js',source:'const createHash = n=>n; createHash("sha256");',language:'javascript'},
];
const cold=async e=>{
  const p=spawnSync(process.execPath,[fileURLToPath(import.meta.url),python,'--one',JSON.stringify(e)],{encoding:'utf8',timeout:20000,maxBuffer:8*1024*1024});
  assert.equal(p.status,0);return JSON.parse(p.stdout);
};
if(process.argv[3]==='--one'){
 const result=await collectRecoveryFacts([JSON.parse(process.argv[4])],{python,mode:'isolated'});
 console.log(JSON.stringify(result.files[0]));
}else{
 const tests={};
 const check=(id,fn)=>{fn();tests[id]='pass';};
 check('toolchain-ts',()=>{assert.equal(ts.createSourceFile('x.js','const x=1',ts.ScriptTarget.Latest,true).parseDiagnostics.length,0);assert.ok(ts.createSourceFile('x.js','const x=',ts.ScriptTarget.Latest,true).parseDiagnostics.length>0);});
 const validator=new Ajv().compile({type:'object',properties:{a:{type:'number'}},required:['a'],additionalProperties:false});
 check('toolchain-ajv',()=>{assert.ok(validator({a:1}));assert.ok(!validator({a:'1'}));assert.ok(!validator({a:1,b:2}));});
 const st=performance.now();const baseline=[];for(const e of fixtures)baseline.push(await cold(e));const coldMs=performance.now()-st;
 const wt=performance.now(),warm=(await collectRecoveryFacts(fixtures,{python,mode:'isolated'})).files,warmMs=performance.now()-wt;
 check('cold-warm-parity',()=>{assert.deepEqual(warm,baseline);assert.ok(warm[0].facts.length>0);assert.ok(warm[1].facts.length>0);assert.equal(warm[2].facts.length,0);});
 const ab=(await collectRecoveryFacts([fixtures[0],fixtures[2],{...fixtures[0],id:'p2',path:'again.py'}],{python,mode:'isolated'})).files;
 check('warm-a-b-a',()=>{assert.deepEqual(ab[0],warm[0]);assert.equal(ab[2].status,warm[0].status);assert.deepEqual(ab[2].facts.map(({id,...f})=>f),warm[0].facts.map(({id,...f})=>f));assert.deepEqual(ab[1],warm[2]);});
 const cap=(await collectRecoveryFacts([fixtures[0]],{mode:'isolated'})).files[0];
 check('missing-python',()=>{assert.equal(cap.status,'unavailable');assert.equal(cap.facts.length,0);});
 // Conservative intermediate cache scope: hash all source/library and bundled
 // dependency bytes and relevant schema/runner bytes. Runtime, options,
 // fixture bytes and separately supplied oracle digest are distinct.
 const files=[];
 function walk(dir){for(const f of readdirSync(dir).sort()){const p=dir+'/'+f;if(statSync(p).isDirectory())walk(p);else files.push([p,hash(readFileSync(p))]);}}
 for(const dir of ['src','node_modules','schemas'])walk(dir);
 const sourceDigest=hash(JSON.stringify(files));
 const runtime={node:process.version,platform:process.platform,arch:process.arch,typescript:ts.version,ajv:require('ajv/package.json').version,python:spawnSync(python,['--version'],{encoding:'utf8'}).stdout.trim()};
 const key=(fixture,oracle,override={})=>hash(JSON.stringify({sourceDigest,runner:hash(readFileSync(fileURLToPath(import.meta.url))),runtime,mode:'isolated',fixture,oracle,...override}));
 const k0=key(fixtures[0],'oracle-A');
 check('cache-fixture-invalidation',()=>assert.notEqual(key({...fixtures[0],source:fixtures[0].source+'\n# edit'},'oracle-A'),k0));
 check('cache-oracle-invalidation',()=>assert.notEqual(key(fixtures[0],'oracle-B'),k0));
 check('cache-dependency-invalidation',()=>assert.notEqual(key(fixtures[0],'oracle-A',{sourceDigest:'changed'}),k0));
 check('cache-runtime-invalidation',()=>assert.notEqual(key(fixtures[0],'oracle-A',{runtime:{...runtime,node:'changed'}}),k0));
 const cache=new Map();let launches=0,hits=0;
 const sequence=[fixtures[0],fixtures[1],fixtures[0],fixtures[2],fixtures[1],fixtures[0]];
 const ut=performance.now();
 for(const e of sequence)assert.deepEqual(await cold(e),baseline[fixtures.indexOf(e)]);
 const uncachedMs=performance.now()-ut;
 const ct=performance.now();
 for(const e of sequence){
  const k=key(e,'oracle-A');let result;
  if(cache.has(k)){hits++;result=cache.get(k);}else{launches++;result=await cold(e);cache.set(k,result);}
  assert.deepEqual(result,baseline[fixtures.indexOf(e)]);
 }
 const cachedMs=performance.now()-ct;
 check('cache-reuse',()=>assert.equal(hits,3));
 console.log(JSON.stringify({tests,runtime,sourceDigest,coldMs,warmMs,cachedMs,uncachedMs,measurementNote:'separate cold processes; timings subject to host contention; launch savings exact',coldHostLaunches:3,warmHostLaunches:1,intermediateRequests:6,intermediateLaunches:launches,intermediateHits:hits}));
}

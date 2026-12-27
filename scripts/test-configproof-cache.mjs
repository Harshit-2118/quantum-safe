// Exploratory batch-cache experiment, not a product or final acceptance cache.
import {createHash} from 'node:crypto';
import {readFileSync,readdirSync} from 'node:fs';
import {performance} from 'node:perf_hooks';
import assert from 'node:assert/strict';
import ts from 'typescript';
import {scanConfigurationProof} from '../src/lib/configproof-analyzer.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');
const root=new URL('../',import.meta.url);
// Conservative closure: all scoped source-library and schema bytes, plus
// command and experiment suite bytes. No user input is enumerated.
function walk(url,prefix){
 const files=[];
 for(const e of readdirSync(url,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){
  if(e.isSymbolicLink())throw Error('unknown dependency scope');
  if(e.isDirectory())files.push(...walk(new URL(e.name+'/',url),prefix+e.name+'/'));
  else if(e.isFile())files.push(prefix+e.name);
 }
 return files;
}
const paths=[...walk(new URL('src/lib/',root),'src/lib/'),...walk(new URL('schemas/',root),'schemas/'),'scripts/recovery-inventory.mjs','scripts/test-configproof-cache.mjs'].sort();
const hashes=paths.map(p=>[p,sha(readFileSync(new URL(p,root)))]);
const schemaSha=sha(readFileSync(new URL('schemas/configproof-v1.schema.json',root)));
const env={runtime:process.version,platform:process.platform,architecture:process.arch,parser:ts.version,tool:sha(JSON.stringify(hashes)),schema:schemaSha,oracle:'exploration-v1',flags:'readonly-no-target'};
const srcA="import {createHash} from 'node:crypto'; createHash('sha256');";
const srcB="import {createHmac} from 'node:crypto'; createHmac('sha256', key);";
let calls=0,hit=0;const cache=new Map(),results=[];
const eq=(a,b)=>assert.deepEqual(a,b);
function key(src,mode,graph,meta=env){
 return sha(JSON.stringify([sha(src),mode,[...graph].sort(([a],[b])=>a.localeCompare(b)).map(([p,s])=>[p,sha(s)]),meta.runtime,meta.platform,meta.architecture,meta.parser,meta.tool,meta.schema,meta.oracle,meta.flags]));
}
function compute(src,mode='isolated',graph=new Map(),meta=env,useCache=true){
 const k=key(src,mode,graph,meta);
 if(useCache&&cache.has(k)){hit++;return cache.get(k);}
 calls++;
 const report=scanConfigurationProof(src,'javascript',{mode,modulePath:'demo.js',moduleSources:graph});
 if(useCache){if(cache.size>=8)cache.delete(cache.keys().next().value);cache.set(k,report);}
 return report;
}
function test(id,fn){try{fn();results.push({id,state:'pass'});}catch{results.push({id,state:'fail'});}}
const t0=performance.now(),rss0=process.memoryUsage().rss;
const a=compute(srcA),b=compute(srcB),t1=performance.now();
test('A-B-A',()=>eq(a,compute(srcA)));
const t2=performance.now();
test('distinct-sources',()=>assert.notEqual(key(srcA,'isolated',new Map()),key(srcB,'isolated',new Map())));
test('cache-hit-native-invocations',()=>{eq(calls,2);eq(hit,1);});
test('report-nonempty',()=>assert(a.facts.length>0&&b.facts.length>0));
for(const f of ['runtime','platform','architecture','parser','tool','schema','oracle','flags'])test('invalidate-'+f,()=>assert.notEqual(key(srcA,'isolated',new Map()),key(srcA,'isolated',new Map(),{...env,[f]:'different'})));
test('invalidate-mode',()=>assert.notEqual(key(srcA,'isolated',new Map()),key(srcA,'project',new Map())));
test('invalidate-graph-content',()=>assert.notEqual(key(srcA,'project',new Map([['x.js','a']])),key(srcA,'project',new Map([['x.js','b']]))));
test('graph-order-invariance',()=>eq(key(srcA,'project',new Map([['x.js','a'],['y.js','b']])),key(srcA,'project',new Map([['y.js','b'],['x.js','a']]))));
test('uncached-acceptance',()=>{const prior=calls;eq(a,compute(srcA,'isolated',new Map(),env,false));eq(calls,prior+1);});
test('bounded-cache',()=>{for(let i=0;i<9;i++)compute(srcA+'\n// '+i);assert(cache.size<=8);});
const summary={runtime:process.version,parser:ts.version,scope:'exploratory-same-process-only',initialColdTwoMs:t1-t0,warmOneMs:t2-t1,nativeCalls:calls,cacheHits:hit,maxEntries:8,rssStart:rss0,rssEnd:process.memoryUsage().rss,peakRssKiB:process.resourceUsage().maxRSS,results};
console.log(JSON.stringify(summary));
process.exitCode=results.some(r=>r.state==='fail')?1:0;

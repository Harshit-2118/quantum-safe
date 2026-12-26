import {fileURLToPath as modulePath} from 'node:url';
// Independent source-only ordered mutation and graph review; parse fixture strings, never execute them.
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
const checkout=resolve(process.argv[2]??modulePath(new URL('..',import.meta.url)));
const worker=resolve(checkout,'src/lib/recovery-javascript.mjs');
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(worker).href);
const c="const c=require('node:crypto'); ";
const cases=[
 ['JSIR-01-snapshot-write',c+"const h=c.createHash; c.createHash=foreign; h('sha256');",['SHA-256']],
 ['JSIR-02-pre-late-write',c+"c.createHash('sha256'); c.createHash=foreign; c.createHash('sha256');",['SHA-256']],
 ['JSIR-03-callee-before-arg-write',c+"c.createHash((c.createHash=foreign,'sha256')); c.createHash('sha256');",['Digest API']],
 ['JSIR-04-late-wrapper-member',c+"const make=()=>c.createHash; c.createHash=foreign; make()('sha256');",[]],
 ['JSIR-05-snapshot-wrapper',c+"const h=c.createHash; const make=()=>h; c.createHash=foreign; make()('sha256');",['SHA-256']],
 ['JSIR-06-static-concat',c+"const s='create'+'Hash'; c[s]('sha256');",['SHA-256']],
 ['JSIR-07-written-key',c+"let s='createHash'; s='foreign'; c[s]('sha256');",[]],
 ['JSIR-08-define-property',c+"Object.defineProperty(c,'createHash',{value:foreign}); c.createHash('sha256');",[]],
 ['JSIR-09-getter',"const c={get createHash(){return foreign}}; c.createHash('sha256');",[]],
 ['JSIR-10-proxy',c+"const p=new Proxy(c,handler); p.createHash('sha256');",[]],
 ['JSIR-11-prototype-snapshot',c+"const h=c.createHash; Object.setPrototypeOf(c,other); h('sha256');",['SHA-256']],
 ['JSIR-12-typeonly',"import type {createHash as h} from 'node:crypto'; h('sha256');",[],'typescript'],
 ['JSIR-13-branch-disjoint',c+"if(flag){c.createHash=foreign} else {c.createHash('sha256')} c.createHash('sha256');",['SHA-256']],
 ['JSIR-14-destructure-write',c+"({x:c.createHash}=foreign); c.createHash('sha256');",[]],
 ['JSIR-15-array-write',c+"[c.createHash]=foreign; c.createHash('sha256');",[]],
 ['JSIR-16-forof-write',c+"for(c.createHash of values){} c.createHash('sha256');",[]],
 ['JSIR-17-forin-write',c+"for(c.createHash in values){} c.createHash('sha256');",[]],
 ['JSIR-18-canonical-module-alias',c+"const d=require('crypto'); c.createHash=foreign; d.createHash('sha256');",[]],
 ['JSIR-19-unrelated-public-member',c+"c.createHash=foreign; c.createHmac('sha256',key);",['HMAC-SHA256']],
 ['JSIR-20-dynamic-property-write',c+"c[unknown]=foreign; c.createHash('sha256');",[]],
 ['JSIR-21-known-computed-write',c+"const k='create'+'Hash'; c[k]=foreign; c.createHash('sha256');",[]],
 ['JSIR-22-opaque-wrapper-arg',c+"const w=x=>x.createHash; w((opaque(c),c))('sha256');",[]],
 ['JSIR-23-receiver-destructure',c+"const h=c.createHash('sha256'); ({x:h.digest}=foreign); h.digest();",['SHA-256']],
 ['JSIR-24-receiver-forof',c+"const h=c.createHash('sha256'); for(h.digest of values){} h.digest();",['SHA-256']]
];
const results=[];
for(const [id,source,expected,lang] of cases){
 const r=await scan(source,lang??'javascript');
 const got=r.facts.map(f=>f.family);
 const ok=JSON.stringify(got)===JSON.stringify(expected)&&r.facts.every(f=>f.evidenceTier==='source-only'&&f.start<=f.anchorStart&&f.anchorStart<f.anchorEnd&&f.anchorEnd<=f.end);
 results.push({id,state:ok?'pass':'fail',expected,observed:got,status:r.status});
}
async function graph(id,source,files,expected,profileCheck=()=>true){
 const r=await scan(source,'javascript',{modulePath:'main.js',moduleSources:new Map(Object.entries({'main.js':source,...files})),profile:true});
 const got=r.facts.map(f=>f.family),ok=JSON.stringify(got)===JSON.stringify(expected)&&profileCheck(r.analysis);
 results.push({id,state:ok?'pass':'fail',expected,observed:got,status:r.status,profile:r.analysis});
}
const direct="import c from './bridge.js'; c.createHash('sha256');";
await graph('JSIR-25-default-direct',direct,{'bridge.js':"import c from 'node:crypto'; export default c;"},['SHA-256']);
await graph('JSIR-26-namespace-export',"import {c} from './bridge.js'; c.createHash('sha256');",{'bridge.js':"export * as c from 'node:crypto';"},['SHA-256']);
const mutator="import c from 'node:crypto'; c.createHash=foreign; export const other=1;";
await graph('JSIR-27-sibling-side-effect',direct,{'bridge.js':"import {other} from './mutator.js'; import c from 'node:crypto'; export default c;",'mutator.js':mutator},[]);
await graph('JSIR-28-sibling-reexport-side-effect',direct,{'bridge.js':"import c from 'node:crypto'; export default c; export {other} from './mutator.js';",'mutator.js':mutator},[]);
await graph('JSIR-29-missing-sibling-import',direct,{'bridge.js':"import {unresolved} from './missing.js'; import c from 'node:crypto'; export default c;"},[]);
await graph('JSIR-30-cycle-memo',"import {h} from './a.js';"+Array.from({length:40},()=> "h('sha256');").join(''),{'a.js':"export {h} from './b.js';",'b.js':"export {h} from './a.js';"},[],a=>a&&a.reexportParses===2&&a.reexportResolutions===1&&a.reexportMemoHits>=39);
await graph('JSIR-31-moved-root-same-source',direct,{'bridge.js':"export default foreign;"},[]);
const disputed=await scan(c+"const h=c.createHash('sha256'); h.digest((h.digest=foreign,data)); h.digest();",'javascript');
const limitations=[{id:'JSIR-L01-receiver-self-mutation-in-arg',state:'disputed',reason:'Callee property can be captured before a later argument-side mutation; this conservative source-only analyzer may withhold terminal when receiver is mutated during arguments. Never imply runtime protection.',observed:disputed.facts.map(f=>f.role)}];
const failures=results.filter(x=>x.state==='fail');
console.log(JSON.stringify({workerSha256:createHash('sha256').update(readFileSync(worker)).digest('hex'),tests:results,limitations,passed:results.length-failures.length,failed:failures.length,total:results.length}));
if(failures.length)process.exitCode=1;

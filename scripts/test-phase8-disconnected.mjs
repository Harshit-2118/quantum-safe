// Actual bounded JS/TS graph analyzer on inert generated syntax, not executed.
import assert from 'node:assert/strict';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'), selected=new Set(process.argv.slice(3));
const load=name=>import(pathToFileURL(join(root,'src/lib',name)).href);
const {annotateScalableJavaScriptProject:annotate}=await load('javascript-scale-project.ts');
const {scanText}=await load('scanner.ts');
const run=(f)=>annotate(Object.entries(f).map(([path,source])=>({path,source,findings:scanText(source,path)})));
const sha=x=>createHash('sha256').update(JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a<b?-1:a>b?1:0)):v)).digest('hex');
const from=(n,e,wrong=-1,missing=-1)=>{
 const f={};
 for(let i=0;i<n;i++){
  const dir='pair-'+i;
  if(i!==missing)f[dir+'/provider.'+e]=i===wrong?'export function api(x'+(e==='ts'?':unknown':'')+'){return x;}':'export {createHash as api} from "node:crypto";';
  f[dir+'/caller.'+e]='import {api} from "./provider.js";\napi("sha512");';
 }
 f['independent.'+e]='import {createHash} from "node:crypto";\ncreateHash("sha512");';
 return f;
};
const bound=(r,p)=>r.files.find(f=>f.path===p)?.findings.filter(x=>x.dataFlow?.resolvedCallee==='node:crypto.createHash').length;
const checks={
 'disconnected-canonical':()=>{const r=run(from(70,'js'));assert.equal(r.scope.graphAnalyzed,141);assert(!r.scope.incomplete);assert.equal(r.files.filter(f=>bound(r,f.path)===1).length,71);return {files:141,bound:71};},
 'disconnected-counterexample':()=>{const r=run(from(70,'js',12));assert.equal(r.scope.graphAnalyzed,141);assert.equal(bound(r,'pair-12/caller.js'),0);assert.equal(bound(r,'pair-13/caller.js'),1);assert.equal(bound(r,'independent.js'),1);return {wrongBound:0,siblingBound:1,independentBound:1};},
 'disconnected-transfer':()=>{const r=run(from(70,'ts',13));assert.equal(r.scope.graphAnalyzed,141);assert.equal(bound(r,'pair-13/caller.ts'),0);assert.equal(bound(r,'pair-12/caller.ts'),1);assert.equal(bound(r,'independent.ts'),1);return {files:141,wrongBound:0,siblingBound:1};},
 'disconnected-uncertainty':()=>{const r=run(from(70,'js',-1,12));assert(r.scope.incomplete);assert.equal(bound(r,'pair-12/caller.js'),0);assert.equal(bound(r,'independent.js'),1);return {files:r.files.length,incomplete:true,missingBound:0,independentBound:1};},
 'graph-order-counterexample':()=>{const a=run(from(35,'js')),f=from(35,'js',7),b=run(Object.fromEntries(Object.entries(f).reverse()));assert.notEqual(sha(a),sha(b));assert.equal(bound(a,'pair-7/caller.js'),1);assert.equal(bound(b,'pair-7/caller.js'),0);assert.equal(bound(b,'pair-8/caller.js'),1);return {changedOwnerBound:0,siblingBound:1,digestChanged:true};},
};
let failed=0;
for(const [id,test] of Object.entries(checks)){if(selected.size&&!selected.has(id))continue;try{console.log(JSON.stringify({id,state:'pass',observed:test()}));}catch(e){failed++;console.log(JSON.stringify({id,state:'fail',observed:{error:e.name}}));}}
process.exitCode=failed?1:0;

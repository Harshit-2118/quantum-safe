// Independent planner review. No target source or filesystem resolution needed.
import assert from 'node:assert/strict';
import {performance} from 'node:perf_hooks';
import {planScaleUnits} from '../src/lib/project-scale-plan.mjs';

function verifyPlan(nodes,result,limits) {
  // Independent edge closure and single-ownership invariants.
  const owner=new Map(), costs=new Map(nodes.map(n=>[n.path,n.bytes]));
  assert.equal(costs.size,nodes.length);
  for(const [i,unit] of result.units.entries()) {
    assert(unit.paths.length>0 && unit.paths.length<=limits.maxFiles);
    assert(unit.bytes<=limits.maxBytes);
    assert.equal(unit.bytes,unit.paths.reduce((sum,p)=>sum+costs.get(p),0));
    for(const p of unit.paths){assert(costs.has(p) && !owner.has(p));owner.set(p,i);}
  }
  for(const f of result.fallback){assert(costs.has(f.path) && !owner.has(f.path));owner.set(f.path,-1);}
  assert.equal(owner.size,nodes.length);
  for(const n of nodes) for(const dep of n.dependencies) {
    if(costs.has(dep))assert.equal(owner.get(n.path),owner.get(dep),'component edge split or authority retained across fallback');
    else assert.equal(owner.get(n.path),-1,'missing edge admitted');
  }
  assert.equal(result.diagnostics.plannedFiles,result.units.reduce((n,u)=>n+u.paths.length,0));
  assert.equal(result.diagnostics.fallbackFiles,result.fallback.length);
  assert.equal(result.diagnostics.plannedBytes,result.units.reduce((n,u)=>n+u.bytes,0));
  return owner;
}
const cases={};
function checked(id,fn){ try{cases[id]={state:'pass',observed:fn()};}catch(e){cases[id]={state:'fail',observed:{reason:e instanceof assert.AssertionError?'assertion-failed':'unexpected-error'}};} }
function name(i){return 'v'+String(i).padStart(5,'0')+'.ts';}
const cycle=[
  {path:'a.ts',bytes:10,dependencies:['b.ts']},{path:'b.ts',bytes:10,dependencies:['c.ts']},
  {path:'c.ts',bytes:10,dependencies:['d.ts']},{path:'d.ts',bytes:10,dependencies:['a.ts']},
  {path:'x.ts',bytes:10,dependencies:['y.ts']},{path:'y.ts',bytes:10,dependencies:[]}
];
checked('15-03',()=>{
 const limits={maxFiles:4,maxBytes:400,maxWorkFiles:6,maxWorkBytes:400};
 const plan=planScaleUnits(cycle,limits);verifyPlan(cycle,plan,limits);
 const altered=structuredClone(plan), at=altered.units.findIndex(u=>u.paths.includes('a.ts'));
 assert(at>=0);
 const before=altered.units[at];
 const removed=before.paths.pop();before.bytes-=10;altered.units.push({paths:[removed],bytes:10});
 // Even coherent unit counters would not repair the now-split edge.
 altered.diagnostics.units++;
 assert.throws(()=>verifyPlan(cycle,altered,limits));
 return {originalVerified:true,partitionMutationRejected:true};
});
checked('15-04',()=>{
 const hi={maxFiles:4,maxBytes:400,maxWorkFiles:6,maxWorkBytes:400};
 const lo={...hi,maxFiles:3};
 const a=planScaleUnits(cycle,hi),b=planScaleUnits([...cycle].reverse(),lo);
 verifyPlan(cycle,a,hi);verifyPlan(cycle,b,lo);
 assert.equal(a.diagnostics.plannedFiles,6);assert.equal(b.diagnostics.plannedFiles,2);
 assert.deepEqual(b.fallback.map(f=>f.path),['a.ts','b.ts','c.ts','d.ts']);
 assert.equal(b.diagnostics.reasonCounts['component-limit'],4);
 const vertex=planScaleUnits(cycle,{...hi,maxVertices:5});
 assert(vertex.globalUnavailable && vertex.units.length===0 && vertex.fallback.length===6);
 return {higherPlanned:6,lowerPlanned:2,wholeCycleFallback:4,vertexBudgetAllFallback:6};
});
checked('13-08',()=>{
 // Planner-only raised work-file test (testing algorithm bounds, not CLI support).
 const N=10000, nodes=Array.from({length:N},(_,i)=>({path:name(i),bytes:32,dependencies:i%2===0?[name(i+1)]:[]}));
 const limits={maxFiles:64,maxBytes:4*1024*1024,maxVertices:N,maxEdges:10000,maxWorkFiles:N,maxWorkBytes:16*1024*1024};
 const start=performance.now(),peakBefore=process.memoryUsage().rss;
 const result=planScaleUnits(nodes,limits);
 const elapsedMs=performance.now()-start,after=process.memoryUsage().rss;
 verifyPlan(nodes,result,limits);assert.equal(result.diagnostics.plannedFiles,N);assert.equal(result.diagnostics.components,N/2);
 assert.equal(result.diagnostics.plannedBytes,32*N);assert.equal(result.diagnostics.fallbackFiles,0);
 const reversed=planScaleUnits([...nodes].reverse(),limits);assert.deepEqual(result,reversed);
 // Re-run production cumulative cap on the *same* graph: one owner per retained node.
 const production={...limits,maxWorkFiles:1000};const bounded=planScaleUnits(nodes,production);
 verifyPlan(nodes,bounded,production);assert.equal(bounded.diagnostics.plannedFiles,1000);assert.equal(bounded.diagnostics.fallbackFiles,9000);
 return {mode:'planner-only',vertices:N,edges:result.diagnostics.edges,components:result.diagnostics.components,plannedBytes:result.diagnostics.plannedBytes,
   units:result.units.length,elapsedMs:Math.round(elapsedMs*10)/10,rssBeforeBytes:peakBefore,rssAfterBytes:after,processRssEndpointsNotPeak:true,
   deterministicUnderReverse:true,withProductionWorkCap:{planned:1000,fallback:9000}};
});
checked('13-12',()=>{
 const nodes=Array.from({length:80},(_,i)=>({path:name(i),bytes:128,dependencies:i%2===0?[name(i+1)]:[]}));
 const limits={maxFiles:8,maxBytes:1024,maxWorkFiles:25,maxWorkBytes:2048};
 const result=planScaleUnits(nodes,limits);verifyPlan(nodes,result,limits);
 assert.equal(result.diagnostics.plannedBytes,2048);
 assert.equal(result.diagnostics.plannedFiles,16);assert.equal(result.diagnostics.fallbackFiles,64);
 const exhausted=planScaleUnits(nodes,{...limits,maxEdges:3});
 assert(exhausted.globalUnavailable && exhausted.units.length===0 && exhausted.fallback.length===80);
 return {singleOwner:true,unitFileCap:8,unitByteCap:1024,actualPlannedBytes:2048,actualPlannedFiles:16,actualFallbackFiles:64,edgeBudgetAllFallback:80};
});
const selected=process.argv.slice(2);for(const id of selected)assert(id in cases,'unknown case');
const ids=selected.length?selected:Object.keys(cases);
const results=Object.fromEntries(ids.map(id=>[id,cases[id]]));
console.log(JSON.stringify({results,runtime:process.version}));
process.exitCode=ids.every(id=>cases[id].state==='pass')?0:1;

import assert from "node:assert/strict";
import {makePqInventory,readPqInventory,parsePqInventory,restrictPqInventory,comparePqInventories,explainPqRow,pqWorksheet,
  type PqReceipt,type PqInventory} from "../src/lib/pq-inventory-report";
import type {PqFact,PqWorkerResult} from "../src/lib/pq-inventory-types";
const base:PqFact={input:1,line:1,column:1,provider:"python-cryptography",provenance:"documented",
  family:"ML-KEM",parameter:"ML-KEM-768",operation:"key-generation",state:"resolved",reason:"none"};
const receipts:PqReceipt[]=[{language:"python",status:"bounded",discovered:2,admitted:2,textSignalFiles:1,observed:0,reasons:[]},
  {language:"javascript-typescript",status:"not-applicable",admitted:0,discovered:0,textSignalFiles:0,observed:null,reasons:[]}];
const scope={rootId:"a".repeat(64),selectionId:"b".repeat(64)};
const run=(facts:PqFact[],local=false,r:PqReceipt[]=receipts,limited=false):PqInventory=>makePqInventory(r,
  [{language:"python",result:{status:"bounded",facts,reasons:[]} satisfies PqWorkerResult}],limited,local?scope:null);
const raw=(x:unknown)=>new TextEncoder().encode(JSON.stringify(x));
const controls:Record<string,boolean>={};
function check(id:string,f:()=>void){f();controls[id]=true;}
check("closed-roundtrip",()=>{const x=run([base]);assert.deepEqual(parsePqInventory(raw(x)),x);assert.equal(x.totals.resolved,1);});
check("exact-occurrence-dedupe",()=>{
  const r=run([base,{...base},{...base,column:2},{...base,input:2}],true);
  assert.equal(r.totals.records,3);assert.equal(r.rows[0].count,3);assert.equal(r.locations?.length,3);
  assert.deepEqual(r,run([{...base,input:2},{...base,column:2},base],true));
});
check("independent-dimensions",()=>{
  const r=run([base,{...base,operation:"reference",state:"import"},{...base,operation:"configuration",state:"configured"}]);
  assert.equal(r.totals.records,3);assert.equal(r.totals.resolved,1);
});
check("redaction-before-render",()=>{
  const r=run([base],true),p=restrictPqInventory(r);
  assert.equal(p.locations,null);assert.equal(p.scope,null);assert.equal(p.disclosure,"restricted");
  assert(!JSON.stringify(p).includes(scope.rootId));assert(!JSON.stringify(pqWorksheet(r)).includes(scope.rootId));
  assert(!JSON.stringify(comparePqInventories(r,r)).includes(scope.rootId));
});
check("zero-vs-unavailable",()=>{
  const a=run([]),q=structuredClone(receipts);
  q[0]={...q[0],status:"unavailable",observed:null,reasons:["missing-parser"]};
  const b=run([],false,q);
  assert.equal(a.receipts[0].observed,0);assert.equal(b.receipts[0].observed,null);
  assert.equal(comparePqInventories(a,b).incomplete,true);
});
check("same-root-and-unrelated",()=>{
  const a=run([base],true),b=run([{...base,operation:"encapsulation"}],true);
  const c=comparePqInventories(a,b);
  assert.equal(c.scope,"same-local-selection");assert.equal(c.siteContinuity,"not-established");
  assert.equal(c.populations.length,2);assert.deepEqual(c.populations.map(x=>x.delta).sort(),[-1,1]);
  assert.equal(comparePqInventories(a,{...b,scope:{...scope,rootId:"c".repeat(64)}}).scope,"unmatched-or-restricted");
});
check("review-pending",()=>{
  const w=pqWorksheet(run([base],true));assert.equal(w.items[0].decision,"pending");
  assert.equal(w.items[0].question,"verify-runtime-and-deployment");
  assert.equal(w.scoreCredit,0);assert.equal(w.runtimeEvidence,"not-collected");
});
check("local-explain-only",()=>{
  assert.throws(()=>explainPqRow(run([base]),0));
  const e=explainPqRow(run([base],true),0);
  assert.equal(e.locations.length,1);assert.equal(e.sourceCategory,"unknown");assert.equal(e.runtimeEvidence,"not-collected");
});
for(const [id,mutate] of Object.entries({
  "unknown-field":(x:PqInventory)=>Object.assign(x,{source:"CANARY"}),
  "wrong-version":(x:PqInventory)=>Object.assign(x,{version:"9.9"}),
  "runtime-claim":(x:PqInventory)=>Object.assign(x,{runtimeEvidence:"verified"}),
  "score-credit":(x:PqInventory)=>Object.assign(x,{scoreCredit:1}),
  "invalid-total":(x:PqInventory)=>{x.totals.resolved=0;},
  "unsafe-count":(x:PqInventory)=>{x.rows[0].count=Number.MAX_SAFE_INTEGER+1;},
  "duplicate-row":(x:PqInventory)=>{x.rows.push(x.rows[0]);},
  "contradictory-language":(x:PqInventory)=>{x.rows[0].language="javascript-typescript";x.receipts[0].observed=0;x.receipts[1]={language:"javascript-typescript",status:"bounded",discovered:1,admitted:1,textSignalFiles:0,observed:1,reasons:[]};},
  "unknown-provider":(x:PqInventory)=>Object.assign(x.rows[0],{provider:"CANARY"}),
  "unknown-param":(x:PqInventory)=>{x.rows[0].parameter="CANARY";},
  "kem-sign":(x:PqInventory)=>{x.rows[0].operation="sign";},
  "unknown-fact-reason":(x:PqInventory)=>Object.assign(x.rows[0],{reason:"CANARY"}),
  "restricted-local-data":(x:PqInventory)=>{x.scope=scope;},
  "restricted-location":(x:PqInventory)=>{x.locations=[{row:0,input:1,line:1,column:1}];},
  "receipt-disagreement":(x:PqInventory)=>{x.receipts[0].observed=0;},
  "receipt-overclaim":(x:PqInventory)=>{x.receipts[0].admitted=1;},
  "unknown-reason":(x:PqInventory)=>Object.assign(x.receipts[0],{reasons:["CANARY"]}),
  "walk-overclaim":(x:PqInventory)=>{x.walkLimited=true;}
}))check(id,()=>{const x=run([base]);mutate(x);assert.throws(()=>readPqInventory(x));});
check("invalid-local-multiplicity",()=>{const x=run([base],true);x.locations=[];assert.throws(()=>readPqInventory(x));});
check("invalid-local-ordinal",()=>{const x=run([base],true);x.locations![0].input=3;assert.throws(()=>readPqInventory(x));});
check("duplicate-key-and-invalid-json",()=>{
  const s=JSON.stringify(run([base]));
  assert.throws(()=>parsePqInventory(new TextEncoder().encode(s.replace('"kind":','"kind":"duplicate","kind":'))));
  assert.throws(()=>parsePqInventory(new TextEncoder().encode(s+"null")));
  assert.throws(()=>parsePqInventory(new TextEncoder().encode(s.replace('"count":1','"count":1.00000000000000001'))));
  assert.throws(()=>parsePqInventory(new TextEncoder().encode(s.replace('"scoreCredit":0','"scoreCredit":1e-999'))));
});
check("opaque-text-never-operation",()=>{
  const r=run([]);assert.equal(r.totals.resolved,0);assert.equal(r.totals.textSignalFiles,1);
});
console.log(JSON.stringify({passed:Object.keys(controls).length,controls}));

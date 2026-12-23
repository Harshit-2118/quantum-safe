/** Project envelope controls; legacy report reader remains independent. */
import assert from "node:assert/strict";
import {makePqInventory,readPqInventory,type PqReceipt} from "../src/lib/pq-inventory-report";
import {makePqProjectInventory,readPqProjectInventory,parsePqAnyInventory,comparePqAnyInventories,restrictPqAnyInventory,
  explainPqResolution,partialPqAnyInventory,worksheetPqAnyInventory,type PqProjectInventory,type PqProjectCoverage} from "../src/lib/pq-project-report";
import {projectConfigSummary,type PqProjectConfig} from "../src/lib/pq-project-config";
import type {PqFact} from "../src/lib/pq-inventory-types";
const config:PqProjectConfig={version:1,pythonRoots:["src"],node:{roots:["."],aliases:{},packages:{}}};
const receipt:PqReceipt[]=[{language:"python",status:"bounded",discovered:1,admitted:1,textSignalFiles:1,observed:1,reasons:[]},
  {language:"javascript-typescript",status:"not-applicable",discovered:0,admitted:0,textSignalFiles:0,observed:null,reasons:[]}];
const base:PqFact={input:1,line:2,column:1,provider:"python-cryptography",provenance:"documented",family:"ML-KEM",parameter:"ML-KEM-768",
  operation:"key-generation",state:"resolved",reason:"none"};
const coverage:PqProjectCoverage={python:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0},
  node:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0}};
const scope={rootId:"a".repeat(64),selectionId:"b".repeat(64)},token="c".repeat(64);
function make(local=false){
 const inventory=makePqInventory(receipt,[{language:"python",result:{status:"bounded",facts:[base],reasons:[]}}],false,local?scope:null);
 return makePqProjectInventory(inventory,projectConfigSummary(config,["src/main.py"],false),structuredClone(coverage),local?token:null);
}
const pass:string[]=[];function check(id:string,fn:()=>void){fn();pass.push(id);}
const bytes=(x:unknown)=>new TextEncoder().encode(JSON.stringify(x));
check("project-envelope-roundtrip",()=>{const a=make();assert.deepEqual(parsePqAnyInventory(bytes(a)),a);assert.throws(()=>readPqInventory(a));});
check("legacy-reader-compatible",()=>{const a=make().inventory;assert.deepEqual(parsePqAnyInventory(bytes(a)),a);});
check("restricted-token-removal",()=>{const a=restrictPqAnyInventory(make(true));assert.equal(a.kind,"quantumsafe-pq-project-inventory");assert(!JSON.stringify(a).includes(token));assert(!JSON.stringify(a).includes(scope.rootId));});
check("same-local-comparable",()=>{const a=make(true),c=comparePqAnyInventories(a,a);assert.equal(c.kind,"quantumsafe-pq-project-comparison");if(c.kind==="quantumsafe-pq-project-comparison"){assert.equal(c.configComparison,"same");assert(c.comparable);assert.equal(c.remediationDirection,"unavailable");}});
check("changed-config-not-comparable",()=>{const a=make(true),b={...a,configToken:"d".repeat(64)},c=comparePqAnyInventories(a,b);assert.equal(c.kind,"quantumsafe-pq-project-comparison");if(c.kind==="quantumsafe-pq-project-comparison"){assert.equal(c.configComparison,"different");assert(!c.comparable);}});
check("restricted-config-unknown",()=>{const a=make(),c=comparePqAnyInventories(a,a);assert.equal(c.kind,"quantumsafe-pq-project-comparison");if(c.kind==="quantumsafe-pq-project-comparison"){assert.equal(c.configComparison,"unknown");assert(!c.comparable);}});
check("mixed-old-new-not-selected",()=>{const a=make(),c=comparePqAnyInventories(a.inventory,a);assert.equal(c.kind,"quantumsafe-pq-project-comparison");if(c.kind==="quantumsafe-pq-project-comparison"){assert.equal(c.configComparison,"not-selected");assert(!c.comparable);}});
check("explanation-safe-and-local",()=>{const a=make(true),x=explainPqResolution(a),l=explainPqResolution(a,0);assert(!JSON.stringify(x).includes(token));assert("localRow" in l);assert.throws(()=>explainPqResolution(make(),0));});
check("worksheet-pending",()=>{const a=worksheetPqAnyInventory(make(true));assert.equal(a.items[0].decision,"pending");assert(!JSON.stringify(a).includes(token));});
check("partial-withheld-population",()=>{
 const receipts=structuredClone(receipt);receipts[0]={...receipts[0],status:"partial",discovered:2,observed:0,reasons:["omitted-input"]};
 const inventory=makePqInventory(receipts,[{language:"python",result:{status:"partial",facts:[],reasons:["unsupported-form"]}}],false,scope);
 const lanes=structuredClone(coverage);lanes.python={graphIncomplete:true,missingPhysicalRoots:0,withheldResolved:1};
 const a=makePqProjectInventory(inventory,projectConfigSummary(config,["src/main.py"],true),lanes,token);
 assert(partialPqAnyInventory(a));const c=comparePqAnyInventories(make(true),a);assert.equal(c.kind,"quantumsafe-pq-project-comparison");
 if(c.kind==="quantumsafe-pq-project-comparison"){assert(!c.comparable);assert(c.coverageChanged);assert(c.incomplete);}
});
for(const [id,mutate] of Object.entries({
 "unknown-envelope-key":(x:PqProjectInventory)=>Object.assign(x,{privatePath:"CANARY"}),
 "invalid-project-version":(x:PqProjectInventory)=>Object.assign(x,{version:"2.0"}),
 "wrong-provider-model":(x:PqProjectInventory)=>Object.assign(x,{providerModel:"unknown"}),
 "restricted-local-token":(x:PqProjectInventory)=>{x.configToken=token;},
 "unknown-summary-key":(x:PqProjectInventory)=>Object.assign(x.project,{path:"CANARY"}),
 "summary-source-disagreement":(x:PqProjectInventory)=>{x.project.sourceUnits=2;},
 "summary-root-arithmetic":(x:PqProjectInventory)=>{x.project.python.rootsWithoutAdmitted=1;},
 "graph-withheld-overclaim":(x:PqProjectInventory)=>{x.coverage.python.withheldResolved=1;},
 "graph-definite-overclaim":(x:PqProjectInventory)=>{x.coverage.python.graphIncomplete=true;x.project.incomplete=true;},
 "summary-incomplete-disagreement":(x:PqProjectInventory)=>{x.project.incomplete=true;},
 "missing-root-overclaim":(x:PqProjectInventory)=>{x.coverage.python.missingPhysicalRoots=2;},
 "unsafe-negative-count":(x:PqProjectInventory)=>{x.coverage.node.withheldResolved=-1;}
}))check(id,()=>{const x=make();mutate(x);assert.throws(()=>readPqProjectInventory(x));});
check("duplicate-envelope-key",()=>{const s=JSON.stringify(make()).replace('"version":"1.0"','"version":"1.0","version":"1.0"');assert.throws(()=>parsePqAnyInventory(new TextEncoder().encode(s)));});
console.log(JSON.stringify({passed:pass.length,pass,skip:[]}));

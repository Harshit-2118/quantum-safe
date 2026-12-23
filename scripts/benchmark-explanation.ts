/** Pure Node benchmark of synthetic valid PolicyDiff bytes. No scanner/DOM/IO. */
import { strict as assert } from "node:assert";
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import { filterDesk, readDeskBytes, projectValidatedDesk } from "../src/lib/review-desk";
import {explainDesk,explainGroups,readExplanation} from "../src/lib/explanation";
import { policyFamilies, factKey, type PolicyDiff, type PolicyRow } from "../src/lib/policy-diff-types";
function sample(n:number,unequal=false):Uint8Array{
  const report:PolicyDiff={schemaVersion:"2.0",format:"quantumsafe-policy-diff",inventory:{
    schemaVersion:"1.0",format:"quantumsafe-comparison",mode:"aggregate",reasons:["opaque-metadata-identity"],
    before:{observations:n,algorithms:1,filesScanned:2,incomplete:false},
    after:{observations:n,algorithms:1,filesScanned:2,incomplete:false},counts:{
      appeared:0,persisted:0,changedEvidence:0,metadataMatch:0,metadataChanged:0,noLongerObserved:0,
      unmatchedBefore:n,unmatchedAfter:n},observationDelta:0},
    sections:policyFamilies.map(family=>({family,status:"insufficient-evidence",beforeCoverage:"unavailable",afterCoverage:"unavailable",rows:[],siteChanges:[]}))};
  for (const [index,provider,count] of [[3,"hashlib",Math.ceil(n/2)],[4,"node-crypto",Math.floor(n/2)]] as const) {
    const rows:PolicyRow[]=Array.from({length:count},(_,i)=>({provider,operation:"key-derivation",context:"password-based-derivation",setting:"iterations",value:i+1,before:1,after:unequal?0:1,delta:unequal?-1:0}));
    rows.sort((a,b)=>factKey(a)<factKey(b)?-1:factKey(a)>factKey(b)?1:0);
    Object.assign(report.sections[index],{status:unequal?"observed-distribution-changed":"comparable-distribution-unchanged",beforeCoverage:"complete",afterCoverage:"complete",rows});
  }
  return new TextEncoder().encode(JSON.stringify(report));
}
type Timing={parseAndValidateMs:number;projectionMs:number;filterMs:number;explanationMs:number;groupMs:number;rows:number};
const samples:{case:string;rows:number;bytes:number;sha256:string;warmups:number;repetitions:number;timings:Timing[]}[]=[];
for (const unequal of [false,true])for (const n of [24,2400,24576]){
  const bytes=sample(n,unequal);const timings:Timing[]=[];
  for(let i=-2;i<5;i++){
    const start=performance.now();const result=readDeskBytes(bytes);const parsed=performance.now();
    assert.ok(result.ok);if(!result.ok)throw new Error("Invalid benchmark setup");
    const model=projectValidatedDesk(result.report);const projected=performance.now();
    const filtered=filterDesk(model,{changesOnly:true});const finished=performance.now();
    const explanation=explainDesk(model);assert(readExplanation(explanation));const explained=performance.now();
    const groups=explainGroups(model);assert.equal(groups.length,unequal?2:0);assert.equal(explanation.unequalRows,unequal?n:0);const grouped=performance.now();
    const rows=model.sections.reduce((sum,s)=>sum+s.rows.length,0);
    assert.equal(rows,n);assert.equal(filtered.reduce((sum,s)=>sum+s.rows.length,0),unequal?n:0);
    if(i>=0)timings.push({parseAndValidateMs:parsed-start,projectionMs:projected-parsed,filterMs:finished-projected,explanationMs:explained-finished,groupMs:grouped-explained,rows});
  }
  samples.push({case:unequal?"all-unequal":"equal",rows:n,bytes:bytes.length,sha256:createHash("sha256").update(bytes).digest("hex"),warmups:2,repetitions:5,timings});
}
console.log(JSON.stringify({model:"synthetic-valid-wire plus explanation; matched inputs to baseline",engine:process.version,platform:process.platform,
  arch:process.arch,renderMs:null,renderStatus:"unavailable-no-browser-in-this-lane",samples},null,2));

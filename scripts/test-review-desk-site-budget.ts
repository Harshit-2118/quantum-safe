import { strict as assert } from "node:assert";
import { readPolicyDiff } from "../src/lib/policy-diff-contract";
import { factKey, siteKey, policyFamilies, type PolicyDiff, type PolicyRow, type SiteChange } from "../src/lib/policy-diff-types";
import { parseReviewDesk } from "../src/lib/review-desk";
const compare=<T>(key:(v:T)=>string)=>(a:T,b:T)=>key(a)<key(b)?-1:key(a)>key(b)?1:0;
function generate(left:number,right:number,paired=left*right):PolicyDiff {
  const n=left*right;
  const descriptor={provider:"hashlib",operation:"key-derivation",context:"password-based-derivation",setting:"iterations"};
  const rows:PolicyRow[]=[
    ...Array.from({length:left},(_,i)=>({...descriptor,value:i+1,before:right,after:0,delta:-right})),
    ...Array.from({length:right},(_,i)=>({...descriptor,value:i+left+1,before:0,after:left,delta:left})),
  ].sort(compare(factKey));
  const siteChanges:SiteChange[]=Array.from({length:left},(_,i)=>Array.from({length:right},(_,j)=>({...descriptor,beforeValue:i+1,afterValue:j+left+1,count:1}))).flat().sort(compare(siteKey));
  const result:PolicyDiff={format:"quantumsafe-policy-diff",schemaVersion:"2.0",inventory:{
    format:"quantumsafe-comparison",schemaVersion:"1.0",mode:"sites",reasons:[],
    before:{observations:n,algorithms:1,filesScanned:1,incomplete:false},after:{observations:n,algorithms:1,filesScanned:1,incomplete:false},
    counts:{appeared:n-paired,persisted:0,changedEvidence:paired,metadataMatch:0,metadataChanged:0,noLongerObserved:n-paired,unmatchedBefore:0,unmatchedAfter:0},observationDelta:0},
    sections:policyFamilies.map(family=>({family,status:"insufficient-evidence",beforeCoverage:"unavailable",afterCoverage:"unavailable",rows:[],siteChanges:[]}))};
  Object.assign(result.sections[3],{status:"observed-distribution-changed",beforeCoverage:"complete",afterCoverage:"complete",rows,siteChanges});
  return result;
}
const valid=generate(128,128),beyond=generate(129,128),multiplicity=generate(2,2,3);
const checkViewer=(v:PolicyDiff)=>parseReviewDesk(new TextEncoder().encode(JSON.stringify(v))).ok;
assert.ok(readPolicyDiff(valid));assert.ok(checkViewer(valid));
assert.equal(readPolicyDiff(beyond),undefined);assert.equal(checkViewer(beyond),false);
assert.equal(readPolicyDiff(multiplicity),undefined);assert.equal(checkViewer(multiplicity),false);
console.log("Site budget controls: exact cap accepted, +128 rejected, paired inventory multiplicity rejected.");

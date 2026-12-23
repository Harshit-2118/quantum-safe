import assert from "node:assert/strict";
import { comparePolicyDiff, policyDiffText } from "../src/lib/policy-diff";
import { readPolicyDiff } from "../src/lib/policy-diff-contract";
import { policyFamilies } from "../src/lib/policy-diff-types";
import { TLS_SOURCE_UNVERIFIED, type TlsSourceReport, type TlsSourceSite } from "../src/lib/source-tls-report";
import type { ComparisonInput } from "../src/lib/report-comparison";

type Full=Extract<ComparisonInput,{schemaVersion:"1.13"}>;
const canary="PolicyDiffPrivateCanary\u202e\n🧪";
const full=(tls?:TlsSourceReport, id="same-root", incomplete=false):Full=>({
  schemaVersion:"1.13",summary:{totalFilesScanned:2,totalFindings:0,incomplete},inventory:[],
  provenance:{ruleSetVersion:"same",toolVersion:"same",projectIdentity:id,findingIdVersion:"qs1",options:{exclusions:[]},sourceFiles:[]},
  syntaxAnalysis:{analyzerVersion:"node",pythonAnalyzerVersion:"python",files:[]},
  coverage:{skipped:[],longLines:[],errors:[]},...(tls?{sourceTls:tls}:{}),
});
const observation=(input:number,value:"enabled"|"disabled"|"unknown",line=1):TlsSourceSite=>({
  input,line,column:2,consumer:"node.https.request",role:"client",confidence:"high",settings:[{name:"trust-chain",value}],
});
const source=(observations:TlsSourceSite[], mode:"bounded"|"partial"="bounded",inputs=2):TlsSourceReport=>({
  version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",boundaries:TLS_SOURCE_UNVERIFIED,
  coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},
    node:{mode,inputs,reasons:mode==="partial"?["input-omitted"]:[]}},observations,
});
const section=(a:ComparisonInput,b:ComparisonInput)=>{
  const result=comparePolicyDiff(a,b);
  assert.deepEqual(readPolicyDiff(JSON.parse(JSON.stringify(result))),result);
  assert.deepEqual(result.sections.map(s=>s.family),policyFamilies);
  assert(!JSON.stringify(result).includes(canary));
  assert(!policyDiffText(result).includes(canary));
  return result.sections.find(s=>s.family==="node-tls")!;
};
const first=full(source([observation(1,"disabled"),observation(2,"enabled")]));
const next=full(source([observation(1,"enabled"),observation(2,"enabled")]));
const delta=section(first,next);
assert.equal(delta.status,"observed-distribution-changed");
assert.deepEqual(delta.rows.map(({value,before,after,delta})=>[value,before,after,delta]),
  [["disabled",1,0,-1],["enabled",1,2,1]]);
assert.deepEqual(section(next,first).rows.map(r=>r.delta),[1,-1]);
assert.deepEqual(section(first,first).rows.map(r=>r.delta),[0,0]);
assert.deepEqual(section(first,full(source([observation(2,"disabled"),observation(1,"enabled")]))).rows.map(r=>r.delta),[0,0]);
assert.deepEqual(delta.siteChanges,[]);
const unknown=section(first,full(source([observation(1,"unknown"),observation(2,"enabled")])));
assert.equal(unknown.rows.find(row=>row.value==="unknown")?.delta,1);
const partial=section(first,full(source([observation(1,"enabled")],"partial"),"same-root",true));
assert.equal(partial.status,"coverage-changed");
assert(partial.rows.length && partial.rows.every(row=>row.delta===null));
assert.equal(section(first,full(source([observation(1,"enabled")],"bounded",1))).status,"coverage-changed");
assert.equal(section(first,full(source([]))).status,"observed-distribution-changed");
assert.equal(section(first,full()).status,"coverage-changed");
assert.equal(section(full(),full()).status,"insufficient-evidence");
assert.equal(section(first,full(source([]),canary)).status,"insufficient-evidence");
const parsedNodeOnly=full(source([observation(1,"enabled"),observation(2,"enabled")]));
parsedNodeOnly.syntaxAnalysis.pythonAnalyzerVersion=null;
assert.equal(section(first,parsedNodeOnly).status,"observed-distribution-changed");
const changedConfig=full(source([]));
changedConfig.provenance.options={exclusions:[canary]};
assert(section(first,changedConfig).rows.every(row=>row.delta===null));
const restricted:ComparisonInput={schemaVersion:"1.0",format:"quantumsafe-redacted",toolVersion:"same",
  summary:{totalFilesScanned:2,totalFindings:0,incomplete:false},inventory:[]};
const safe=comparePolicyDiff(restricted,restricted);
assert(safe.sections.every(s=>!s.rows.length && s.status==="insufficient-evidence"));
assert.throws(()=>comparePolicyDiff(restricted,first));
const current=comparePolicyDiff(first,next);
assert(policyDiffText(current).includes("decreased"));
const missing=comparePolicyDiff(first,full());
assert(policyDiffText(missing).includes("unmeasured after"));
const nv=()=>structuredClone(current);
const edit=(alter:(v:typeof current)=>void)=>{ const corrupt=nv();alter(corrupt);assert.equal(readPolicyDiff(corrupt),undefined); };
edit(v=>{ v.sections[1].rows[0].delta=0; });
edit(v=>{ v.sections[1].rows[0].after=-1; });
edit(v=>{ v.sections[1].rows[0].value=canary; });
edit(v=>{ Object.defineProperty(v.sections[1].rows[0],"__proto__",{value:"bad",enumerable:true}); });
edit(v=>{ Object.assign(v.sections[1].rows[0],{source:canary}); });
edit(v=>{ v.sections[1].afterCoverage="unavailable"; });
edit(v=>{ v.sections[1].rows.reverse(); });
edit(v=>{ v.sections[1].rows.push(v.sections[1].rows[0]); });
edit(v=>{ v.sections[1].siteChanges.push({provider:"node.https.request",operation:"client",
  context:"direct-or-uncalled:high",setting:"trust-chain",beforeValue:"disabled",afterValue:"enabled",count:1}); });
const invalidRestricted=structuredClone(safe);
invalidRestricted.sections[1]=current.sections[1];
assert.equal(readPolicyDiff(invalidRestricted),undefined);
console.log("Policy diff pure checks passed: same-count change, swaps, reversal, coverage, privacy, wire arithmetic.");

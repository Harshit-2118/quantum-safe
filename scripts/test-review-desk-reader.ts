import assert from "node:assert/strict";
import { parseReviewDesk, filterDesk, MAX_DESK_BYTES, DESK_LIMITS, exportDesk, readDeskSummary } from "../src/lib/review-desk";
import { readPolicyDiff } from "../src/lib/policy-diff-contract";
import { policyFamilies, type PolicyDiff } from "../src/lib/policy-diff-types";
const fixture=():PolicyDiff=>({
  format:"quantumsafe-policy-diff",schemaVersion:"2.0",inventory:{format:"quantumsafe-comparison",schemaVersion:"1.0",mode:"sites",
    reasons:[],before:{observations:1,algorithms:1,filesScanned:1,incomplete:false},after:{observations:1,algorithms:1,filesScanned:1,incomplete:false},
    counts:{appeared:0,persisted:0,changedEvidence:1,metadataMatch:0,metadataChanged:0,noLongerObserved:0,unmatchedBefore:0,unmatchedAfter:0},observationDelta:0},
  sections:policyFamilies.map(family=>({family,status:"insufficient-evidence",beforeCoverage:"unavailable",afterCoverage:"unavailable",rows:[],siteChanges:[]}))
});
const d=fixture();
const jwt=d.sections[2];
Object.assign(jwt,{status:"observed-distribution-changed",beforeCoverage:"complete",afterCoverage:"complete",
 rows:[{provider:"pyjwt",operation:"token-decoding",context:"explicit-arguments",setting:"verify-signature",value:"disabled",before:1,after:0,delta:-1},
 {provider:"pyjwt",operation:"token-decoding",context:"explicit-arguments",setting:"verify-signature",value:"enabled",before:0,after:1,delta:1}]});
const encode=(s:string)=>new TextEncoder().encode(s);
const json=JSON.stringify(d);
let passes=0;
function test(name:string,check:()=>void){check();passes++;console.log(name);}
function fail(name:string,bytes:Uint8Array,reason="invalid"){test(name,()=>assert.deepEqual(parseReviewDesk(bytes),{ok:false,reason}));}
test("same count, changed JWT and no guessed pair",()=>{
  assert.ok(readPolicyDiff(d));
  const result=parseReviewDesk(encode(json));assert.ok(result.ok);if(!result.ok)return;
  assert.equal(result.model.before,result.model.after); assert.equal(result.model.changedFamilies,1);
  assert.equal(result.model.limitedFamilies,8); assert.equal(result.model.sections[2].siteChanges.length,0);
  const filtered=filterDesk(result.model,{family:"python-jwt",changesOnly:true});
  assert.equal(filtered.length,1); assert.equal(filtered[0].rows.length,2);
  const summary=JSON.parse(exportDesk(result.model));assert.ok(readDeskSummary(summary));assert.equal(summary.sections[2].distributionRows,2);
  assert.equal(JSON.stringify(summary).includes("verify-signature"),false);
  for(const edit of [
    (v:typeof summary)=>{v.sections[0].status="coverage-changed";},
    (v:typeof summary)=>{v.mode="aggregate";v.reasons=["different-project"];},
    (v:typeof summary)=>{v.sections[2].distributionRows=16385;},
    (v:typeof summary)=>{v.sections[0].distributionRows=1;},
  ]){const bad=structuredClone(summary);edit(bad);assert.equal(readDeskSummary(bad),undefined);}
  summary.canary="SECRET";assert.equal(readDeskSummary(summary),undefined);
});
fail("empty",encode(""),"empty");
fail("whitespace",encode("  "));
fail("over cap",new Uint8Array(MAX_DESK_BYTES+1),"too-large");
test("exact byte cap valid",()=>{assert.ok(parseReviewDesk(encode(json+" ".repeat(MAX_DESK_BYTES-json.length))).ok)});
fail("duplicate top key",encode(json.replace('{"format":','{"format":"PRIVATE","format":')));
fail("escaped duplicate",encode(json.replace('{"format":','{"\\u0066ormat":"PRIVATE","format":')));
fail("duplicate nested key",encode(json.replace('"observations":1','"observations":1,"observations":1')));
fail("UTF8",new Uint8Array([0xc0,0xaf]));
fail("BOM",new Uint8Array([0xef,0xbb,0xbf,...encode(json)]));
fail("unknown v",encode(json.replace('"schemaVersion":"2.0"','"schemaVersion":"9.0"')),"unsupported");
fail("wrong count",encode(json.replace('"observations":1','"observations":-1')));
fail("rounded fractional",encode(json.replace('"observations":1','"observations":1.0000000000000000001')));
fail("underflowed delta",encode(json.replace('"observationDelta":0','"observationDelta":1e-9999')));
fail("nonfinite",encode(json.replace('"observations":1','"observations":1e999')));
fail("prototype-named extra",encode(json.replace('{"format":','{"__proto__":{},"format":')));
fail("hidden string",encode(json.replace('"pyjwt"','"p\\u0000yjwt"')));
fail("unpaired escaped surrogate",encode(json.replace('"pyjwt"','"\\udfff"')));
fail("extra property",encode(json.replace('"provider":"pyjwt"','"provider":"pyjwt","filename":"PRIVATE"')));
fail("markup value",encode(json.replace('"pyjwt"','"<script>"')));
fail("long string",encode(json.replace('"pyjwt"',JSON.stringify("y".repeat(DESK_LIMITS.string+1)))));
fail("deep object",encode("[".repeat(DESK_LIMITS.depth+2)+"0"+"]".repeat(DESK_LIMITS.depth+2)));
fail("too many props",encode(JSON.stringify(Object.fromEntries(Array.from({length:DESK_LIMITS.properties+1},(_,i)=>[String(i),0])))));
fail("too many array values",encode(JSON.stringify(Array(DESK_LIMITS.array+1).fill(0))));
fail("row delta",encode(json.replace('"delta":-1','"delta":0')));
const bad=structuredClone(d);bad.sections[2].rows.reverse();fail("row ordering",encode(JSON.stringify(bad)));
const dup=structuredClone(d);dup.sections[2].rows.push(dup.sections[2].rows[1]);fail("duplicate fact",encode(JSON.stringify(dup)));
test("key order independent",()=>{const rev=JSON.stringify(Object.fromEntries(Object.entries(d).reverse()));assert.deepEqual(parseReviewDesk(encode(rev)),parseReviewDesk(encode(json)));});
console.log("Review Desk byte/contract controls passed:",passes);

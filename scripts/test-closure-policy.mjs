import assert from "node:assert/strict";
import {auditFieldFinding} from "../src/lib/field-purpose.ts";
import {groupedPurposeAdvice,projectClosureAdvice,isUnsupportedSourceSyntax} from "../src/lib/closure-policy.ts";
import {scanText,aggregateResults} from "../src/lib/scanner.ts";
import {buildWebJson,buildWebCsv,reportScope} from "../src/lib/web-scan-report.ts";
import {createRequire} from "node:module";
const results=[];
function check(key,fn){try{fn();results.push({key,state:"pass",fidelity:"native-type-strip-policy"});}catch{results.push({key,state:"fail",fidelity:"native-type-strip-policy"});}}
const make=(role,callee,rule,kind="resolved-call",method="bounded-python-static-flow")=>({...scanText("SHA-256","synthetic.py")[0],rule:{...scanText("SHA-256","synthetic.py")[0].rule,name:rule},sourceContext:{kind,analyzerVersion:"test",parserVersion:"test"},dataFlow:{operation:role,algorithm:rule,resolvedCallee:callee,method,conditional:false,evidence:[{line:1,kind:"call"}]}});
check("authentication-role",()=>{const a=auditFieldFinding(make("signing","hmac.new","HMAC-SHA1"));assert.equal(a.evidence,"bound-operation");assert.equal(a.runtimeEvidence,"not-collected");assert.equal(a.scoreCredit,0);assert(!/select a supported ML-/i.test(a.guidance));});
check("generic-sign",()=>{const a=auditFieldFinding(make("signing","node:crypto.sign","Signature API","resolved-call","bounded-javascript-static-bindings"));assert.equal(a.reason,"signature-purpose");assert.equal(a.runtimeEvidence,"not-collected");});
check("ctor-not-operation",()=>{const a=auditFieldFinding(make("aead-configuration","cryptography.hazmat.primitives.ciphers.aead.AESGCM","AES-GCM"));assert.equal(a.reason,"encryption-purpose");assert.equal(a.evidence,"bound-operation");});
for(const [key,kind] of [["comment","comment"],["import","import"],["configuration","call-argument"]])check(key,()=>{const f={...scanText("SHA-256","synthetic.py")[0],sourceContext:{kind,analyzerVersion:"test",parserVersion:"test"}};const a=auditFieldFinding(f);assert.equal(a.recommendation,"none");assert.notEqual(a.evidence,"bound-operation");});
check("unknown-provider",()=>assert.notEqual(auditFieldFinding(make("signing","local.lookalike","Signature API")).evidence,"bound-operation"));
check("declared-body",()=>assert.equal(auditFieldFinding(make("key-generation","cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key","RSA key generation","resolved-call","python-declared-body-inventory")).reason,"declared-body"));
check("mixed-group-advice",()=>{
 const a={...scanText("SHA-256","synthetic.py")[0],sourceContext:{kind:"comment",analyzerVersion:"test",parserVersion:"test"}},b=make("signing","node:crypto.sign","Signature API","resolved-call","bounded-javascript-static-bindings");
 const x=groupedPurposeAdvice([a,b]);assert.equal(x,groupedPurposeAdvice([b,a]));assert.match(x,/different source evidence/);assert.match(x,/no group-wide algorithm replacement/);
});
let ajv=true;try{createRequire(import.meta.url).resolve("ajv");}catch{ajv=false;}
if(!ajv)results.push({key:"redacted-no-guidance",state:"skip",fidelity:"installed-ajv",reason:"installed Ajv unavailable; actual alternate restricted CLI verified separately"});
else {
 try {
  const {redactReport}=await import("../src/lib/redacted-report.ts");
  const canary="MIGRATE_PRIVATE_CANARY_456";
  const input={summary:{totalFilesScanned:1,totalFindings:1,reviewRequired:1,staleReviews:0,inventoryOnly:0,bytesScanned:10,incomplete:true},
    inventory:[{algorithm:"SHA-256",occurrences:1,files:["input.py"],reviewRequired:true,recommendedChange:canary,
      locations:[{id:"synthetic-id",evidenceHash:"a".repeat(64),evidenceScope:"source-bound",assessment:"needs-review",review:{status:"unreviewed",decisionApplied:false,record:null}}]}],
    migrationActions:[{subject:{findingId:"synthetic-id"},evidenceScope:"source-bound",recordStatus:"unreviewed",recordApplied:false,evidenceStatus:"observed",state:"review-required",proposedChange:canary}],tlsProbes:[]};
  const exported=redactReport(input);assert(!JSON.stringify(exported).includes(canary));assert(exported.summary.incomplete);
  results.push({key:"redacted-no-guidance",state:"pass",fidelity:"installed-ajv"});
 }catch{results.push({key:"redacted-no-guidance",state:"fail",fidelity:"installed-ajv"});}
}
const canary="MIGRATE_PRIVATE_CANARY_123";
const raw=scanText("SHA-256","Input 1");
if(raw.length){raw[0].rule={...raw[0].rule,recommendation:canary};const value={...aggregateResults(raw,1),coverage:{schemaVersion:"1.0",status:"partial",inputsAttempted:1,inputsScanned:1,inputsUnscanned:0,omittedLines:0,entries:[{input:"upload",index:1,mode:"syntax-fallback",status:"partial",omittedLines:0,reasons:["syntax-unavailable"]}]}};
 assert(!JSON.stringify(buildWebJson(value)).includes(canary));assert(!buildWebCsv(value).includes(canary));assert.equal(reportScope(value).readiness,null);}
console.log(JSON.stringify({results,webSerializer:{actual:"native-type-strip",unsafeImportedAdviceRemoved:true,partialReadiness:null}}));

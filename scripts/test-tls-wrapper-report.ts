import assert from "node:assert/strict";
import { canonicalizeTlsSourceSites, readTlsSourceObservation, readTlsSourceReport, readTlsSourceRestricted,
  restrictTlsSource, tlsSourceGuidance, TLS_SOURCE_LIMIT, TLS_SOURCE_RAW_LIMIT, TLS_SOURCE_UNVERIFIED,
  type TlsSourceReport, type TlsSourceSite } from "../src/lib/source-tls-report";
import { aggregateResults } from "../src/lib/scanner";
import { DETECTION_RULES, type Finding } from "../src/lib/crypto-rules";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";
import { buildSarif, buildCbom } from "../src/lib/export-formats";
import { discloseBrowserAesScope } from "../src/lib/aes-disclosure";
import type { WebScanCoverage, WebScanCoverageEntry } from "../src/lib/web-scan-coverage";

const canary = "PRIVATE_TLS_WRAPPER_CANARY";
const direct: TlsSourceSite = {input:1,line:7,column:3,consumer:"node.https.request",role:"client",confidence:"high",
  settings:[{name:"hostname-check",value:"custom"},{name:"trust-chain",value:"enabled"}]};
const wrapped = {...direct,invocation:{line:20,column:4}};
const second: TlsSourceSite = {...direct,invocation:{line:21,column:8},settings:[{name:"trust-chain",value:"disabled"}]};
const report = (observations: TlsSourceSite[], scope: TlsSourceReport["scope"]="local-project", inputs=1): TlsSourceReport => ({
  version:"tls-source-1",evidenceKind:"static-configuration",scope,boundaries:TLS_SOURCE_UNVERIFIED,
  coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},node:{mode:"bounded",inputs,reasons:[]}},observations,
});
const upload = (index:number): WebScanCoverageEntry => ({input:"upload",index,mode:"syntax",status:"complete",omittedLines:0,reasons:[]});
const coverage = (entries:WebScanCoverageEntry[]): WebScanCoverage => ({
  schemaVersion:"1.0",status:entries.some(entry=>entry.status!=="complete")?"partial":"complete",
  entries,inputsAttempted:entries.length,inputsScanned:entries.filter(entry=>entry.status!=="unscanned").length,
  inputsUnscanned:entries.filter(entry=>entry.status==="unscanned").length,omittedLines:entries.reduce((sum,entry)=>sum+(entry.omittedLines??0),0),
});
const web = (rows:TlsSourceSite[], entries:WebScanCoverageEntry[]=[upload(1)], inputs=1, findings:Finding[]=[]) => {
  const scope=coverage(entries);
  return {...aggregateResults(findings,scope.inputsScanned),coverage:scope,sourceTls:report(rows,"web-upload",inputs)};
};
function fixture(name:string, dataFlow?: Finding["dataFlow"]): Finding {
  return {id:canary,file:"Input 1",line:3,matchedText:canary,explanation:canary,
    assessment:"needs-review",rule:DETECTION_RULES.find(rule=>rule.name===name)!, ...(dataFlow?{dataFlow}:{})};
}
function boundProps(algorithm:string,resolvedCallee:string,operation:NonNullable<Finding["dataFlow"]>["operation"]) {
  return {algorithm,resolvedCallee,operation,algorithmStatus:"known-family" as const,keySizeStatus:"unverified" as const,
    evidence:[{path:canary,kind:"import",line:1}],method:canary,conditional:false};
}
const jwt = fixture("PyJWT API",{ ...boundProps("PyJWT API","jwt.decode","token-decoding"),algorithmStatus:"unresolved-key-type",
  jwt:{algorithmSelection:"explicit",algorithms:["RS256"],warnings:[],verifySignature:"disabled",strictAudience:"unknown",
    claimChecks:{exp:"unknown",nbf:"unknown",iat:"unknown",aud:"unknown",iss:"unknown",sub:"unknown",jti:"unknown"},
    claimArguments:{issuer:"unknown",audience:"unknown",subject:"unknown"},requiredClaims:[],requiredClaimsStatus:"unknown"} });
const bcrypt = fixture("bcrypt API",{ ...boundProps("bcrypt API","bcrypt.hashpw","password-hashing"),
  password:{purpose:"hashing",passwordStorage:"unknown",parameters:{saltSource:"unknown",rounds:12},warnings:[]} });
const verify = fixture("Ed25519",{ ...boundProps("Ed25519","nacl.signing.VerifyKey.verify","verification"),
  nacl:{keySource:"public-key",nonceSource:"not-applicable",warnings:[]} });
const aes = fixture("AES-GCM",{...boundProps("AES-GCM","node:crypto.createCipheriv","aead-configuration"),
  aes:{version:"aes-static-1",provider:"node-crypto",mode:"GCM",role:"configuration",direction:"encrypt",keySource:"unknown",
    ivSource:"unknown",nonceSource:"unknown",counterSource:"not-applicable",authentication:"unknown",tagFormat:"separate",reasons:[]}});
const mixed = [aes,jwt,bcrypt,verify,fixture("MD5")];
const projected = mixed.map((finding,index)=>discloseBrowserAesScope(finding,index+1,1)!);

const tests: Record<string,()=>void> = {
  "WR-E01":()=>assert.deepEqual(readTlsSourceReport(report([direct])),report([direct])),
  "WR-E02":()=>assert.deepEqual(readTlsSourceReport(report([wrapped,second]))?.observations,[wrapped,second]),
  "WR-E03":()=>{
    const duplicate={...wrapped,settings:[...wrapped.settings].reverse()};
    assert.deepEqual(canonicalizeTlsSourceSites([wrapped,duplicate]),canonicalizeTlsSourceSites([duplicate,wrapped]));
    assert.equal(canonicalizeTlsSourceSites([wrapped,duplicate]).observations.length,1);
    assert.equal(readTlsSourceReport(report([wrapped,duplicate])),undefined);
  },
  "WR-E04":()=>{
    const conflicting={...wrapped,settings:second.settings};
    const expected={observations:[second],conflicts:{node:true,python:false},limited:false};
    assert.deepEqual(canonicalizeTlsSourceSites([wrapped,conflicting,second,wrapped]),expected);
    assert.deepEqual(canonicalizeTlsSourceSites([second,wrapped,conflicting]),expected);
  },
  "WR-E05":()=>{
    const another={...wrapped,input:2};
    assert.deepEqual(canonicalizeTlsSourceSites([another,wrapped]).observations.map(row=>row.input),[1,2]);
    assert.equal(readTlsSourceReport(report([another,wrapped],"local-project",2))?.observations.length,2);
  },
  "WR-E06":()=>assert.equal(readTlsSourceReport(report([direct,wrapped]))?.observations.length,2),
  "WR-E07":()=>{
    const {input:_input,...observation}=wrapped;
    for (const invocation of [null,{}, {line:7,column:3},{line:0,column:1},{line:20,column:-1},{line:20,column:1.3},
      {line:20,column:Number.MAX_SAFE_INTEGER+1},{line:"20",column:1}])
      assert.equal(readTlsSourceObservation({...observation,invocation}),undefined);
  },
  "WR-E08":()=>{
    for (const key of ["name","file","path","uri","source","arguments"]) {
      const poisoned={...wrapped,invocation:{...wrapped.invocation,[key]:"https://user:"+canary+"@example.invalid/?key="+canary}};
      const forged=web([poisoned]);
      assert.equal(readWebReport(forged),null);
      for (const body of [JSON.stringify(buildWebJson(forged)),buildWebCsv(forged),
        JSON.stringify(buildSarif(forged)),JSON.stringify(buildCbom(forged))]) assert.doesNotMatch(body,new RegExp(canary));
    }
  },
  "WR-E09":()=>{
    assert(projected.every(Boolean));
    const result=web([wrapped,second],[upload(1)],1,mixed);
    const compiled=readWebReport(result);
    assert.equal(compiled?.findings.length,5);
    assert.equal(compiled?.findings[0].dataFlow?.aes?.provider,"node-crypto");
    assert.equal(compiled?.findings[4].rule.name,"MD5");
    assert.deepEqual(compiled?.readiness,readWebReport(web([direct],[upload(1)],1,mixed))?.readiness);
    assert.match(buildWebCsv(result),/"static-tls"/);
    assert.equal(buildWebJson(result).sourceTls?.observations[1].invocation?.line,21);
  },
  "WR-E10":()=>{
    const data = buildWebJson(web([wrapped],[upload(1)],1,mixed));
    assert.equal(data.findings[1].dataFlow?.jwt?.verifySignature,"disabled");
    assert(data.findings[1].dataFlow?.jwt?.warnings.includes("signature-verification-disabled"));
    assert.equal(data.findings[2].dataFlow?.password?.parameters.rounds,12);
    assert.equal(data.findings[3].dataFlow?.nacl?.keySource,"public-key");
    assert.doesNotMatch(JSON.stringify(data),new RegExp(canary));
  },
  "WR-E11":()=>{
    const restricted=restrictTlsSource(report([wrapped,second]));
    assert.deepEqual(readTlsSourceRestricted(restricted)?.counts,{observations:2,explicitReview:1,unknownOrConditional:0});
    assert.doesNotMatch(JSON.stringify(restricted),/"invocation"|"line"|"column"|"input"/);
  },
  "WR-E12":()=>{
    const fallback:WebScanCoverageEntry={...upload(1),mode:"syntax-fallback",status:"partial",reasons:["syntax-error"]};
    const paste:WebScanCoverageEntry={...upload(1),input:"paste",mode:"regex-only"};
    for (const entries of [[fallback],[paste]]) {
      assert.equal(readWebReport(web([wrapped],entries)),null);
      assert.equal(buildWebJson(web([wrapped],entries)).readiness,null);
    }
  },
  "WR-E13":()=>{
    const reordered=web([{...wrapped,input:2}],[upload(2),upload(1)],1);
    assert.equal(readWebReport(reordered)?.sourceTls?.observations[0].input,2);
  },
  "WR-E14":()=>{
    const actual=web([wrapped]);
    const sarif=JSON.stringify(buildSarif(actual)), cbom=JSON.stringify(buildCbom(actual));
    assert.doesNotMatch(sarif+cbom,/node\.https\.request|"invocation":/);
    assert.match(buildWebCsv(actual),/invocation/);
    assert.doesNotMatch(tlsSourceGuidance(wrapped),/bypass|verified/i);
  },
  "WR-E15":()=>{
    const large=Array<TlsSourceSite>(TLS_SOURCE_RAW_LIMIT+1).fill(wrapped);
    const limited=canonicalizeTlsSourceSites(large);
    assert.deepEqual(limited.observations,[]);
    assert(limited.limited);
  },
  "WR-E16":()=>{
    const large=Array.from({length:TLS_SOURCE_LIMIT+1},(_,i)=>({...wrapped,line:i+30}));
    const limited=canonicalizeTlsSourceSites([...large].reverse());
    assert(limited.limited);
    assert.deepEqual(limited.observations.map(row=>row.line),large.slice(0,TLS_SOURCE_LIMIT).map(row=>row.line));
  },
  "WR-E17":()=>{
    const value=web([wrapped],[upload(1),{...upload(2),status:"unscanned",mode:"unscanned",omittedLines:0,reasons:["empty-file"]}],1,
      [{...fixture("MD5"),file:"Input 2"}]);
    assert.equal(readWebReport(value),null);
  },
  "WR-E18":()=>{
    const valid=report([wrapped],"web-upload");
    assert.equal(readTlsSourceReport({...valid,coverage:{...valid.coverage,python:{mode:"partial",inputs:0,reasons:["input-omitted"]}}}),undefined);
  },
};
for (const [id, test] of Object.entries(tests)) { try {test();} catch(error) {console.error(id);throw error;} }
console.log("TLS caller-aware evidence: " + Object.keys(tests).length + " cases passed.");

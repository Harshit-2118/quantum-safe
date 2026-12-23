import assert from "node:assert/strict";
import { readTlsSourceReport, readTlsSourceRestricted, readTlsSourceObservation, TLS_SOURCE_UNVERIFIED,
  restrictTlsSource, tlsSourceGuidance, type TlsSourceReport, type TlsSourceSite } from "../src/lib/source-tls-report";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";
import { aggregateResults } from "../src/lib/scanner";

const row:TlsSourceSite={input:1,line:2,column:4,consumer:"node.https.request",role:"client",confidence:"high",
  settings:[{name:"trust-chain",value:"disabled"},{name:"hostname-check",value:"custom"}]};
const local:TlsSourceReport={version:"tls-source-1",scope:"local-project",evidenceKind:"static-configuration",
  boundaries:TLS_SOURCE_UNVERIFIED,coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},
    node:{mode:"bounded",inputs:1,reasons:[]}},observations:[row]};
const web:TlsSourceReport={...local,scope:"web-upload"};
const ready=aggregateResults([],1);
const response={...ready,sourceTls:web,coverage:{
  schemaVersion:"1.0",status:"complete",inputsAttempted:1,inputsScanned:1,inputsUnscanned:0,omittedLines:0,
  entries:[{input:"upload",index:1,mode:"syntax",status:"complete",omittedLines:0,reasons:[]}],
}};
const canary="private-tls-fixture-canary";
const {input:_input,...observation}=row;
void _input;
const cases:Record<string,()=>void>={
  "TLS-R01":()=>assert.deepEqual(readTlsSourceReport(local),local),
  "TLS-R02":()=>assert.deepEqual(readTlsSourceReport(web),web),
  "TLS-R03":()=>assert.equal(readTlsSourceReport({...local,boundaries:{...local.boundaries, readinessCredit:"verified"}}),undefined),
  "TLS-R04":()=>assert.equal(readTlsSourceReport({...local,boundaries:{...local.boundaries, observedNegotiation:"TLSv1.3"}}),undefined),
  "TLS-R05":()=>assert.equal(readTlsSourceReport({...local,boundaries:{...local.boundaries, deploymentProof:canary}}),undefined),
  "TLS-R06":()=>assert.equal(readTlsSourceReport({...local,observations:[{...row,file:canary}]}),undefined),
  "TLS-R07":()=>assert.equal(readTlsSourceReport({...local,observations:[{...row,settings:[{name:"ca-source",value:canary}]}]}),undefined),
  "TLS-R08":()=>assert.equal(readTlsSourceReport({...local,observations:[{...row,settings:[row.settings[0],row.settings[0]]}]}),undefined),
  "TLS-R09":()=>assert.equal(readTlsSourceReport({...local,observations:[row,row]}),undefined),
  "TLS-R10":()=>assert.equal(readTlsSourceReport({...local,observations:[{...row,consumer:"python.ssl.wrap-socket"}]}),undefined),
  "TLS-R11":()=>assert.equal(readTlsSourceObservation({...observation,consumer:"python.ssl.wrap-socket",role:"server"}),undefined),
  "TLS-R12":()=>assert.equal(readTlsSourceObservation({...observation,consumer:"python.ssl.wrap-socket",role:"unknown"}),undefined),
  "TLS-R13":()=>assert.equal(readTlsSourceObservation({...observation,consumer:"node.tls.context",role:"configuration-only"}),undefined),
  "TLS-R14":()=>assert.equal(readTlsSourceObservation({...observation,consumer:"node.https.agent",role:"configuration-only",
    settings:[{name:"agent",value:"supplied"}]}),undefined),
  "TLS-R15":()=>assert.match(tlsSourceGuidance(observation),/^Review explicit bypass/),
  "TLS-R16":()=>assert.doesNotMatch(tlsSourceGuidance({...observation,settings:[{name:"hostname-check",value:"custom"}]}),/bypass/),
  "TLS-R17":()=>assert.deepEqual(readTlsSourceRestricted(restrictTlsSource(local))?.counts,
    {observations:1,explicitReview:1,unknownOrConditional:0}),
  "TLS-R18":()=>assert.doesNotMatch(JSON.stringify(restrictTlsSource(local)),/"line"|"column"|"observations":\[/),
  "TLS-R19":()=>assert.equal(readTlsSourceRestricted({...restrictTlsSource(local),counts:{observations:1,explicitReview:2,unknownOrConditional:0}}),undefined),
  "TLS-R20":()=>assert.equal(readWebReport(response)?.readiness?.score,ready.readiness.score),
  "TLS-R21":()=>assert.equal(readWebReport({...response,sourceTls:{...web,observations:[{...row,input:2}]}}),null),
  "TLS-R22":()=>assert.doesNotMatch(JSON.stringify(buildWebJson({...response,readiness:{...ready.readiness,advice:canary}})),/private-tls-fixture-canary/),
  "TLS-R23":()=>assert.match(buildWebCsv(response),/"static-tls"/),
  "TLS-R24":()=>assert.equal(readWebReport({...response,sourceTls:local}),null),
  "TLS-R25":()=>assert.equal(readTlsSourceReport({...local,coverage:{...local.coverage,node:{mode:"not-inspected",inputs:1,reasons:[]}}}),undefined),
  "TLS-R26":()=>assert.equal(readTlsSourceReport({...web,coverage:{...web.coverage,python:{mode:"bounded",inputs:1,reasons:[]}}}),undefined),
};
for (const run of Object.values(cases)) run();
console.log(`Static TLS report: ${Object.keys(cases).length} cases and assertions.`);

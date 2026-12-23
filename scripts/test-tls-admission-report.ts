import assert from "node:assert/strict";
import { readTlsSourceReport, readTlsSourceRestricted, restrictTlsSource, TLS_SOURCE_UNVERIFIED,
  type TlsAdmissionLanguage, type TlsSourceReport } from "../src/lib/source-tls-report";
import { aggregateResults } from "../src/lib/scanner";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";

const canary="ADMISSION_PRIVATE_NAME_OR_VALUE";
const empty:TlsAdmissionLanguage={discovered:0,eligible:0,admitted:0,parsed:0,analyzed:0,
  unsupported:0,skipped:0,failed:0,notParsed:0,notAnalyzed:0,reasons:[]};
const complete:TlsAdmissionLanguage={...empty,discovered:3,eligible:3,admitted:3,parsed:3,analyzed:3};
const partial:TlsAdmissionLanguage={...empty,discovered:8,eligible:7,admitted:5,parsed:3,analyzed:2,
  unsupported:1,skipped:2,failed:1,notParsed:1,notAnalyzed:1,reasons:["input-omitted","analysis-failed"]};
const report:TlsSourceReport={version:"tls-source-1",scope:"local-project",evidenceKind:"static-configuration",
  coverage:{python:{mode:"partial",inputs:5,reasons:["input-omitted","analysis-failed","bounded-analysis"]},
    node:{mode:"bounded",inputs:3,reasons:[]}},boundaries:TLS_SOURCE_UNVERIFIED,
  projectGraph:{version:"tls-project-1",inputs:15,python:{members:[1,3,5,7,9],reasons:["parse-failure"]},node:{members:[2,4,6],reasons:[]}},
  observations:[
    {input:1,line:3,column:1,consumer:"python.ssl.wrap-socket",role:"client",confidence:"high",
      invocation:{input:7,line:8,column:4},settings:[{name:"hostname-check",value:"enabled"}]},
    {input:2,line:1,column:5,consumer:"node.https.request",role:"client",confidence:"high",
      settings:[{name:"trust-chain",value:"disabled"}]},
  ],
  admission:{version:"tls-admission-1",python:partial,node:complete},
};
const {admission:_admission, ...prior}=report;
assert(_admission);
const denial=(candidate:unknown)=>assert.equal(readTlsSourceReport(candidate),undefined);
const python=(patch:Partial<TlsAdmissionLanguage>)=>({...report,admission:{..._admission,python:{...partial,...patch}}});
const node=(patch:Partial<TlsAdmissionLanguage>)=>({...report,admission:{..._admission,node:{...complete,...patch}}});
const notInspected={mode:"not-inspected",inputs:0,reasons:[]} as const;
const unscanned={...notInspected,reasons:[]};
const web={...aggregateResults([],1),
  coverage:{schemaVersion:"1.0",status:"complete",inputsAttempted:1,inputsScanned:1,inputsUnscanned:0,omittedLines:0,
    entries:[{input:"upload",index:1,mode:"syntax",status:"complete",omittedLines:0,reasons:[]}]},
  sourceTls:{version:"tls-source-1",evidenceKind:"static-configuration",scope:"web-upload",
    coverage:{python:unscanned,node:{mode:"bounded",inputs:1,reasons:[]}},boundaries:TLS_SOURCE_UNVERIFIED,observations:[]},
};

const cases:Record<string,()=>void> = {
  "REL-R01":()=>assert.deepEqual(readTlsSourceReport(prior),prior),
  "REL-R02":()=>assert.deepEqual(readTlsSourceReport(report),report),
  "REL-R03":()=>{
    const observationFree:TlsSourceReport={...report,coverage:{python:unscanned,node:report.coverage.node},observations:[],
      projectGraph:undefined,admission:{..._admission,python:empty}};
    delete observationFree.projectGraph;
    assert.equal(readTlsSourceReport(observationFree)?.admission?.node.analyzed,3);
    assert.equal(readTlsSourceReport(observationFree)?.observations.length,0);
  },
  "REL-R04":()=>{
    const blank={...prior,coverage:{python:unscanned,node:unscanned},observations:[],
      admission:{version:"tls-admission-1",python:empty,node:empty}};
    delete blank.projectGraph;
    assert.deepEqual(readTlsSourceReport(blank),blank);
  },
  "REL-R05":()=>assert.equal(readTlsSourceReport(node({discovered:4,unsupported:1}))?.coverage.node.mode,"bounded"),
  "REL-R06":()=>denial(python({discovered:7})),
  "REL-R07":()=>denial(python({eligible:8,discovered:9})),
  "REL-R08":()=>denial(python({failed:0})),
  "REL-R09":()=>denial(python({analyzed:3})),
  "REL-R10":()=>{
    const disabled:TlsSourceReport={...prior,coverage:{node:unscanned,python:{mode:"partial",inputs:0,reasons:["parser-not-enabled"]}},
      observations:[],admission:{version:"tls-admission-1",node:empty,
        python:{...empty,discovered:1,eligible:1,skipped:1,reasons:["parser-not-enabled"]}}};
    delete disabled.projectGraph;
    assert.equal(readTlsSourceReport(disabled)?.admission?.python.skipped,1);
    assert.equal(readTlsSourceReport(disabled)?.coverage.python.mode,"partial");
  },
  "REL-R11":()=>{
    const candidate={...report,coverage:{...report.coverage,node:{mode:"bounded",inputs:2,reasons:[]}}};
    delete candidate.projectGraph;
    denial(candidate); // Isolate scope/admitted mismatch from membership checks.
  },
  "REL-R12":()=>{
    const absent=node({discovered:4,eligible:4,skipped:1,reasons:[]});
    denial(absent);
  },
  "REL-R13":()=>denial(python({reasons:[]})),
  "REL-R14":()=>denial(python({reasons:["input-budget"]})),
  "REL-R15":()=>denial(python({reasons:["input-omitted","input-omitted"]})),
  "REL-R16":()=>{
    const wrong={...report,coverage:{...report.coverage,python:{...report.coverage.python,reasons:["web-upload-only"]}},
      admission:{..._admission,python:{...partial,reasons:["web-upload-only"]}}};
    denial(wrong);
  },
  "REL-R17":()=>{
    for (const value of [-1,0.4,Number.MAX_SAFE_INTEGER+1,Infinity,NaN,"3",null]) denial(
      {...report,admission:{..._admission,node:{...complete,analyzed:value}}});
  },
  "REL-R18":()=>{
    denial({...report,admission:{..._admission,version:"tls-admission-2"}});
    const {notAnalyzed:_missing,...missing}=partial;
    denial({...report,admission:{..._admission,python:missing}});
  },
  "REL-R19":()=>{
    for (const key of ["source","path","uri","input","ordinal","module","error","traceback"])
      denial({...report,admission:{..._admission,python:{...partial,[key]:canary}}});
    denial({...report,admission:{..._admission,python:{...partial,reasons:[canary]}}});
  },
  "REL-R20":()=>{
    const stats:TlsSourceReport={...report,coverage:{...report.coverage,python:{mode:"partial",inputs:5,reasons:["analysis-failed"]}},
      admission:{..._admission,python:{...partial,analyzed:0,notAnalyzed:3,reasons:["analysis-failed"]}}};
    assert.equal(readTlsSourceReport(stats)?.observations.length,2); // A lower bound cannot erase independently valid rows.
  },
  "REL-R21":()=>{
    const opaque={...report,coverage:{...report.coverage,node:{mode:"partial",inputs:3,reasons:["bounded-analysis"]}}};
    assert.equal(readTlsSourceReport(opaque)?.admission?.node.analyzed,3);
  },
  "REL-R22":()=>{
    const restricted=restrictTlsSource(report);
    assert.deepEqual(restricted.admission,report.admission);
    assert.doesNotMatch(JSON.stringify(restricted),/"projectGraph"|"members"|"line"|"column"|"invocation"|"input"/);
    assert.deepEqual(readTlsSourceRestricted(restricted),restricted);
  },
  "REL-R23":()=>{
    const restricted=restrictTlsSource(report);
    assert.equal(readTlsSourceRestricted({...restricted,admission:{..._admission,node:{...complete,analyzed:2}}}),undefined);
  },
  "REL-R24":()=>{
    const restricted=restrictTlsSource(report);
    const {admission:_new,...old}=restricted;
    assert.deepEqual(readTlsSourceRestricted(old),old);
  },
  "REL-R25":()=>{
    const value={...web,sourceTls:{...web.sourceTls,admission:{..._admission,python:empty,
      node:{...complete,discovered:1,eligible:1,admitted:1,parsed:1,analyzed:1}}}};
    assert.equal(readWebReport(value),null);
    assert.equal(buildWebJson(value).sourceTls,undefined);
    assert.equal(buildWebJson(value).readiness,null);
    assert(!buildWebCsv(value).includes('"static-tls"'));
  },
  "REL-R26":()=>assert.equal(readWebReport(web)?.readiness?.score,100),
  "REL-R27":()=>{
    const bad={...report,observations:[{...report.observations[0],invocation:{input:15,line:1,column:1}}]};
    denial(bad); // Adding counts must not authorize an unadmitted caller.
  },
  "REL-R28":()=>{
    const copied=structuredClone(report);
    const checked=readTlsSourceReport(copied);
    copied.admission!.python.reasons.push("input-budget");
    copied.admission!.node.parsed=0;
    assert.deepEqual(checked?.admission,report.admission); // No mutable caller data retained.
  },
  "REL-R29":()=>{
    const before=restrictTlsSource(report).counts;
    const noAdmission=restrictTlsSource(prior).counts;
    assert.deepEqual(before,noAdmission);
    denial({...report,boundaries:{...report.boundaries,readinessCredit:"available"}});
  },
  "REL-R30":()=>{
    const boundary={...prior,coverage:{python:{mode:"bounded",inputs:128,reasons:[]},
      node:{mode:"bounded",inputs:64,reasons:[]}},observations:[],
      admission:{version:"tls-admission-1",
        python:{...complete,discovered:128,eligible:128,admitted:128,parsed:128,analyzed:128},
        node:{...complete,discovered:64,eligible:64,admitted:64,parsed:64,analyzed:64}}};
    delete boundary.projectGraph;
    assert.ok(readTlsSourceReport(boundary));
    const excessive={...boundary,coverage:{...boundary.coverage,node:{mode:"bounded",inputs:65,reasons:[]}},
      admission:{...boundary.admission,node:{...complete,discovered:65,eligible:65,admitted:65,parsed:65,analyzed:65}}};
    denial(excessive);
  },
};
for (const [id,check] of Object.entries(cases)) { try {check();} catch(error) {console.error(id);throw error;} }
console.log("TLS admission and disclosure: " + Object.keys(cases).length + " controls passed.");

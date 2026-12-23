import assert from "node:assert/strict";
import { canonicalizeTlsSourceSites, readTlsSourceObservation, readTlsSourceReport, readTlsSourceRestricted,
  restrictTlsSource, TLS_SOURCE_UNVERIFIED, type TlsProjectGraph, type TlsSourceReport, type TlsSourceSite } from "../src/lib/source-tls-report";
import { aggregateResults } from "../src/lib/scanner";
import { DETECTION_RULES, type Finding } from "../src/lib/crypto-rules";
import { privateFindingMetadata } from "../src/lib/private-flow";
import { identifyPrivateFindings, resolveFindingReview } from "../src/lib/cli-evidence";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";
import { buildSarif, buildCbom } from "../src/lib/export-formats";
import type { WebScanCoverage } from "../src/lib/web-scan-coverage";

const secret="PRJ_TLS_REPORT_CANARY";
const direct:TlsSourceSite={input:5,line:7,column:3,consumer:"node.https.request",role:"client",confidence:"high",
  settings:[{name:"trust-chain",value:"enabled"}]};
const same:TlsSourceSite={...direct,invocation:{line:12,column:9}};
const cross:TlsSourceSite={...direct,invocation:{input:2,line:7,column:3}};
const other:TlsSourceSite={...cross,invocation:{input:8,line:7,column:3},settings:[{name:"trust-chain",value:"disabled"}]};
const py:TlsSourceSite={input:3,line:7,column:3,consumer:"python.ssl.wrap-socket",role:"client",confidence:"high",
  settings:[{name:"hostname-check",value:"enabled"}],invocation:{input:9,line:18,column:1}};
const graph:TlsProjectGraph={version:"tls-project-1",inputs:12,python:{members:[3,9],reasons:[]},node:{members:[2,5,8],reasons:[]}};
const project:TlsSourceReport={version:"tls-source-1",scope:"local-project",evidenceKind:"static-configuration",
  boundaries:TLS_SOURCE_UNVERIFIED,
  coverage:{python:{mode:"bounded",inputs:2,reasons:[]},node:{mode:"bounded",inputs:3,reasons:[]}},
  projectGraph:graph,observations:[cross,other,py]};
const {projectGraph:_graph,...legacyBase}=project;
const legacy:TlsSourceReport={...legacyBase,observations:[direct,same]};
const webSource:TlsSourceReport={...legacy,scope:"web-upload",coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},
  node:{mode:"bounded",inputs:1,reasons:[]}},observations:[{...direct,input:1},{...same,input:1}]};
const webCoverage:WebScanCoverage={schemaVersion:"1.0",status:"complete",inputsAttempted:1,inputsScanned:1,
  inputsUnscanned:0,omittedLines:0,entries:[{input:"upload",index:1,mode:"syntax",status:"complete",omittedLines:0,reasons:[]}]};
const web = (sourceTls:unknown) => ({...aggregateResults([],1),coverage:webCoverage,sourceTls});
const legalGraph = (patch:Partial<TlsProjectGraph>) => ({...project,projectGraph:{...graph,...patch}});
const denied = (report:unknown) => assert.equal(readTlsSourceReport(report),undefined);

const finding = (name:string, algorithm:Finding["dataFlow"]): Finding => ({
  id:secret,file:secret+".py",line:4,matchedText:secret,explanation:secret,assessment:"needs-review",
  rule:DETECTION_RULES.find(rule=>rule.name===name)!,dataFlow:algorithm,
});
const flow = (algorithm:string,resolvedCallee:string,operation:NonNullable<Finding["dataFlow"]>["operation"]) => ({
  algorithm,resolvedCallee,operation,algorithmStatus:"known-family" as const,keySizeStatus:"unverified" as const,
  evidence:[{line:3,kind:"import",path:secret}],method:secret,conditional:false,
});
const mixed = [
  finding("PyJWT API",{...flow("PyJWT API","jwt.decode","token-decoding"),algorithmStatus:"unresolved-key-type",
    jwt:{algorithmSelection:"explicit",algorithms:["RS256"],warnings:[],verifySignature:"disabled",strictAudience:"unknown",
      claimChecks:{exp:"unknown",nbf:"unknown",iat:"unknown",aud:"unknown",iss:"unknown",sub:"unknown",jti:"unknown"},
      claimArguments:{issuer:"unknown",audience:"unknown",subject:"unknown"},requiredClaims:[],requiredClaimsStatus:"unknown"}}),
  finding("bcrypt API",{...flow("bcrypt API","bcrypt.hashpw","password-hashing"),
    password:{purpose:"hashing",passwordStorage:"unknown",parameters:{saltSource:"unknown",rounds:12},warnings:[]}}),
  finding("Ed25519",{...flow("Ed25519","nacl.signing.VerifyKey.verify","verification"),
    nacl:{keySource:"public-key",nonceSource:"not-applicable",warnings:[]}}),
  finding("AES-GCM",{...flow("AES-GCM","node:crypto.createCipheriv","aead-configuration"),
    aes:{version:"aes-static-1",provider:"node-crypto",mode:"GCM",role:"configuration",direction:"encrypt",keySource:"unknown",
      ivSource:"unknown",nonceSource:"unknown",counterSource:"not-applicable",authentication:"unknown",tagFormat:"separate",reasons:[]}}),
];

const cases: Record<string,()=>void> = {
  "PT-E01":()=>assert.deepEqual(readTlsSourceReport(legacy),legacy),
  "PT-E02":()=>assert.deepEqual(readTlsSourceReport(project)?.observations.map(row=>[row.input,row.invocation?.input]),
    [[5,2],[5,8],[3,9]]),
  "PT-E03":()=>{
    const a=canonicalizeTlsSourceSites([other,cross]);
    const b=canonicalizeTlsSourceSites([cross,other,cross]);
    assert.deepEqual(a,b);
    assert.deepEqual(b.observations.map(row=>row.settings[0].value),["enabled","disabled"]);
  },
  "PT-E04":()=>{
    const conflicting={...cross,settings:other.settings};
    assert.deepEqual(canonicalizeTlsSourceSites([cross,conflicting,other]),{
      observations:[other],conflicts:{python:false,node:true},limited:false,
    });
    denied({...project,observations:[cross,conflicting]});
  },
  "PT-E05":()=>denied({...legacy,observations:[cross]}),
  "PT-E06":()=>denied({...project,observations:[{...cross,invocation:{...cross.invocation,input:cross.input}}]}),
  "PT-E07":()=>{
    assert(readTlsSourceReport({...project,observations:[cross]}));
    denied({...project,observations:[{...cross,invocation:{line:cross.line,column:cross.column}}]});
  },
  "PT-E08":()=>denied({...project,observations:[{...cross,input:4}]}),
  "PT-E09":()=>denied({...project,observations:[{...cross,invocation:{...cross.invocation,input:11}}]}),
  "PT-E10":()=>denied({...project,observations:[{...cross,invocation:{...cross.invocation,input:3}}]}),
  "PT-E11":()=>denied(legalGraph({python:{...graph.python,members:[2,9]}})),
  "PT-E12":()=>{
    denied(legalGraph({node:{...graph.node,members:[2,2,8]}}));
    denied(legalGraph({node:{...graph.node,members:[5,2,8]}}));
  },
  "PT-E13":()=>denied(legalGraph({node:{...graph.node,members:[2,5,13]}})),
  "PT-E14":()=>denied(legalGraph({node:{...graph.node,members:[2,5]}})),
  "PT-E15":()=>{
    const limited=legalGraph({node:{...graph.node,reasons:["cycle","graph-budget"]}});
    denied(limited);
    const partial={...limited,coverage:{...project.coverage,node:{...project.coverage.node,mode:"partial",
      reasons:["bounded-analysis"]}},observations:[direct,other,py]};
    assert.equal(readTlsSourceReport(partial)?.observations.length,3);
    assert.equal(readTlsSourceReport(partial)?.coverage.python.mode,"bounded");
  },
  "PT-E16":()=>{
    const partial={...project,coverage:{...project.coverage,node:{...project.coverage.node,mode:"partial",reasons:["analysis-failed"]}}};
    for (const reasons of [["cycle","cycle"],[secret],["cycle",null]]) denied({...partial,projectGraph:{...graph,node:{members:[2,5,8],reasons}}});
  },
  "PT-E17":()=>{
    for (const inputs of [-1,0.5,Number.MAX_SAFE_INTEGER+1,Infinity,"12"]) denied({...project,projectGraph:{...graph,inputs}});
    for (const input of [0,2.5,-3,NaN,Number.MAX_SAFE_INTEGER+1]) denied({...project,observations:[{...cross,invocation:{...cross.invocation,input}}]});
  },
  "PT-E18":()=>{
    const directEmpty={...project,projectGraph:{version:"tls-project-1",inputs:3,python:{members:[],reasons:[]},node:{members:[],reasons:[]}},
      coverage:{python:webSource.coverage.python,node:webSource.coverage.python},observations:[]};
    assert.deepEqual(readTlsSourceReport(directEmpty),directEmpty);
  },
  "PT-E19":()=>{
    const {input:_input,...raw}=cross;
    for (const field of ["file","path","uri","name","argument","secret","forwarding"]) assert.equal(readTlsSourceObservation(
      {...raw,invocation:{...cross.invocation,[field]:secret}}),undefined);
    denied({...project,observations:[{...cross,forwarding:Array(33).fill({input:5,line:2,column:1})}]});
  },
  "PT-E20":()=>{
    denied({...project,projectGraph:{...graph,edges:[{name:secret}]}});
    denied({...project,projectGraph:{...graph,node:{...graph.node,paths:[secret]}}});
    denied({...project,projectGraph:{...graph,version:"tls-project-unknown"}});
  },
  "PT-E21":()=>{
    const output=restrictTlsSource(project);
    assert.deepEqual(output.counts,{observations:3,explicitReview:1,unknownOrConditional:0});
    assert.doesNotMatch(JSON.stringify(output),/"projectGraph"|"members"|"line"|"column"|"invocation"|"input"/);
    assert.deepEqual(readTlsSourceRestricted(output),output);
  },
  "PT-E22":()=>assert.equal(readTlsSourceRestricted({...restrictTlsSource(project),projectGraph:graph}),undefined),
  "PT-E23":()=>{
    const value = web({...webSource,projectGraph:graph,observations:[]});
    assert.equal(readWebReport(value),null);
    assert.equal(buildWebJson(value).sourceTls,undefined);
    assert(!buildWebCsv(value).includes('"static-tls"'));
  },
  "PT-E24":()=>{
    const value=web({...webSource,observations:[{...cross,input:1}]});
    assert.equal(readWebReport(value),null);
    assert.equal(buildWebJson(value).readiness,null);
    const output=JSON.stringify(buildSarif(value))+JSON.stringify(buildCbom(value));
    assert.doesNotMatch(output,/node\.https\.request|"projectGraph"/);
  },
  "PT-E25":()=>{
    const value=web(webSource);
    assert.equal(buildWebJson(value).sourceTls?.observations[1].invocation?.line,12);
    assert.ok(buildWebCsv(value).includes('"static-tls"'));
    assert.deepEqual(readWebReport(value)?.readiness,readWebReport(web({...webSource,observations:[]}))?.readiness);
  },
  "PT-E26":()=>{
    const metadata=mixed.map(hit=>privateFindingMetadata(hit,()=>"file-0001"));
    assert.equal(metadata[0].dataFlow?.jwt?.verifySignature,"disabled");
    assert.equal(metadata[1].dataFlow?.password?.parameters.rounds,12);
    assert.equal(metadata[2].dataFlow?.nacl?.keySource,"public-key");
    assert.equal(metadata[3].dataFlow?.aes?.provider,"node-crypto");
    const combined=JSON.stringify({sourceTls:readTlsSourceReport(project),metadata});
    assert(!combined.includes(secret));
  },
  "PT-E27":()=>{
    const current=identifyPrivateFindings(mixed,()=>"file-0001")[0];
    const review=resolveFindingReview(current,{findingId:current.id,evidenceHash:current.evidenceHash,evidenceScope:"metadata-only",
      decision:"dismissed",reason:"Fixture history only",reviewer:"Development fixture",reviewedAt:"2026-01-01T00:00:00Z"});
    assert.equal(review.status,"metadata-match");
    assert.equal(review.decisionApplied,false);
  },
  "PT-E28":()=>{
    for (const [key,value] of Object.entries({providerCapability:"available",observedNegotiation:"hybrid",
      hostnameValidation:"passed",certificateAttribution:"established",deploymentProof:"live",readinessCredit:"yes"})) {
      denied({...project,boundaries:{...project.boundaries,[key]:value}});
    }
  },
  "PT-E29":()=>{
    denied({...project,observations:[{...cross,settings:[{name:"ca-source",value:"https://fixture:"+secret+"@test.invalid/?key="+secret}]}]});
    denied({...project,observations:[{...py,role:"server"}]});
  },
  "PT-E30":()=>{
    const branchA: TlsSourceSite = {...cross,settings:[{name:"trust-chain",value:"enabled"},
      {name:"hostname-check",value:"enabled"},{name:"min-version",value:"tls1.2"}]};
    const branchB: TlsSourceSite = {...cross,settings:[{name:"trust-chain",value:"disabled"},
      {name:"hostname-check",value:"enabled"},{name:"max-version",value:"tls1.3"}]};
    const options = {joinProjectConflicts:true};
    const result=canonicalizeTlsSourceSites([branchA,branchB,other,branchA],options);
    assert.deepEqual(result,canonicalizeTlsSourceSites([other,branchB,branchA,branchB],options));
    assert.deepEqual(result.observations[0].settings,[
      {name:"trust-chain",value:"unknown"},{name:"hostname-check",value:"enabled"},
      {name:"min-version",value:"unknown"},{name:"max-version",value:"unknown"},
    ]);
    assert.equal(result.observations[0].confidence,"conditional");
    assert(result.conflicts.node);
    assert.deepEqual(result.observations[1],other);
  },
  "PT-E31":()=>{
    const client: TlsSourceSite={...py,settings:[{name:"ca-source",value:"custom"}]};
    const server: TlsSourceSite={...client,role:"server"};
    assert.deepEqual(canonicalizeTlsSourceSites([client,server,other],{joinProjectConflicts:true}),{
      observations:[other],conflicts:{node:false,python:true},limited:false,
    });
  },
  "PT-E32":()=>{
    const env: TlsSourceSite={...cross,role:"configuration-only",consumer:"node.tls.environment",
      settings:[{name:"environment-policy",value:"explicit-disable"}]};
    const alternatives=[env,{...env,settings:[{name:"environment-policy",value:"explicit-enable"}] as const}];
    const rows=canonicalizeTlsSourceSites(alternatives.map(row=>({...row,settings:[...row.settings]})),{joinProjectConflicts:true}).observations;
    assert.deepEqual(rows[0].settings,[{name:"environment-policy",value:"unknown"}]);
    assert.equal(readTlsSourceReport({...project,observations:rows})?.observations[0].role,"configuration-only");
  },
};
for (const [id,test] of Object.entries(cases)) { try {test();} catch(error) {console.error(id);throw error;} }
console.log("Project TLS report and privacy: " + Object.keys(cases).length + " cases passed.");

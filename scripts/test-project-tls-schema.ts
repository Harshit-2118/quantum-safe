import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { assertContract } from "../src/lib/report-contracts";
import { restrictTlsSource, TLS_SOURCE_UNVERIFIED, type TlsSourceReport } from "../src/lib/source-tls-report";

const graph = {version:"tls-project-1",inputs:6,
  python:{members:[],reasons:[]},node:{members:[1,3,6],reasons:[]}} as const;
const evidence: TlsSourceReport = {
  version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
  coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},node:{mode:"bounded",inputs:3,reasons:[]}},
  boundaries:TLS_SOURCE_UNVERIFIED,projectGraph:{...graph,python:{members:[],reasons:[]},node:{members:[1,3,6],reasons:[]}},
  observations:[{input:3,line:2,column:5,invocation:{input:1,line:2,column:5},consumer:"node.https.request",
    role:"client",confidence:"high",settings:[{name:"trust-chain",value:"disabled"}]}],
};
const row=evidence.observations[0];
const {projectGraph:_graph,...legacy}=evidence;
assertContract("source-tls",evidence);
assertContract("source-tls",{...legacy,observations:[{...row,invocation:{line:10,column:1}}]});
assert.throws(()=>assertContract("source-tls",legacy));
assert.throws(()=>assertContract("source-tls",{...evidence,scope:"web-upload"}));
assert.throws(()=>assertContract("source-tls",{...evidence,observations:[{...row,invocation:{...row.invocation,file:"SCHEMA_PROJECT_CANARY"}}]}));
assert.throws(()=>assertContract("source-tls",{...evidence,projectGraph:{...graph,node:{...graph.node,reasons:["SCHEMA_PROJECT_CANARY"]}}}));

const source = JSON.parse(readFileSync("schemas/source-tls-1.0.schema.json","utf8"));
const inventorySchema = JSON.parse(readFileSync("schemas/inventory-1.13.schema.json","utf8"));
const restrictedSchema = JSON.parse(readFileSync("schemas/redacted-1.0.schema.json","utf8"));
assert.deepEqual(source.properties.projectGraph,inventorySchema.properties.sourceTls.properties.projectGraph);
assert.deepEqual(source.properties.observations,inventorySchema.properties.sourceTls.properties.observations);
assert(!Object.hasOwn(restrictedSchema.properties.sourceTls.properties,"projectGraph"));

const inventory = JSON.parse(readFileSync("tests/fixtures/contracts/inventory.json","utf8"));
const alias = (index:number) => "file-" + String(index).padStart(4,"0");
inventory.syntaxAnalysis.files = [1,3,6].map(index=>({path:alias(index),status:"parsed"}));
const valid={...inventory,sourceTls:evidence};
assertContract("inventory",valid);
const partial = structuredClone(valid);
partial.syntaxAnalysis.files[2].status="parse-error"; // Admission is not a claim of parsed dependency.
partial.sourceTls.coverage.node.mode="partial";
partial.sourceTls.coverage.node.reasons=["analysis-failed"];
partial.sourceTls.projectGraph.node.reasons=["parse-failure"];
partial.summary.incomplete=true;
assertContract("inventory",partial);
for (const files of [
  valid.syntaxAnalysis.files.filter((file:{path:string})=>file.path!==alias(6)),
  [...valid.syntaxAnalysis.files,{path:alias(1),status:"parsed"}],
  valid.syntaxAnalysis.files.map((file:{path:string})=>({...file,path:file.path===alias(1)?"file-00001":file.path})),
]) assert.throws(()=>assertContract("inventory",{...valid,syntaxAnalysis:{...valid.syntaxAnalysis,files}}),/unknown or ambiguous input/);
assert.throws(()=>assertContract("inventory",{...partial,summary:{...partial.summary,incomplete:false}}));

const restricted = {...JSON.parse(readFileSync("tests/fixtures/contracts/redacted.json","utf8")),sourceTls:restrictTlsSource(evidence)};
assertContract("redacted",restricted);
assert.throws(()=>assertContract("redacted",{...restricted,sourceTls:{...restricted.sourceTls,projectGraph:graph}}));
console.log("Project TLS Draft-07 shapes, standalone/embedded/restricted compatibility and backed alias references passed.");

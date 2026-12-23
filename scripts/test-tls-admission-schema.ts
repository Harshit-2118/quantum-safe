import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { assertContract } from "../src/lib/report-contracts";
import { restrictTlsSource,TLS_SOURCE_UNVERIFIED,type TlsSourceReport } from "../src/lib/source-tls-report";

const empty={discovered:0,eligible:0,admitted:0,parsed:0,analyzed:0,unsupported:0,skipped:0,failed:0,notParsed:0,notAnalyzed:0,reasons:[]};
const admission:NonNullable<TlsSourceReport["admission"]>={version:"tls-admission-1",
  python:empty,node:{...empty,discovered:2,eligible:2,admitted:1,parsed:1,analyzed:1,skipped:1,reasons:["input-budget"]}};
const evidence:TlsSourceReport={version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
  coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},node:{mode:"partial",inputs:1,reasons:["input-budget"]}},
  boundaries:TLS_SOURCE_UNVERIFIED,observations:[],admission};
assertContract("source-tls",evidence);

const withBadPack = (patch:Record<string,unknown>)=>({...evidence,admission:{...admission,node:{...admission.node,...patch}}});
for (const malformed of [
  withBadPack({uri:"PRIVATE_CA_OR_URL"}),withBadPack({analyzed:6}),withBadPack({parsed:0.5}),
  withBadPack({discovered:Number.MAX_SAFE_INTEGER+1}),withBadPack({reasons:["PRIVATE_CA_OR_URL"]}),
  {...evidence,scope:"web-upload"},
]) assert.throws(()=>assertContract("source-tls",malformed));
assert.throws(()=>assertContract("source-tls",withBadPack({eligible:4,discovered:4})),/integrity/); // JSON shape valid, partition false.

const standalone=JSON.parse(readFileSync("schemas/source-tls-1.0.schema.json","utf8"));
const inventorySchema=JSON.parse(readFileSync("schemas/inventory-1.13.schema.json","utf8"));
const restrictedSchema=JSON.parse(readFileSync("schemas/redacted-1.0.schema.json","utf8"));
assert(!standalone.required.includes("admission"));
assert.deepEqual(standalone.properties.admission,inventorySchema.properties.sourceTls.properties.admission);
assert.deepEqual(standalone.properties.admission,restrictedSchema.properties.sourceTls.properties.admission);

const oldInventory=JSON.parse(readFileSync("tests/fixtures/contracts/inventory.json","utf8"));
const oldRestricted=JSON.parse(readFileSync("tests/fixtures/contracts/redacted.json","utf8"));
assertContract("inventory",oldInventory);
assertContract("redacted",oldRestricted);
const accepted={...oldInventory,sourceTls:evidence,summary:{...oldInventory.summary,incomplete:true}};
assertContract("inventory",accepted);
assert.throws(()=>assertContract("inventory",{...accepted,summary:{...accepted.summary,incomplete:false}}),/integrity/);
const redacted={...oldRestricted,sourceTls:restrictTlsSource(evidence),summary:{...oldRestricted.summary,incomplete:true}};
assertContract("redacted",redacted);
assert.deepEqual(redacted.sourceTls.admission,admission);
assert.throws(()=>assertContract("redacted",{...redacted,summary:{...redacted.summary,incomplete:false}}),/integrity/);
assert.throws(()=>assertContract("redacted",{...redacted,sourceTls:{...redacted.sourceTls,admission:{...admission,python:{...empty,members:[1]}}}}));
console.log("TLS admission schema round trips and cross-envelope incomplete checks passed.");

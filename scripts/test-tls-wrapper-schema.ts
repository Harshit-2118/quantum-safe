import assert from "node:assert/strict";
import { assertContract } from "../src/lib/report-contracts";
import { readTlsSourceRestricted, restrictTlsSource, TLS_SOURCE_UNVERIFIED, type TlsSourceReport } from "../src/lib/source-tls-report";
import { readFileSync } from "node:fs";

const direct = {input:1,line:2,column:1,consumer:"node.https.request",role:"client",confidence:"high",
  settings:[{name:"trust-chain",value:"enabled"}]} as const;
const a = {...direct,settings:[...direct.settings],invocation:{line:4,column:2}};
const b = {...a,invocation:{line:4,column:18}};
const report: TlsSourceReport = {version:"tls-source-1",evidenceKind:"static-configuration",scope:"local-project",
  coverage:{python:{mode:"not-inspected",inputs:0,reasons:[]},node:{mode:"bounded",inputs:1,reasons:[]}},
  boundaries:TLS_SOURCE_UNVERIFIED,observations:[a,b]};
assertContract("source-tls",report);
assertContract("source-tls",{...report,observations:[direct]});
for (const observations of [
  [{...a,invocation:{...a.invocation,path:"FIXTURE_SCHEMA_PATH"}}],
  [{...a,invocation:{line:0,column:1}}], [{...a,invocation:{line:2,column:1}}],
  [a,{...a,settings:[{name:"trust-chain",value:"disabled"}]}], [a,a],
]) assert.throws(()=>assertContract("source-tls",{...report,observations}));
assert.deepEqual(readTlsSourceRestricted(restrictTlsSource(report))?.counts,
  {observations:2,explicitReview:0,unknownOrConditional:0});
const standalone = JSON.parse(readFileSync("schemas/source-tls-1.0.schema.json","utf8"));
const inventory = JSON.parse(readFileSync("schemas/inventory-1.13.schema.json","utf8"));
const shape = standalone.properties.observations.items;
assert.deepEqual(shape,inventory.properties.sourceTls.properties.observations.items);
assert.equal(shape.properties.invocation.additionalProperties,false);
assert(!shape.required.includes("invocation"));
console.log("TLS invocation Draft-07 standalone and inventory contract round-trip passed");

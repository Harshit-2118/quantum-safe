/** Installed Ajv parity controls on the actual saved examples, with explicit
 * reader-only arithmetic controls; no raw scanner reports or fixture execution. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv from "ajv";
import { readPolicyDiff, policyDiffSchema } from "../src/lib/policy-diff-contract";
import { parseReviewDesk } from "../src/lib/review-desk";

const schema=JSON.parse(readFileSync("schemas/policy-diff-2.0.schema.json","utf8"));
assert.deepEqual(schema,policyDiffSchema);
const validate=new Ajv({allErrors:false}).compile(schema);
const encode=(v:unknown)=>new TextEncoder().encode(JSON.stringify(v));
const names=["jwt-measured","tls-aggregate","coverage-loss","restricted","unknowns","no-change","caller-swaps"];
const read=(id:string)=>readFileSync("tests/review-desk/examples/"+id+".json");
for(const id of names){
  const bytes=read(id),raw=JSON.parse(bytes.toString("utf8"));
  assert(validate(raw)&&readPolicyDiff(raw)&&parseReviewDesk(bytes).ok,id);
}
const bad=(edit:(raw:Record<string,unknown>)=>void)=>{
  const raw=JSON.parse(read("jwt-measured").toString("utf8"));
  edit(raw); assert(!validate(raw)&&!readPolicyDiff(raw)&&!parseReviewDesk(encode(raw)).ok);
};
bad(raw=>{raw.schemaVersion="3.0"});
bad(raw=>{raw.extra="QS_PRIVATE_CANARY";});
bad(raw=>{raw.sections=[];});
bad(raw=>{raw.inventory={};});
const impossible=JSON.parse(read("jwt-measured").toString("utf8"));
impossible.inventory.observationDelta=1;
// JSON Schema cannot express this cross-field arithmetic; the closed reader must reject.
assert(validate(impossible));
assert(!readPolicyDiff(impossible)&&!parseReviewDesk(encode(impossible)).ok);
console.log(JSON.stringify({runtime:process.version,installedAjv:true,validExamples:7,schemaRejections:4,closedArithmeticRejections:1}));

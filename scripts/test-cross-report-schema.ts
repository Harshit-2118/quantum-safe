import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Ajv from "ajv";

const ajv = new Ajv({ allErrors: true, strictKeywords: true });
const load = (path: string) => JSON.parse(readFileSync(path, "utf8"));
const inventory = load("schemas/inventory-1.13.schema.json");
const restricted = load("schemas/redacted-1.0.schema.json");
const validateLocation = ajv.compile(inventory.properties.inventory.items.properties.locations.items);
const validateAction = ajv.compile(inventory.properties.migrationActions.items);
const validateRestricted = ajv.compile(restricted.properties.inventory.items.properties.findings.items);
const completeReview = { findingId: "qs1-"+"a".repeat(64), evidenceHash: "b".repeat(64),
  decision: "dismissed", reviewer:"fixture", reason:"historical", reviewedAt: "2026-01-01T00:00:00Z" };
const core = { id: completeReview.findingId, evidenceHash: completeReview.evidenceHash,
  path: "example.py", line: 1, matchedText: "AES-GCM", assessment: "needs-review", assessmentReason: "static" };
assert(validateLocation({...core, review: {status:"current", record:completeReview}}), "archived shape is readable");
const metaRecord = {...completeReview, evidenceScope:"metadata-only"};
const meta = {...core, evidenceScope:"metadata-only", review:{status:"metadata-match", decisionApplied:false, record:metaRecord}};
assert(validateLocation(meta));
for (const review of [
  {...meta.review, status:"current"}, {...meta.review, decisionApplied:true}, {...meta.review, record:null},
]) assert.equal(validateLocation({...meta,review}), false, "metadata never applies a decision");
assert(!validateLocation({...core, review:{...meta.review,decisionApplied:true}}));
assert(validateLocation({...core,evidenceScope:"source-bound",review:{status:"current",
  decisionApplied:true,record:{...completeReview,evidenceScope:"source-bound"}}}));

const existing = load("tests/fixtures/contracts/inventory.json");
const action = existing.migrationActions.find((item: {subject:{kind:string}}) => item.subject.kind === "source-finding");
assert(action && validateAction(action));
const metaAction = {...action, evidenceScope:"metadata-only", recordApplied:false, state:"review-required",
  recordStatus:"scope-unknown", evidenceStatus:"inferred"};
assert(validateAction(metaAction));
for (const patch of [{recordApplied:true},{recordStatus:"current"},{state:"migration-planned"},{evidenceStatus:"reviewer-confirmed"}]) {
  assert.equal(validateAction({...metaAction,...patch}),false);
}
const redactedBase = {ordinal:1,assessment:"needs-review",reviewStatus:"unreviewed",actionState:"review-required",
  evidenceStatus:"inferred",planReadiness:"needs-operator-input"};
assert(validateRestricted(redactedBase), "archived restricted form still readable");
const restrictedMeta = {...redactedBase,evidenceScope:"metadata-only",reviewStatus:"metadata-match",
  decisionApplied:false,recordApplied:false,actionRecordStatus:"scope-unknown"};
assert(validateRestricted(restrictedMeta));
for (const patch of [{recordApplied:true},{reviewStatus:"current"},{actionRecordStatus:"current"},{actionState:"change-implemented"},
  {evidenceScope:"unknown", reviewStatus:"current"}, {evidenceScope:"unknown", evidenceStatus:"reviewer-confirmed"}]) {
  assert.equal(validateRestricted({...restrictedMeta,...patch}),false);
}
console.log("Cross-language review schemas accept archives and reject contradictory scope or authority.");

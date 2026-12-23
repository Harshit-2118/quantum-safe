import assert from "node:assert/strict";
import Ajv from "ajv";
import schema from "../schemas/web-scan-coverage-1.0.schema.json";
import { complete, partial } from "./test-web-report";

const validate = new Ajv({ allErrors: true, strictKeywords: true }).compile(schema);
assert.equal(validate(complete.coverage), true);
assert.equal(validate(partial.coverage), true);
assert.equal(validate({ ...partial.coverage, status: "complete" }), false);
assert.equal(validate({ ...complete.coverage, schemaVersion: "2.0" }), false);
assert.equal(validate({ ...complete.coverage, sourceExcerpt: "unexpected" }), false);
console.log("Web coverage 1.0 schema checks passed.");

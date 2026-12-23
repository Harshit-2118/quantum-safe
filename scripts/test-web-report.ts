import assert from "node:assert/strict";
import { buildCbom, buildSarif } from "../src/lib/export-formats";
import { aggregateResults, scanText } from "../src/lib/scanner";
import { buildWebCsv, buildWebJson, readWebReport, reportScope, type WebReportInput } from "../src/lib/web-scan-report";

const baseline = aggregateResults([], 1);
export const complete: WebReportInput = {
  ...baseline,
  coverage: {
    schemaVersion: "1.0", status: "complete", inputsAttempted: 1, inputsScanned: 1,
    inputsUnscanned: 0, omittedLines: 0,
    entries: [{ input: "paste", index: 1, mode: "regex-only", status: "complete", omittedLines: 0, reasons: [] }],
  },
};
export const partial: WebReportInput = {
  // Simulate contradictory/older consumers forwarding a score on a partial result.
  ...baseline,
  coverage: {
    schemaVersion: "1.0", status: "partial", inputsAttempted: 2, inputsScanned: 1,
    inputsUnscanned: 1, omittedLines: 1,
    entries: [
      { input: "paste", index: 1, mode: "regex-only", status: "partial", omittedLines: 1, reasons: ["line-length-limit"] },
      { input: "upload", index: 1, mode: "unscanned", status: "unscanned", omittedLines: null, reasons: ["upload-read-error"] },
    ],
  },
};

type SarifReport = { runs: { invocations: { executionSuccessful: boolean; properties: Record<string, unknown> }[] }[] };
type CbomReport = { metadata: { properties: { name: string; value: string }[] } };
const sarif = (candidate: WebReportInput) => (buildSarif(candidate) as SarifReport).runs[0].invocations[0];
const cbom = (candidate: WebReportInput) => new Map((buildCbom(candidate) as CbomReport).metadata.properties.map(p => [p.name, p.value]));
assert.equal(sarif(complete).executionSuccessful, true);
assert.equal(sarif(complete).properties.coverageStatus, "complete");
assert.equal(sarif(complete).properties.readinessGrade, "A");
assert.equal(cbom(complete).get("quantumsafe:readiness-grade"), "A");
assert.equal(buildWebJson(complete).readiness?.grade, "A");
assert.deepEqual(reportScope(complete).entryModes, ["regex-only"]);

const contradictory = {
  ...partial, coverage: { ...partial.coverage!, status: "complete" as const },
};
const invalidCounts = {
  ...partial, coverage: { ...partial.coverage!, omittedLines: 0 },
};
const inconsistentCompleteSummary = {
  ...complete, summary: { ...complete.summary, totalFilesScanned: 2 },
};
const inconsistentPartialSummary = {
  ...partial, summary: { ...partial.summary, totalFilesScanned: 0 },
};
const unsupported = {
  ...complete, coverage: { ...complete.coverage!, schemaVersion: "2.0" },
} as unknown as WebReportInput;
for (const [candidate, status] of [
  [partial, "partial"], [baseline, "unknown"], [contradictory, "unknown"],
  [invalidCounts, "unknown"], [unsupported, "unknown"],
  [inconsistentCompleteSummary, "unknown"], [inconsistentPartialSummary, "unknown"],
] as const) {
  assert.equal(reportScope(candidate).status, status);
  assert.equal(buildWebJson(candidate).readiness, null);
  assert.equal(buildWebJson(candidate).coverageStatus, status);
  assert.equal(sarif(candidate).executionSuccessful, false);
  assert.equal(sarif(candidate).properties.coverageStatus, status);
  assert(!("readinessGrade" in sarif(candidate).properties));
  assert(!("readinessScore" in sarif(candidate).properties));
  assert.equal(cbom(candidate).get("quantumsafe:coverage-status"), status);
  assert.equal(cbom(candidate).has("quantumsafe:readiness-grade"), false);
  assert.equal(cbom(candidate).has("quantumsafe:readiness-score"), false);
  const rows = buildWebCsv(candidate).split("\n");
  assert.equal(rows.length, 2, "zero findings must still have a coverage data row");
  assert.match(rows[1], /^"coverage",/);
  assert(rows[1].includes('"' + status + '"'));
}
const withCanary = structuredClone(partial);
Object.assign(withCanary.coverage!, { sourceExcerpt: "PRIVATE_CANARY_NOT_COVERAGE" });
Object.assign(withCanary.coverage!.entries[0], { fileName: "PRIVATE_CANARY_NOT_COVERAGE" });
assert.doesNotMatch(JSON.stringify(buildWebJson(withCanary).coverage), /PRIVATE_CANARY/);
assert.doesNotMatch(buildWebCsv(withCanary), /PRIVATE_CANARY/);
assert.doesNotMatch(JSON.stringify(sarif(withCanary).properties.coverage), /PRIVATE_CANARY/);
const actualFinding = aggregateResults(scanText("MD5;", "Pasted Text"), 1);
const scored: WebReportInput = { ...complete, ...actualFinding };
assert(reportScope(scored).readiness);
assert(buildWebJson(scored).readiness?.score === actualFinding.readiness.score);
assert.equal(sarif(scored).properties.filesScanned, 1);
assert.equal(cbom(scored).get("quantumsafe:files-scanned"), "1");
assert.equal(buildWebJson({ ...scored, readiness: baseline.readiness }).readiness, null,
  "a full grade for zero scored findings conflicts with a truly scored finding");

const missingReasons = structuredClone(partial);
missingReasons.coverage!.entries[0].reasons = [];
const duplicativeReasons = structuredClone(partial);
duplicativeReasons.coverage!.entries[0].reasons.push("line-length-limit");
const duplicateIndex = structuredClone(partial);
duplicateIndex.coverage!.entries[1] = { ...duplicateIndex.coverage!.entries[0] };
const misplaced = structuredClone(partial);
misplaced.coverage!.entries[0].mode = "syntax";
const stillScannedButNoCoverage = structuredClone(complete);
stillScannedButNoCoverage.summary.critical = 1;
const malformedFinding = { ...complete, findings: [{ file: "inert", rule: null }] };
for (const candidate of [null, {}, malformedFinding, missingReasons, duplicativeReasons, duplicateIndex, misplaced,
  stillScannedButNoCoverage, { ...complete, readiness: null }, { ...complete, readiness: { grade: "A", score: 100 } },
  { ...complete, readiness: { ...baseline.readiness, grade: "F" } },
  { ...complete, readiness: { ...baseline.readiness, factors: [...baseline.readiness.factors].reverse().map(
    (factor, i) => i === 0 ? { ...factor, score: 1 } : factor) } }]) {
  const result = buildWebJson(candidate);
  assert.equal(result.coverageStatus, "unknown");
  assert.equal(result.readiness, null);
  assert.equal(result.coverage, null);
  assert.match(buildWebCsv(candidate).split("\n")[1], /^"coverage","","unknown"/);
  const invocation = sarif(candidate as WebReportInput);
  assert.equal(invocation.executionSuccessful, false);
  assert.equal(invocation.properties.coverageStatus, "unknown");
  assert(!("readinessGrade" in invocation.properties));
  assert(!("filesScanned" in invocation.properties));
  const bom = cbom(candidate as WebReportInput);
  assert.equal(bom.get("quantumsafe:coverage-status"), "unknown");
  assert.equal(bom.has("quantumsafe:readiness-grade"), false);
  assert.equal(bom.has("quantumsafe:files-scanned"), false);
}

assert.equal(readWebReport(null), null);
assert.equal(readWebReport(malformedFinding), null);
assert.equal(readWebReport(complete)?.readiness?.grade, "A");
assert.equal(readWebReport({ ...complete, readiness: { score: 100 } })?.readiness, null);
assert.equal(reportScope(readWebReport(partial)).status, "partial");
assert.equal(reportScope(readWebReport(baseline)).status, "unknown");
const allUnscanned: WebReportInput = {
  ...aggregateResults([], 0), readiness: null,
  coverage: { schemaVersion: "1.0", status: "partial", inputsAttempted: 1, inputsScanned: 0,
    inputsUnscanned: 1, omittedLines: 2, entries: [
      { input: "paste", index: 1, mode: "regex-only", status: "unscanned", omittedLines: 2, reasons: ["line-length-limit"] },
    ] },
};
assert.equal(reportScope(allUnscanned).status, "partial");
assert.equal(buildWebJson(allUnscanned).summary?.totalFindings, 0);
assert.equal(sarif(allUnscanned).properties.filesScanned, 0);
assert.equal(cbom(allUnscanned).get("quantumsafe:files-scanned"), "0");

console.log("Web report and JSON/CSV/SARIF/CBOM tests passed: legacy, partial, malformed, contradictions, omissions, and grade controls.");

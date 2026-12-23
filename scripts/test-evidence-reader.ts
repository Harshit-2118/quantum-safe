/** Pure runtime consumer checks. The closed TLS payload is test data, not analyzer evidence. */
import assert from "node:assert/strict";
import { buildCbom, buildSarif } from "../src/lib/export-formats";
import { detectPqcSignals, type QuantumScoreReport } from "../src/lib/quantum-score";
import { aggregateResults, scanText } from "../src/lib/scanner";
import { TLS_SOURCE_UNVERIFIED, type TlsSourceReport } from "../src/lib/source-tls-report";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";

const result = (name: string) => console.log(JSON.stringify({ case: name, status: "pass", kind: "consumer" }));
const source = "key = RSA.generate(2048)";
const withComment = source + "\r\n# café 🧪 TODO: use ML-KEM-768";
const bits = (score: QuantumScoreReport) => ({
  grade: score.grade, score: score.score, factors: score.factors.map(({ key, score, weight }) => ({ key, score, weight })),
});
const legacy = aggregateResults(scanText(source, "Input 1"), 1);
const noted = aggregateResults(scanText(withComment, "Input 1"), 1,
  { filesWithPqc: 1, signals: detectPqcSignals(withComment) });
assert.equal(legacy.findings.length, 1);
assert.deepEqual(noted.readiness.pqcSignals, ["ML-KEM-768"]);
assert.deepEqual(bits(noted.readiness), bits(legacy.readiness));
assert.equal(readWebReport(legacy)?.readiness, null);
result("EVC05");

const tls: TlsSourceReport = {
  version: "tls-source-1", evidenceKind: "static-configuration", scope: "web-upload",
  coverage: { python: { mode: "not-inspected", inputs: 0, reasons: [] },
    node: { mode: "bounded", inputs: 1, reasons: [] } },
  boundaries: TLS_SOURCE_UNVERIFIED,
  observations: [{ input: 1, line: 2, column: 12, invocation: { line: 3, column: 1 },
    consumer: "node.https.request", role: "client", confidence: "high",
    settings: [{ name: "trust-chain", value: "disabled" }] }],
};
const canary = "PrivateEvidenceReaderCanary";
const input = {
  ...legacy,
  findings: legacy.findings.map(row => ({ ...row, matchedText: canary })),
  coverage: { schemaVersion: "1.0", status: "partial", inputsAttempted: 2, inputsScanned: 1,
    inputsUnscanned: 1, omittedLines: 0, entries: [
      { input: "upload", index: 1, mode: "syntax", status: "complete", omittedLines: 0, reasons: [] },
      { input: "upload", index: 2, mode: "unscanned", status: "unscanned", omittedLines: null, reasons: ["invalid-utf8"] },
    ] },
  sourceTls: tls,
};
const received = readWebReport(JSON.parse(JSON.stringify(input)));
assert(received);
assert.equal(received.readiness, null);
assert.deepEqual(received.sourceTls?.observations, tls.observations);
assert.deepEqual(received.coverage?.entries[1].reasons, ["invalid-utf8"]);
const all = (v: unknown) => [buildWebJson(v), buildWebCsv(v), buildSarif(v), buildCbom(v)];
assert(!JSON.stringify(all(input)).includes(canary));
const forged: typeof input = structuredClone(input);
forged.sourceTls.observations[0].invocation = { input: 2, line: 1, column: 1 };
const rejected = buildWebJson(forged);
assert.equal(rejected.coverageStatus, "unknown");
assert.equal(rejected.readiness, null);
assert.equal(rejected.sourceTls, undefined);
result("EVC06");

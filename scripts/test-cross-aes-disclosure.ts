import assert from "node:assert/strict";
import { type AesEvidence, readAesEvidence, hasPotentialAesSource } from "../src/lib/aes-evidence";
import { AES_API_RULE, type Finding } from "../src/lib/crypto-rules";
import { browserAesFlow, discloseBrowserAesScope } from "../src/lib/aes-disclosure";
import { aggregateResults } from "../src/lib/scanner";
import { buildWebJson, buildWebCsv, reportScope } from "../src/lib/web-scan-report";
import { buildCbom, buildSarif } from "../src/lib/export-formats";
import { catalogAnalystFinding } from "../src/app/analyst-catalog";

const marker = "No-Report-AES-Filename-Or-Source-Canary";
const evidence: AesEvidence = {
  version: "aes-static-1", provider: "node-crypto", mode: "GCM", role: "update", direction: "encrypt",
  keySource: "unknown", ivSource: "caller-supplied", nonceSource: "unknown", counterSource: "unknown",
  authentication: "unknown", tagFormat: "separate", configuredKeyBits: 128, tagBytes: 16, reasons: ["input-handling"],
};
const flow: Finding["dataFlow"] = {
  resolvedCallee: "node:crypto.Cipheriv.update", algorithm: "AES-GCM", operation: "encryption",
  algorithmStatus: "known-family", keySizeStatus: "unverified", evidence: [{ line: 1, kind: "aes-key-argument", column: 2, path: marker }],
  conditional: false, method: marker, aes: evidence,
};
const f: Finding = { id: marker, file: marker, line: 2, column: 5, rule: { ...AES_API_RULE, name: "AES-GCM", explanation: marker },
  explanation: marker, matchedText: marker, assessment: "needs-review", assessmentReason: marker, dataFlow: flow };
const coverage = {
  schemaVersion: "1.0", status: "complete", inputsAttempted: 1, inputsScanned: 1, inputsUnscanned: 0, omittedLines: 0,
  entries: [{ input: "upload", mode: "syntax", index: 1, status: "complete", omittedLines: 0, reasons: [] }],
};
assert(hasPotentialAesSource("const c = createCipheriv(name, key, iv)"));
assert(hasPotentialAesSource('const a = {name:"aes-ctr", counter, length: 64}'));
assert(!hasPotentialAesSource("from Crypto.PublicKey import RSA"));
assert.equal(browserAesFlow(f)?.aes?.configuredKeyBits, 128);
assert.equal(browserAesFlow(f)?.evidence[0]?.path, undefined);
assert.equal(discloseBrowserAesScope(f, 1, 2)?.file, "Input 2");
assert.equal(catalogAnalystFinding(f), null);
assert.equal(readAesEvidence({...evidence,direction:"decrypt"}, flow.resolvedCallee, flow.algorithm, "decryption"), undefined);
assert.equal(readAesEvidence({...evidence,counterLengthBits:64}, flow.resolvedCallee, flow.algorithm, "encryption"), undefined);
assert.equal(readAesEvidence({...evidence,tagLengthBits:128}, flow.resolvedCallee, flow.algorithm, "encryption"), undefined);
const r = {...aggregateResults([f], 1), coverage};
assert.equal(reportScope(r).status, "complete");
assert.equal(reportScope(r).readiness?.score, aggregateResults([], 1).readiness.score);
for (const data of [JSON.stringify(buildWebJson(r)), buildWebCsv(r), JSON.stringify(buildSarif(r)), JSON.stringify(buildCbom(r))]) {
  assert(!data.includes(marker), "Browser result or formatter must not echo untrusted provenance");
  assert(!data.includes("nistQuantumSecurityLevel"), "Typed evidence grants no PQ credit");
}
const unknown = { ...r, findings: [{ ...f, dataFlow: { ...flow, aes: { ...evidence, secret: marker } } }] };
assert.equal(reportScope(unknown).status, "unknown");
assert.equal(reportScope(unknown).inspected, null);
assert(!JSON.stringify(buildWebJson(unknown)).includes(marker));
assert.equal(reportScope({...r, summary: {...r.summary, uniqueAlgorithms: [marker]}}).status, "unknown");
console.log("Cross-language AES browser projection and four export controls passed (no browser or parser run).");

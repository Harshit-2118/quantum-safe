import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { identifyFindings } from "../src/lib/cli-evidence";
import type { Finding } from "../src/lib/crypto-rules";
import {
  classifyDevelopmentMigration, DEVELOPMENT_CANDIDATE_IDENTITY, indexDevelopmentCandidates, type CandidateSource,
} from "../src/lib/development-candidate-identity";
import { reviewQueue } from "../src/lib/evaluation-review";
import { annotatePython } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";

const sourceUrl = "https://example.invalid/synthetic-development-only";
const path = "fixture.py";
function sourceFor(source: string, file = path, repository = "synthetic/example"): CandidateSource {
  return {
    path: file, repository, sourceSha256: createHash("sha256").update(source).digest("hex"),
    legacySourceBlob: createHash("sha1").update("blob " + Buffer.byteLength(source) + "\0").update(source).digest("hex"),
  };
}

// These strings are parsed only. The test never imports PyNaCl, executes an
// application, generates keys, or supplies real keys/messages/signatures.
const sourceLines = ["from nacl.signing import SigningKey, VerifyKey", "sk = SigningKey(seed)", "vk = VerifyKey(key)"];
const directSource = [...sourceLines, "sk.sign(message)", "vk.verify(signed_message)", ""].join("\n");
const wrapperSource = [...sourceLines, "def route(f, message):", "    return f(message)",
  "route(sk.sign, message)", "route(vk.verify, signed_message)", ""].join("\n");

async function analyzeOperations(code: string) {
  const analyzed = await annotatePython(code, process.env.QS_TEST_PYTHON || "python", scanText(code, path), path);
  assert.equal(analyzed.status, "parsed");
  assert.equal(analyzed.flowSummary?.limitReached, false);
  const pair = analyzed.findings.filter(f => ["signing", "verification"].includes(f.dataFlow?.operation ?? ""));
  assert.deepEqual(pair.map(f => f.dataFlow?.operation).sort(), ["signing", "verification"]);
  return pair;
}

async function main() {
  const direct = await analyzeOperations(directSource);
  const wrapped = await analyzeOperations(wrapperSource);
  const source = sourceFor(wrapperSource);
  assert.deepEqual(wrapped.map(f => [f.line, f.column, f.rule.name, f.dataFlow?.method]),
    [[5, 12, "Ed25519", "bounded-python-static-flow"], [5, 12, "Ed25519", "bounded-python-static-flow"]]);
  assert.equal(new Set(wrapped.map(f => f.dataFlow?.resolvedCallee)).size, 2);

  const legacyQueue = reviewQueue(sourceUrl, source.legacySourceBlob, wrapped);
  const directQueue = reviewQueue(sourceUrl, sourceFor(directSource).legacySourceBlob, direct);
  assert.notEqual(directQueue[0].candidateId, directQueue[1].candidateId);
  assert.equal(wrapped[0].id, wrapped[1].id, "worker's local placeholder is shared at this syntax site");
  assert.equal(legacyQueue[0].candidateId, legacyQueue[1].candidateId, "old review grouping can conflate the operation");
  const presented = identifyFindings(wrapped, wrapperSource);
  assert.equal(new Set(presented.map(f => f.id)).size, 2, "normal CLI IDs get separate occurrence counters");
  assert.equal(new Set(presented.map(f => f.evidenceHash)).size, 2, "normal CLI evidence retains the operation");
  const reversedPresented = identifyFindings([...wrapped].reverse(), wrapperSource);
  assert.equal(reversedPresented[0].id, presented[0].id, "these CLI IDs encode occurrence position, not operation");
  assert.notEqual(reversedPresented[0].dataFlow?.operation, presented[0].dataFlow?.operation);
  assert.notEqual(reversedPresented[0].evidenceHash, presented[0].evidenceHash);
  console.log("PASS actual analyzer, legacy queue, CLI ID and evidence distinctions");

  const result = indexDevelopmentCandidates([{ source, findings: wrapped }]);
  assert.equal(result.identityVersion, DEVELOPMENT_CANDIDATE_IDENTITY);
  assert.equal(result.candidates.length, 2);
  assert(result.candidates.every(f => /^qscd1-[a-f0-9]{64}$/.test(f.candidateId)));
  assert.equal(new Set(result.candidates.map(x => x.candidateId)).size, 2);
  assert.deepEqual(result.candidates.map(x => x.operation).sort(), ["signing", "verification"]);
  const legacyCandidateId = legacyQueue[0].candidateId;
  assert.deepEqual(result.collisions, [{
    legacyCandidateId, candidateIds: result.candidates.map(f => f.candidateId), reasons: ["legacy-id-splits"],
  }]);
  const decisionOutsidePrototype = { candidateId: legacyCandidateId, source, decision: "PRIVATE_CANARY_NEVER_COPY_APPROVAL" };
  const split = classifyDevelopmentMigration(result, [decisionOutsidePrototype]);
  assert.equal(split[0].disposition, "renewed-review");
  assert.deepEqual(split[0].candidateIds, result.candidates.map(f => f.candidateId));
  assert(!JSON.stringify(split).includes("PRIVATE_CANARY"), "no legacy approval or other decisions can migrate");
  assert(!JSON.stringify(result).includes("return f(message)"), "prototype does not output matched source");
  console.log("PASS split identity and one-to-many renewed-review mapping");

  const one = indexDevelopmentCandidates([{ source, findings: [wrapped[0]] }]);
  assert.equal(classifyDevelopmentMigration(one, [decisionOutsidePrototype])[0].disposition, "reference-only");
  const duplicateOld = classifyDevelopmentMigration(one, [decisionOutsidePrototype, decisionOutsidePrototype])[0];
  assert.equal(duplicateOld.legacyRecords, 2);
  assert.equal(duplicateOld.disposition, "renewed-review");
  assert.deepEqual(duplicateOld.reasons, ["duplicate-legacy-records"]);
  const wrongBlob = { ...source, legacySourceBlob: "a".repeat(40) };
  const wrongProof = { candidateId: legacyCandidateId, source: wrongBlob };
  assert.equal(classifyDevelopmentMigration(one, [wrongProof])[0].disposition, "unmatched");
  const conflictingProofs = classifyDevelopmentMigration(one, [wrongProof, decisionOutsidePrototype]);
  assert.equal(conflictingProofs[0].disposition, "renewed-review");
  assert.equal(conflictingProofs[0].legacyRecords, 2);
  const changedContent = sourceFor(wrapperSource + "# another source revision\n");
  const otherSource = indexDevelopmentCandidates([{ source: changedContent, findings: wrapped }]);
  assert(otherSource.candidates.every(c => !result.candidates.some(original => c.candidateId === original.candidateId)));
  assert.equal(classifyDevelopmentMigration(otherSource, [decisionOutsidePrototype])[0].disposition, "unmatched");
  console.log("PASS unique reference, duplicate old records and stale/mismatched scope");

  const replay = indexDevelopmentCandidates([{ source, findings: [wrapped[0], wrapped[0]] }, { source, findings: [wrapped[0]] }]);
  assert.equal(replay.candidates.length, 1);
  assert.equal(replay.candidates[0].occurrences, 3);
  assert.equal(replay.candidates[0].variants.length, 1);
  assert.equal(replay.candidates[0].variants[0].occurrences, 3);
  assert.equal(replay.candidates[0].candidateId, one.candidates[0].candidateId);
  assert.deepEqual(replay.collisions, []);
  const reordered: Finding = { ...wrapped[0], id: "presentation-id-only", explanation: "cosmetic wording only",
    dataFlow: Object.fromEntries(Object.entries(wrapped[0].dataFlow!).reverse()) as unknown as Finding["dataFlow"] };
  assert.deepEqual(indexDevelopmentCandidates([{ source, findings: [reordered] }]), one);
  const changedEvidence: Finding = { ...wrapped[0], dataFlow: { ...wrapped[0].dataFlow!, conditional: !wrapped[0].dataFlow!.conditional } };
  const disagreement = indexDevelopmentCandidates([{ source, findings: [wrapped[0], reordered, changedEvidence] }]);
  assert.equal(disagreement.candidates[0].candidateId, one.candidates[0].candidateId);
  assert.deepEqual(disagreement.candidates[0].variants.map(v => v.occurrences).sort(), [1, 2]);
  assert.deepEqual(disagreement.collisions[0].reasons, ["conflicting-evidence"]);
  assert.equal(classifyDevelopmentMigration(disagreement, [decisionOutsidePrototype])[0].disposition, "renewed-review");
  assert.deepEqual(disagreement, indexDevelopmentCandidates([{ source, findings: [changedEvidence, reordered, wrapped[0]] }]));
  const changedPolicy: Finding = { ...wrapped[0], rule: { ...wrapped[0].rule,
    category: "Protocol", migrationDeadline: "Synthetic different remediation horizon" } };
  const policyDisagreement = indexDevelopmentCandidates([{ source, findings: [wrapped[0], changedPolicy] }]);
  assert.equal(policyDisagreement.candidates[0].candidateId, one.candidates[0].candidateId);
  assert.equal(policyDisagreement.candidates[0].variants.length, 2);
  assert.deepEqual(policyDisagreement.collisions[0].reasons, ["conflicting-evidence"]);
  assert.equal(classifyDevelopmentMigration(policyDisagreement, [decisionOutsidePrototype])[0].disposition, "renewed-review");
  console.log("PASS exact-replay suppression, stable IDs and conflicting evidence detail");

  const anotherStaticCallee: Finding = { ...wrapped[0],
    dataFlow: { ...wrapped[0].dataFlow!, resolvedCallee: "cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.sign" } };
  const byBinding = indexDevelopmentCandidates([{ source, findings: [wrapped[0], anotherStaticCallee] }]);
  assert.equal(byBinding.candidates.length, 2, "two different static provider targets must not merge as approvals");
  assert.deepEqual(byBinding.collisions[0].reasons, ["legacy-id-splits"]);
  const noOperation: Finding = { ...wrapped[0], dataFlow: { ...wrapped[0].dataFlow!, operation: undefined } };
  const rawReference: Finding = { ...wrapped[0], dataFlow: undefined, matchedText: "synthetic reference" };
  const references = indexDevelopmentCandidates([{ source, findings: [noOperation, rawReference] }]);
  assert(references.candidates.every(f => f.operation === null && f.resolvedCallee === null));
  const noColumn: Finding = { ...wrapped[0], column: undefined };
  const explicitColumn: Finding = { ...wrapped[0], column: 1 };
  const missingPositions = indexDevelopmentCandidates([{ source, findings: [noColumn, explicitColumn] }]);
  assert.deepEqual(missingPositions.candidates.map(f => f.column).sort(), [1, null]);
  const missingOnly = indexDevelopmentCandidates([{ source, findings: [noColumn] }]);
  const inferredCoordinate = classifyDevelopmentMigration(missingOnly, [{ source, candidateId: missingOnly.candidates[0].legacyCandidateId }])[0];
  assert.equal(inferredCoordinate.disposition, "renewed-review");
  assert.deepEqual(inferredCoordinate.reasons, ["missing-column"]);
  console.log("PASS provider discrimination only on typed operations and unknown coordinates");

  const anotherFile = sourceFor(wrapperSource, "copy.py");
  const anotherRepository = sourceFor(wrapperSource, path, "synthetic/other");
  const copy = [wrapped[0]].map(f => ({ ...f, file: anotherFile.path }));
  const input = [{ source, findings: [wrapped[0]] }, { source: anotherFile, findings: copy },
    { source: anotherRepository, findings: [wrapped[0]] }];
  const acrossScopes = indexDevelopmentCandidates(input);
  assert.equal(acrossScopes.candidates.length, 3);
  assert.deepEqual(acrossScopes.collisions[0].reasons, ["legacy-id-reused-across-scopes"]);
  assert.deepEqual(indexDevelopmentCandidates([...input].reverse()), acrossScopes);
  const scopedResult = classifyDevelopmentMigration(acrossScopes, [decisionOutsidePrototype])[0];
  assert.equal(scopedResult.disposition, "renewed-review");
  assert.deepEqual(scopedResult.candidateIds, [one.candidates[0].candidateId], "migration must not join other paths");
  assert.equal(classifyDevelopmentMigration(one, [{ ...decisionOutsidePrototype, source: anotherFile }])[0].disposition, "unmatched");
  assert.throws(() => indexDevelopmentCandidates([{ source: { ...source, path: "../fixture.py" }, findings: [] }]));
  assert.throws(() => indexDevelopmentCandidates([{ source: anotherFile, findings: wrapped }]));
  assert.throws(() => indexDevelopmentCandidates([{ source, findings: wrapped }, { source: wrongBlob, findings: [] }]));
  assert.throws(() => classifyDevelopmentMigration(one, [{ source, candidateId: "wrong" }]));
  const unsupportedVersion = { ...one, identityVersion: "synthetic-old-version" } as unknown as typeof one;
  assert.throws(() => classifyDevelopmentMigration(unsupportedVersion, [decisionOutsidePrototype]), /Unsupported/);
  console.log("PASS cross-scope isolation and validation");

  console.log("Development candidate identity checks passed (6 groups; frozen pathways unchanged).");
}

void main().catch(error => { console.error(error); process.exitCode = 1; });

import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { identifyFindings, resolveFindingReview } from "../src/lib/cli-evidence";
import { assertContract } from "../src/lib/report-contracts";
import { redactReport } from "../src/lib/redacted-report";
import { scanText } from "../src/lib/scanner";

const suite = mkdtempSync(path.join(tmpdir(), "quantumsafe-aes-cli-"));
const root = path.join(suite, "source");
const reviews = path.join(suite, "reviews.json");
const actions = path.join(suite, "actions.json");
const python = process.env.QS_TEST_PYTHON || (process.platform === "win32" ? "python" : "python3");
const markers = ["OpaqueKeyFixture", "OpaqueNonceFixture!", "OpaqueCTFixture!",
  "OpaqueTagFixture", "OpaquePlaintextFixture!", "UnexpectedAesLiteralHost", "PqcSuffixCanary",
  "UnrelatedJSPayload", "AliasExfilCanary", "AlternateFixture", "EscapedTokenCanary"];
const runWithStatus = (semantic: boolean, expectedStatus: number, ...args: string[]) => {
  const result = spawnSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"), "scripts/cli.ts", root,
    ...(semantic ? ["--python-syntax", python] : []), ...args], { encoding: "utf8", maxBuffer: 4 * 1024 * 1024 });
  assert.equal(result.error, undefined);
  assert.equal(result.status, expectedStatus, result.stderr);
  assert(!markers.some(marker => result.stdout.includes(marker)), "Report contains a source-material canary");
  return result.stdout;
};
const runMode = (semantic: boolean, ...args: string[]) => runWithStatus(semantic, 0, ...args);
const run = (...args: string[]) => runMode(true, ...args);
const source = (keyExpression: string) =>
  "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n" +
  "from Crypto.Cipher import AES\n" +
  "from os import urandom\n" +
  "from inputs import payload\n" +
  "AliasExfilCanary = AESGCM(" + keyExpression + ")\n" +
  "AliasExfilCanary.encrypt(b'OpaqueNonceFixture!', payload, None); AliasExfilCanary.encrypt(urandom(12), payload, None)\n" +
  "AESGCM(b'OpaqueKeyFixture').decrypt(urandom(12), b'OpaqueCTFixture!', None)\n" +
  "cbc = AES.new(urandom(16), AES.MODE_CBC, iv=urandom(16)); cbc.encrypt(payload)\n" +
  "gcm = AES.new(urandom(16), AES.MODE_GCM, nonce=urandom(12)); gcm.decrypt_and_verify(payload, b'OpaqueTagFixture')\n";
try {
  mkdirSync(root);
  const appPath = path.join(root, "app.py");
  writeFileSync(appPath, source("b'OpaqueKeyFixture'"));
  writeFileSync(path.join(root, "inputs.py"),
    "payload = b'http://UnexpectedAesLiteralHost.invalid/OpaquePlaintextFixture! ML-KEM-PqcSuffixCanary'\n");
  writeFileSync(path.join(root, "unrelated.mjs"), 'export const url = "http://UnrelatedJSPayload.invalid";\n');
  const lexical = JSON.parse(runMode(false, "--format", "json"));
  assert.equal(lexical.syntaxAnalysis.pythonProject, null);
  assert.equal(lexical.provenance.sourceFiles.length, 0);
  assert.equal(lexical.connectionMap.references.length, 0);
  assert.equal(lexical.pqcSignals.length, 0);
  assert.doesNotMatch(JSON.stringify(lexical), /app\.py|inputs\.py|unrelated\.mjs/);
  const localLabels = lexical.syntaxAnalysis.files.map((file: {path:string}) => file.path);
  assert.equal(new Set(localLabels).size, 3);
  assert.ok(localLabels.every((label:string) => /^file-[0-9]+$/.test(label)));
  assert.ok(lexical.inventory.flatMap((i: {locations:unknown[]}) => i.locations).every((row: {path:string;evidenceScope:string}) =>
    localLabels.includes(row.path) && row.evidenceScope === "metadata-only"));
  assert(!JSON.stringify(lexical.inventory).includes("aes-static-1"));
  const first = JSON.parse(run("--format", "json", "--export-reviews", reviews, "--export-actions", actions));
  assert.equal(first.summary.incomplete, false);
  assert.equal(first.summary.metadataMatchedReviews, 0);
  assert.equal(first.summary.scopeUnknownReviews, 0);
  assert.equal(first.syntaxAnalysis.pythonProject.projectHash, null);
  assert.equal(first.provenance.sourceFiles.length, 0);
  assert.doesNotMatch(JSON.stringify(first), /app\.py|inputs\.py|unrelated\.mjs/);
  assert.ok(first.inventory.flatMap((i:{locations:unknown[]})=>i.locations).some((row:{dataFlow?:{evidence:{path?:string}[]}}) =>
    row.dataFlow?.evidence.some(step=>!!step.path && /^file-[0-9]+$/.test(step.path))));
  const rows = first.inventory.flatMap((rule: { locations: unknown[] }) => rule.locations);
  const grants = rows.filter((row: { line: number; dataFlow?: { aes?: { role: string } } }) =>
    row.line === 6 && row.dataFlow?.aes?.role === "encrypt");
  assert.equal(grants.length, 2);
  assert.notEqual(grants[0].id, grants[1].id);
  assert.equal(grants[0].evidenceScope, "metadata-only");
  assert.deepEqual(grants[0].review, {status:"unreviewed",record:null,decisionApplied:false});
  assert.notEqual(grants[0].column, grants[1].column);
  assert(grants.every((row: { dataFlow: { projectHash?: string } }) => !row.dataFlow.projectHash));
  assert(first.inventory.some((item: { algorithm: string }) => item.algorithm === "AES API"));
  const saved = JSON.parse(readFileSync(reviews, "utf8"));
  const reviewed = saved.records.find((row: { findingId: string }) => row.findingId === grants[0].id);
  Object.assign(reviewed, { decision: "dismissed", reviewer: "offline-test", reason: "static observation only, app.py historical path",
    reviewedAt: "2026-01-01T00:00:00Z" });
  writeFileSync(reviews, JSON.stringify(saved));
  const action = first.migrationActions.find((item: { subject: { findingId: string } }) => item.subject.findingId === grants[0].id);
  assert.equal(action.state, "review-required");
  const declarations = JSON.parse(readFileSync(actions, "utf8"));
  const declaration = declarations.records.find((record: { actionId: string }) => record.actionId === action.id);
  Object.assign(declaration, { requestedState: "inventory-observation", owner: "offline-test",
    reason: "metadata-only scope must not apply this state, inputs.py historical path", updatedBy: "offline-test", updatedAt: "2026-01-01T00:00:00Z" });
  writeFileSync(actions, JSON.stringify(declarations));
  // Same-length different material deliberately has the same public evidence.
  // Even that matching metadata must not suppress a review or apply an action.
  writeFileSync(appPath, source("b'AlternateFixture'"));
  const matching = JSON.parse(run("--format", "json", "--reviews", reviews, "--actions", actions));
  const locate = (report: typeof first) => report.inventory.flatMap((item: { locations: unknown[] }) => item.locations)
    .find((row: { id: string }) => row.id === grants[0].id);
  assert.equal(locate(matching).review.status, "metadata-match");
  assert.equal(locate(matching).review.record.decision, "dismissed");
  assert.equal(locate(matching).review.decisionApplied, false);
  assert.equal(matching.summary.metadataMatchedReviews, 1);
  assert.equal(matching.summary.staleReviews, 0);
  assert.doesNotMatch(JSON.stringify(matching), /app\.py|inputs\.py|unrelated\.mjs|offline-test/);
  const retained = matching.migrationActions.find((item: { id: string }) => item.id === action.id);
  assert.equal(retained.state, "review-required");
  assert.equal(retained.recordStatus, "metadata-match");
  assert.equal(retained.recordApplied, false);
  assert.equal(retained.operatorRecord.requestedState, "inventory-observation");
  assert.notEqual(retained.evidenceStatus, "reviewer-confirmed");
  const text = run("--reviews", reviews, "--actions", actions);
  assert.match(text, /metadata-match \(metadata-only\); historical intent: dismissed; not applied/);
  assert.match(text, /declaration metadata-match \(historical only; not applied\)/);
  assert.doesNotMatch(text, /applied decision: dismissed|app\.py|inputs\.py|unrelated\.mjs/);
  const redactedText = run("--format", "json", "--redact", "--reviews", reviews, "--actions", actions);
  const redacted = JSON.parse(redactedText);
  assert.match(redactedText, /"AES API"/);
  assert.doesNotMatch(redactedText, /app\.py|inputs\.py|unrelated\.mjs|resolvedCallee|evidenceHash|keySource|offline-test|dismissed/);
  const matchingRestricted = redacted.inventory.flatMap((item: {findings: unknown[]}) => item.findings)
    .find((row: {reviewStatus: string}) => row.reviewStatus === "metadata-match");
  assert.equal(matchingRestricted.decisionApplied, false);
  assert.equal(matchingRestricted.recordApplied, false);
  assert.equal(matchingRestricted.actionState, "review-required");
  assert.equal(redacted.summary.metadataMatchedReviews, 1);
  assertContract("redacted", redacted);
  const inventedRestrictedAuthority = structuredClone(redacted);
  const invented = inventedRestrictedAuthority.inventory.flatMap((item: {findings: unknown[]}) => item.findings)
    .find((row: {reviewStatus:string}) => row.reviewStatus === "metadata-match");
  invented.decisionApplied = true;
  assert.throws(() => assertContract("redacted", inventedRestrictedAuthority));

  const contradictory = structuredClone(matching);
  locate(contradictory).review.status = "current";
  locate(contradictory).review.decisionApplied = true;
  assert.throws(() => assertContract("inventory", contradictory));
  const missingScope = structuredClone(matching);
  const oldRow = locate(missingScope);
  delete oldRow.evidenceScope; delete oldRow.review.decisionApplied;
  oldRow.review.status = "current";
  const oldAction = missingScope.migrationActions.find((item: {id:string}) => item.id === action.id);
  delete oldAction.evidenceScope; delete oldAction.recordApplied;
  oldAction.recordStatus = "current"; oldAction.state = "inventory-observation"; oldAction.evidenceStatus = "reviewer-confirmed";
  const projectedLegacy = redactReport(missingScope);
  const oldRestricted = projectedLegacy.inventory.flatMap(item => item.findings).find(row => row.reviewStatus === "scope-unknown");
  assert.equal(oldRestricted?.decisionApplied, false);
  assert.equal(oldRestricted?.recordApplied, false);
  assert.equal(oldRestricted?.actionState, "review-required");

  for (const scope of [undefined, "source-bound"]) {
    const historicalPath = path.join(suite, scope ? "contradictory.json" : "legacy.json");
    const legacy = structuredClone(saved);
    const target = legacy.records.find((record: {findingId:string}) => record.findingId === grants[0].id);
    if (scope) target.evidenceScope = scope; else delete target.evidenceScope;
    writeFileSync(historicalPath, JSON.stringify(legacy));
    const next = JSON.parse(run("--format", "json", "--reviews", historicalPath));
    assert.equal(locate(next).review.status, "scope-unknown");
    assert.equal(locate(next).review.decisionApplied, false);
    assert.equal(next.summary.scopeUnknownReviews, 1);
  }
  for (const material of ["b'AlternateFixture!'", "urandom(16)"]) {
    writeFileSync(appPath, source(material));
    const next = JSON.parse(run("--format", "json", "--reviews", reviews));
    assert.equal(locate(next).review.status, "stale");
    assert.equal(locate(next).review.decisionApplied, false);
  }
  writeFileSync(appPath, source("b'AlternateFixture'").replace(/^.*AliasExfilCanary\.encrypt.*$/m, ""));
  const removed = JSON.parse(run("--format", "json", "--reviews", reviews, "--actions", actions));
  assert.equal(locate(removed), undefined);
  assert.equal(removed.reviewRecords.unmatched.find((item: {findingId:string}) => item.findingId === grants[0].id)?.decision, "dismissed");
  assert.equal(removed.actionRecords.unmatched.find((item: {actionId:string}) => item.actionId === action.id)?.requestedState, "inventory-observation");

  writeFileSync(path.join(root, "OpaqueErrorFilename.mjs"), Buffer.from([255,254]));
  const privatePartial = runWithStatus(false, 2, "--format", "json");
  assert.doesNotMatch(privatePartial, /OpaqueErrorFilename|unrelated\.mjs|inputs\.py/);
  const skippedPrivate = JSON.parse(privatePartial).coverage.skipped;
  assert.ok(skippedPrivate.some((item:{path:string;reason:string}) => /^file-[0-9]+$/.test(item.path) && item.reason === "Invalid UTF-8"));
  assert.doesNotMatch(runWithStatus(false, 2), /OpaqueErrorFilename|unrelated\.mjs|inputs\.py/);
  const partial = runWithStatus(false, 2, "--format", "json", "--redact");
  assert.equal(JSON.parse(partial).summary.incomplete, true);
  assert.doesNotMatch(partial, /OpaqueErrorFilename|unrelated\.mjs|inputs\.py/);

  for (const file of ["app.py","inputs.py","unrelated.mjs","OpaqueErrorFilename.mjs"]) rmSync(path.join(root,file));
  // Parser-only checks cannot detect a mismatch with the CLI inventory schema.
  const js = path.join(root, "OpaqueNodeFixture.ts");
  writeFileSync(js, [
    'import { createCipheriv } from "node:crypto";',
    'const c = createCipheriv("aes-128-cbc", key, iv); c.update(data);',
    'crypto.subtle.encrypt({name:"AES-GCM",iv}, webKey, data);',
  ].join("\n"));
  const jsReport = JSON.parse(runMode(false, "--format", "json"));
  assertContract("inventory", jsReport);
  type Site = {dataFlow?: {aes?: {role: string}}};
  const sites: Site[] = jsReport.inventory.flatMap((item: {locations: Site[]}) => item.locations);
  assert.deepEqual(sites.flatMap(row => row.dataFlow?.aes ? [row.dataFlow.aes.role] : []).sort(),
    ["configuration", "encrypt", "update"]);
  assert.doesNotMatch(JSON.stringify(jsReport), /OpaqueNodeFixture/);
  const jsRestricted = JSON.parse(runMode(false, "--format", "json", "--redact"));
  assertContract("redacted", jsRestricted);
  rmSync(js);
  writeFileSync(path.join(root,"EscapedInputName.py"), 'name = "\\u0041ES"\nurl = "http://EscapedTokenCanary.invalid"\n');
  const escaped = runMode(false,"--format","json");
  assert.doesNotMatch(escaped,/EscapedInputName|EscapedTokenCanary/);
  assert.equal(JSON.parse(escaped).provenance.sourceFiles.length,0);

  // A freshly recomputed source-bound digest still permits a legitimately
  // matching legacy source decision; deserialization carries no authority.
  const unrelated = "from hashlib import md5\nmd5(data)\n";
  const fresh = identifyFindings(scanText(unrelated, "source.py"), unrelated)[0];
  const old = {findingId:fresh.id, evidenceHash:fresh.evidenceHash, decision:"dismissed" as const,
    reviewer:"offline",reason:"fixture",reviewedAt:"2026-01-01T00:00:00Z"};
  assert.equal(resolveFindingReview(fresh, old).decisionApplied, true);
  assert.equal(resolveFindingReview(structuredClone(fresh), old).status, "scope-unknown");
  assert.equal(resolveFindingReview(fresh, {...old, evidenceScope:"metadata-only"}).decisionApplied, false);
  fresh.evidenceHash = "1".repeat(64);
  assert.equal(resolveFindingReview(fresh, {...old, evidenceHash:fresh.evidenceHash}).decisionApplied, false);
  console.log("Python AES CLI: evidence identities, stale review, and JSON/text/restricted disclosure verified.");
} finally {
  rmSync(suite, { recursive: true, force: true });
}

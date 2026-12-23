import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { assertContract, hasLegacyTlsEvidence } from "../src/lib/report-contracts";
import { redactReport } from "../src/lib/redacted-report";
import { tlsAction } from "../src/lib/migration-actions";
import { parseHandshake } from "../src/lib/tls-inventory";

const fixture = (name: string) => JSON.parse(readFileSync("tests/fixtures/contracts/" + name + ".json", "utf8"));
const legacy = fixture("inventory");
assertContract("inventory", legacy);
assertContract("staging", fixture("staging"));
assert(hasLegacyTlsEvidence("inventory", legacy));
assert(hasLegacyTlsEvidence("staging", fixture("staging")));
const old = redactReport(legacy).tlsConnections[0];
assert.equal(old.evidenceVersion, "legacy-ambiguous");
assert.equal(old.certificateValidation, "unknown");
assert.equal(old.verifiedHybridKeyExchange, false);
assert.equal(tlsAction(legacy.tlsProbes[0]).state, "blocked");

const inventory = structuredClone(legacy);
const target = inventory.tlsProbes[0].target as { host: string; port: string; origin: string };
const output = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer certificate:\n"
  + "Signature type: rsa_pss_rsae_sha256\nVerification: OK\nNegotiated TLS1.3 group: X25519MLKEM768\n";
const observed = parseHandshake({ output, exitCode: 0, errorCode: null },
  { identityVerification: { host: target.host, mode: "required" } });
assert.equal(observed.verifiedHybridKeyExchange, true);
assert.equal(observed.peerHandshakeSignatureScheme, "rsa_pss_rsae_sha256");
assert.equal(observed.leafCertificateIssuerSignatureAlgorithm, null);
const probe = { ...inventory.tlsProbes[0], target, baseline: observed, hybrid: observed };
inventory.tlsProbes[0] = probe;
inventory.migrationActions = inventory.migrationActions.filter((a: { subject: { kind: string } }) =>
  a.subject.kind !== "tls-connection").concat(tlsAction(probe));
assert.equal(inventory.migrationActions.at(-1).state, "verified-for-stated-scope");
assertContract("inventory", inventory);
assert(!hasLegacyTlsEvidence("inventory", inventory));
const projected = redactReport(inventory);
assertContract("redacted", projected);
assert.equal(projected.tlsConnections[0].evidenceVersion, "2.0");
assert.equal(projected.tlsConnections[0].verifiedHybridKeyExchange, true);
assert(!JSON.stringify(projected).includes(target.host));
assert(!JSON.stringify(projected).includes("rsa_pss_rsae_sha256"));

for (const modify of [
  (r: typeof inventory) => { r.tlsProbes[0].hybrid.verificationTargetHost = "unrelated.invalid"; },
  (r: typeof inventory) => { r.tlsProbes[0].hybrid.rawEvidence = output.replace("Peer certificate:", "Peer used raw public key"); },
  (r: typeof inventory) => { r.tlsProbes[0].hybrid.unknownReasons.leafCertificateIssuerSignatureAlgorithm = null; },
  (r: typeof inventory) => { r.tlsProbes[0].hybrid.certificateSignatureAlgorithm = "RSA-PSS"; },
  (r: typeof inventory) => { r.tlsProbes[0].baseline = legacy.tlsProbes[0].baseline; },
  (r: typeof inventory) => { r.migrationActions.at(-1).verification.observedAt = "2026-12-01T00:00:00Z"; },
  (r: typeof inventory) => { r.migrationActions.at(-1).evidenceHash = "0".repeat(64); },
]) {
  const invalid = structuredClone(inventory);
  modify(invalid);
  assert.throws(() => assertContract("inventory", invalid));
}
const mismatched = structuredClone(inventory);
mismatched.tlsProbes[0].hybrid.verificationTargetHost = "unrelated.invalid";
assert.equal(redactReport(mismatched).tlsConnections[0].verifiedHybridKeyExchange, false);
console.log("TLS contract checks passed: legacy archive, v2 source attribution, strict schema, matched action evidence, restricted output.");

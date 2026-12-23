import assert from "node:assert/strict";
import {
  classifyHybridCapability, isVerifiedHybridProbe, parseHandshake, parseTarget, selectOpenSSLOutput,
  type CommandResult, type HandshakeContext, type SameConnectionCertificateEvidence,
} from "../src/lib/tls-inventory";
import { tlsAction } from "../src/lib/migration-actions";

const target = parseTarget("https://edge.example.test:8443");
const identity: HandshakeContext = { identityVerification: { host: target.host, mode: "required" } };
const command = (output: string, exitCode: number | null = 0, errorCode: string | null = null): CommandResult =>
  ({ output, exitCode, errorCode });
const base = ["CONNECTION ESTABLISHED", "Protocol version: TLSv1.3", "Ciphersuite: TLS_AES_256_GCM_SHA384"];
const modern = [
  "Connecting to 192.0.2.10", ...base, "Peer certificate:", "Signature type: rsa_pss_rsae_sha256",
  "Verified peername: *.example.test", "Verification: OK", "Negotiated TLS1.3 group: X25519MLKEM768",
].join("\n");
const oldGroup = modern.replace("Negotiated TLS1.3 group: X25519MLKEM768", "Peer Temp Key: X25519MLKEM768, 128 bits");
const parsed = parseHandshake(command(modern), identity);
assert.equal(parsed.reason, "verification-passed");
assert.equal(parsed.certificateValidation, "valid");
assert.equal(parsed.hostnameValidation, "valid");
assert.equal(parsed.verificationTargetHost, target.host);
assert.equal(parsed.verifiedHybridKeyExchange, true);
assert.equal(parsed.peerHandshakeSignatureScheme, "rsa_pss_rsae_sha256");
assert.equal(parsed.connectedAddress, "192.0.2.10");
assert.equal(parsed.leafCertificatePublicKeyType, null);
assert.equal(parsed.leafCertificateIssuerSignatureAlgorithm, null);
assert.equal(parsed.presentedCertificateChainLength, null);
assert.equal(parsed.certificateEvidenceSource, null);
assert.equal(parsed.unknownReasons.leafCertificateIssuerSignatureAlgorithm, "certificate-source-unavailable");
assert(!("certificateSignatureAlgorithm" in parsed));
assert.equal(parseHandshake(command(oldGroup.replace(/\n/g, "\r\n")), identity).verifiedHybridKeyExchange, true);

const oldSignature = parseHandshake(command(oldGroup.replace("rsa_pss_rsae_sha256", "RSA-PSS")), identity);
assert.equal(oldSignature.peerHandshakeSignatureScheme, null);
assert.equal(oldSignature.unknownReasons.peerHandshakeSignatureScheme, "signature-type-only");
assert.equal(oldSignature.verifiedHybridKeyExchange, true, "attribution missing does not invalidate authenticated key agreement");
const conventional = parseHandshake(command(oldGroup.replace("TLSv1.3", "TLSv1.2")
  .replace("X25519MLKEM768, 128 bits", "ECDH, P-256, 256 bits")), identity);
assert.equal(conventional.outcome, "validated");
assert.equal(conventional.negotiatedGroup, "P-256");
assert.equal(conventional.verifiedHybridKeyExchange, false);
const anonymous = parseHandshake(command(modern.replace("Peer certificate:\n", "")), identity);
assert.equal(anonymous.reason, "verification-not-reported");
assert.equal(anonymous.peerHandshakeSignatureScheme, "rsa_pss_rsae_sha256");
assert.equal(anonymous.leafCertificateIssuerSignatureAlgorithm, null);
assert.equal(anonymous.verifiedHybridKeyExchange, false);
const noContext = parseHandshake(command(modern));
assert.equal(noContext.hostnameValidation, "unknown");
assert.equal(noContext.unknownReasons.hostnameValidation, "verification-context-unavailable");
assert.equal(noContext.verifiedHybridKeyExchange, false, "reported peername cannot stand in for required hostname invocation");

const certificateEvidence: SameConnectionCertificateEvidence = {
  source: "same-connection-x509", leafPublicKeyType: "id-ecPublicKey",
  leafIssuerSignatureAlgorithm: "sha256WithRSAEncryption", presentedChainLength: 2,
};
const certificateOnly = parseHandshake(command("Peer certificate: CN=edge.example.test"), { ...identity, certificateEvidence });
assert.equal(certificateOnly.leafCertificatePublicKeyType, "id-ecPublicKey");
assert.equal(certificateOnly.leafCertificateIssuerSignatureAlgorithm, "sha256WithRSAEncryption");
assert.equal(certificateOnly.presentedCertificateChainLength, 2);
assert.equal(certificateOnly.unknownReasons.presentedCertificateChainLength, null);
assert.equal(certificateOnly.certificateEvidenceSource, "same-connection-x509");
assert.equal(certificateOnly.certificateValidation, "unknown");
assert.equal(certificateOnly.hostnameValidation, "unknown");
assert.equal(certificateOnly.verifiedHybridKeyExchange, false);
const combined = parseHandshake(command(modern), { ...identity, certificateEvidence });
assert.equal(combined.peerHandshakeSignatureScheme, "rsa_pss_rsae_sha256");
assert.equal(combined.leafCertificateIssuerSignatureAlgorithm, "sha256WithRSAEncryption");
const badCertificate = parseHandshake(command("Peer certificate: CN=edge.example.test"), { ...identity,
  certificateEvidence: { ...certificateEvidence, leafPublicKeyType: "not-safe\nVerification: OK", presentedChainLength: 33 } });
assert.equal(badCertificate.leafCertificatePublicKeyType, null);
assert.equal(badCertificate.presentedCertificateChainLength, null);
assert.equal(badCertificate.unknownReasons.leafCertificatePublicKeyType, "certificate-source-invalid");
assert.equal(badCertificate.verifiedHybridKeyExchange, false);
const noSource = parseHandshake(command("Peer certificate: CN=edge.example.test\nLeaf public key: RSA\nLeaf issuer signature: ecdsa-with-SHA256"), identity);
assert.equal(noSource.leafCertificatePublicKeyType, null);
assert.equal(noSource.leafCertificateIssuerSignatureAlgorithm, null);

for (const [label, payload, reason, expectedOutcome] of [
  ["timeout", command(modern, null, "TIMEOUT"), "command-timeout", "timeout"],
  ["missing", command(modern, null, "ENOENT"), "client-not-found", "client-unavailable"],
  ["clipped", command(modern, null, "ERR_CHILD_PROCESS_STDIO_MAXBUFFER"), "command-output-limit", "unclassified-failure"],
  ["nonzero", command(modern, 1), "command-nonzero", "unclassified-failure"],
  ["bad chain after OK", command(modern + "\nverify error:num=10:certificate has expired"), "chain-validation-failed", "certificate-failure"],
  ["hostname mismatch", command(modern + "\nverify error:num=62:hostname mismatch"), "hostname-mismatch", "certificate-failure"],
  ["IP mismatch", command(modern + "\nVerification error: IP address mismatch"), "hostname-mismatch", "certificate-failure"],
  ["unknown local group", command("Call to SSL_CONF_cmd(-groups, X) failed\ninvalid group", 1), "local-group-unsupported", "unsupported-client-group"],
  ["peer rejection", command("error:SSL routines:alert handshake failure", 1), "protocol-rejected", "protocol-rejected"],
  ["unreachable", command("BIO_connect:Connection refused", 1), "connection-failed", "network-failure"],
  ["contradictory group", command(modern + "\nPeer Temp Key: X25519, 253 bits"), "contradictory-evidence", "unclassified-failure"],
  ["incompatible DH evidence", command(modern + "\nPeer Temp Key: DH, 2048 bits"), "contradictory-evidence", "unclassified-failure"],
  ["hybrid group on TLS1.2", command(modern.replace("Protocol version: TLSv1.3", "Protocol version: TLSv1.2")), "contradictory-evidence", "unclassified-failure"],
  ["incompatible peername", command(modern.replace("*.example.test", "elsewhere.invalid")), "contradictory-evidence", "unclassified-failure"],
  ["wildcard cannot match multiple labels", command(modern.replace("*.example.test", "*.test")), "contradictory-evidence", "unclassified-failure"],
  ["placeholder cipher", command(modern.replace("TLS_AES_256_GCM_SHA384", "NONE")), "contradictory-evidence", "unclassified-failure"],
  ["unrecognized TLS1.3 cipher", command(modern.replace("TLS_AES_256_GCM_SHA384", "TLS_UNKNOWN")), "malformed-evidence", "unclassified-failure"],
  ["missing connection banner", command(modern.replace("CONNECTION ESTABLISHED\n", "")), "malformed-evidence", "unclassified-failure"],
  ["mixed diagnostic streams from two handshakes", command(modern + "\n" + modern), "contradictory-evidence", "unclassified-failure"],
  ["mixed RPK/cert", command(modern + "\nPeer used raw public key"), "contradictory-evidence", "unclassified-failure"],
  ["RPK", command(modern.replace("Peer certificate:", "Peer used raw public key")), "verification-rejected", "certificate-failure"],
  ["no cert", command(modern.replace("Peer certificate:", "No peer certificate or raw public key")), "verification-rejected", "certificate-failure"],
  ["verification status not OK", command(modern.replace("Verification: OK", "Verification: OK (reported by unrelated data)")), "verification-rejected", "certificate-failure"],
  ["missing cipher", command(modern.replace("Ciphersuite: TLS_AES_256_GCM_SHA384\n", "")), "malformed-evidence", "unclassified-failure"],
  ["invalid control", command(modern + "\n\u0000"), "malformed-evidence", "unclassified-failure"],
  ["bounded text", command(modern + "\nx".repeat(128 * 1024)), "command-output-limit", "unclassified-failure"],
  ["invalid transcript", command("Verification: OK\nSignature type: rsa_pss_rsae_sha256"), "verification-not-reported", "unclassified-failure"],
  ["unknown", command("arbitrary plain text"), "verification-not-reported", "unclassified-failure"],
] as const) {
  const located = parseHandshake(payload, identity);
  assert.equal(located.reason, reason, label);
  assert.equal(located.outcome, expectedOutcome, label);
  assert.equal(located.verifiedHybridKeyExchange, false, label);
  if (reason === "hostname-mismatch") assert.equal(located.hostnameValidation, "failed", label);
}
const falseScheme = parseHandshake(command(modern.replace("Negotiated TLS1.3 group: X25519MLKEM768",
  "Peer Temp Key: ECDH, X25519MLKEM768, 128 bits")), identity);
assert.equal(falseScheme.verifiedHybridKeyExchange, false);
assert.equal(parseHandshake(command(selectOpenSSLOutput("s_client", modern, "", true)), identity).verifiedHybridKeyExchange, false);
assert.equal(selectOpenSSLOutput("s_client", "opaque incoming application data", modern, true), modern);
assert.equal(selectOpenSSLOutput("list", "x25519:X25519MLKEM768\n", "diagnostics", true), "x25519:X25519MLKEM768\n");

assert.deepEqual(classifyHybridCapability(command("secp256r1:x25519:SecP256r1MLKEM768:X25519MLKEM768\n")), { available: true });
assert.deepEqual(classifyHybridCapability(command("secp256r1\nx25519\n")), {
  available: false, outcome: "unsupported-client-group", reason: "local-group-not-listed",
});
assert.deepEqual(classifyHybridCapability(command("unknown option: X25519MLKEM768", 1)), {
  available: false, outcome: "capability-query-failed", reason: "capability-query-failed",
});
assert.deepEqual(classifyHybridCapability(command("not a list X25519MLKEM768")), {
  available: false, outcome: "capability-query-failed", reason: "capability-output-unrecognized",
});
assert.deepEqual(classifyHybridCapability(command("", null, "ENOENT")), {
  available: false, outcome: "client-unavailable", reason: "client-not-found",
});
assert.deepEqual(classifyHybridCapability(command("", null, "TIMEOUT")), {
  available: false, outcome: "timeout", reason: "command-timeout",
});

const probe = { target, observedAt: "2026-12-21T09:00:00Z", hybrid: parsed };
assert.equal(isVerifiedHybridProbe(JSON.parse(JSON.stringify(probe))), true);
assert.equal(tlsAction(probe).verification.status, "verified");
assert.match(tlsAction(probe).verification.scope, /hybrid key agreement only/i);
assert.match(tlsAction(probe).verification.scope, /PQ certificate authentication.*not established/i);
const alternatives = [
  { ...probe, target: { ...target, origin: "https://another.example.test:8443" } },
  { ...probe, target: { ...target, port: "443" } },
  { ...probe, hybrid: { ...parsed, verificationTargetHost: "*.example.test" } },
  { ...probe, hybrid: { ...parsed, hostnameValidation: "unknown" } },
  { ...probe, hybrid: { ...parsed, certificateValidation: "failed" } },
  { ...probe, hybrid: { ...parsed, exitCode: 1 } },
  { ...probe, hybrid: { ...parsed, rawEvidence: modern + "\nverify error:num=10:certificate has expired" } },
  { ...probe, hybrid: { ...parsed, rawEvidence: modern.replace("Peer certificate:\n", "") } },
  { ...probe, hybrid: { ...parsed, rawEvidence: "" } },
  { ...probe, hybrid: { ...parsed, unknownReasons: { ...parsed.unknownReasons, hostnameValidation: "verification-not-successful" } } },
  { ...probe, hybrid: { outcome: "validated", certificateValidation: "valid",
    certificateSignatureAlgorithm: "rsa_pss_rsae_sha256", negotiatedGroup: "X25519MLKEM768", verifiedHybridKeyExchange: true } },
];
for (const candidate of alternatives) {
  assert.equal(isVerifiedHybridProbe(candidate), false);
  assert.equal(tlsAction(candidate).verification.status, "unverified");
}
console.log("TLS synthetic evidence checks passed: attribution, diagnostic channels, validation, capability errors and action scope.");

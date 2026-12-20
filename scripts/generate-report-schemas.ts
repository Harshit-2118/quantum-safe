import {naclSources, naclWarnings} from "../src/lib/crypto-rules";
import {saltSources} from "../src/lib/password-parameters";
import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { CRYPTO_OPERATIONS } from "../src/lib/crypto-api";

// Draft-07 contracts are committed JSON artifacts. Regeneration is explicit.
const text = { type: "string" };
const nonempty = { type: "string", pattern: "\\S" };
const hash = { type: "string", pattern: "^[a-f0-9]{64}$" };
const date = { type: "string", format: "date-time" };
const count = { type: "integer", minimum: 0 };
const line = { type: "integer", minimum: 1 };
const nullable = (schema: object) => ({ anyOf: [schema, { type: "null" }] });
const array = (items: object, minimum = 0) => ({ type: "array", items, minItems: minimum });
const object = (properties: Record<string, object>, required = Object.keys(properties), extra = false) =>
  ({ type: "object", properties, required, additionalProperties: extra });
const states = ["inventory-observation", "review-required", "migration-planned", "change-implemented", "blocked", "verified-for-stated-scope"];
const requestedStates = states.filter(state => state !== "verified-for-stated-scope");
const plan = object({ supportedVersions: array(nonempty, 1), prerequisites: array(nonempty, 1), proposedChange: nonempty,
  compatibilityTests: array(nonempty, 1), rollback: array(nonempty, 1), verificationCommands: array(nonempty, 1),
  dataSensitivity: nonempty, retentionAssumptions: nonempty });
const actionRecord = object({ actionId: { type: "string", pattern: "^qsa1-[a-f0-9]{64}$" }, evidenceHash: hash,
  requestedState: nullable({ enum: requestedStates }), owner: text, reason: text, updatedBy: text,
  updatedAt: nullable(date), plan: nullable(plan) });
Object.assign(actionRecord, { allOf: [
  { if: { properties: { requestedState: { enum: requestedStates } } }, then: {
    properties: { owner: nonempty, reason: nonempty, updatedBy: nonempty, updatedAt: date } } },
  { if: { properties: { requestedState: { enum: ["migration-planned", "change-implemented", "blocked"] } } }, then: { properties: { plan } } },
] });
const reviewRecord = object({ findingId: { type: "string", pattern: "^qs1-[a-f0-9]{64}$" }, evidenceHash: hash,
  decision: { enum: ["unreviewed", "accepted", "dismissed"] }, reviewer: text, reason: text, reviewedAt: nullable(date) });
const action = object({ ...plan.properties,
  id: { type: "string", pattern: "^qsa1-[a-f0-9]{64}$" },
  subject: object({ kind: { enum: ["source-finding", "tls-connection"] }, findingId: nullable(text), origin: nullable(text) }),
  evidenceHash: hash, title: nonempty, state: { enum: states }, evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "verified", "unknown"] },
  recordStatus: { enum: ["unreviewed", "current", "stale"] }, operatorRecord: nullable(actionRecord), priority: { enum: ["none", "high", "medium"] },
  owner: nonempty, component: nonempty, reason: nonempty, planReadiness: { enum: ["not-required", "needs-operator-input", "operator-supplied"] },
  verification: object({ status: { enum: ["unverified", "verified"] }, scope: nonempty, observedAt: nullable(date), changeAttribution: nonempty }),
});
Object.assign(action, { allOf: [{ if: { properties: { state: { const: "verified-for-stated-scope" } } }, then: {
  properties: { subject: { properties: { kind: { const: "tls-connection" } } }, evidenceStatus: { const: "verified" },
    verification: { properties: { status: { const: "verified" }, observedAt: date } } } } },
  { if: { properties: { subject: { properties: { kind: { const: "source-finding" } } } } }, then: {
    properties: { evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "unknown"] },
      verification: { properties: { status: { const: "unverified" }, observedAt: { type: "null" } } } } } }] });
const git = object({ status: { enum: ["available", "unknown"] }, commit: nullable({ type: "string", pattern: "^(?:[a-f0-9]{40}|[a-f0-9]{64})$" }), dirty: nullable({ type: "boolean" }) });
const evidenceStep = object({ line, kind: nonempty, path: text }, ["line", "kind"]);
const edge = object({ line, functionLine: line, path: text, functionPath: text }, ["line", "functionLine"]);
const integer = {type:"integer"};
const password = object({
  purpose:{enum:["salt-generation","hashing","verification","rehash-policy","raw-derivation"]},
  passwordStorage:{const:"unknown"},
  parameters:object({
    saltSource:{enum:[...saltSources]}, variant:{enum:["Argon2id","Argon2i","Argon2d"]},
    rounds:integer, timeCost:integer, memoryKiB:integer, parallelism:integer, outputBytes:integer, saltBytes:integer,
  }, ["saltSource"]),
  warnings:array(object({code:nonempty,message:nonempty})),
});
const jwtFlag = {enum:["enabled","disabled","unknown","omitted"]};
const jwtSelection = {enum:["explicit","unknown","omitted"]};
const jwtClaims = ["exp","nbf","iat","aud","iss","sub","jti"];
const jwtTarget = {enum:["supplied","null","unknown","omitted"]};
const jwt = object({
  algorithmSelection:jwtSelection,
  algorithms:array({enum:["none","HS256","HS384","HS512","RS256","RS384","RS512","ES256","ES256K","ES384","ES512","PS256","PS384","PS512","EdDSA"]}),
  warnings:array({enum:["unsigned-algorithm-selected","signature-verification-disabled",...jwtClaims.map(c=>"claim-check-disabled-"+c)]}),
  verifySignature:jwtFlag, strictAudience:jwtFlag,
  claimChecks:object(Object.fromEntries(jwtClaims.map(c=>[c,jwtFlag]))),
  requiredClaims:array({enum:jwtClaims}), requiredClaimsStatus:jwtSelection,
  claimArguments:object({issuer:jwtTarget,audience:jwtTarget,subject:jwtTarget}),
}, ["algorithmSelection","algorithms","warnings"]);
const location = object({ id: { type: "string", pattern: "^qs1-[a-f0-9]{64}$" }, evidenceHash: hash,
  review: object({ status: { enum: ["unreviewed", "current", "stale"] }, record: nullable(reviewRecord) }), path: text, line,
  column: line, matchedText: text, assessment: { enum: ["inventory-only", "needs-review"] }, assessmentReason: text,
  sourceContext: object({ kind: nonempty, analyzerVersion: nonempty, parserVersion: nonempty }),
  dataFlow: object({ resolvedCallee: nonempty, algorithm: nonempty, evidence: array(evidenceStep), conditional: { type: "boolean" }, method: nonempty,
    jwt, password,
    nacl:object({keySource:{enum:[...naclSources]},nonceSource:{enum:[...naclSources,"provider-managed","embedded","not-applicable"]},
      warnings:array({enum:[...naclWarnings]})}),
    kdf:object({policyReference:{const:"https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html"},policyCheckedOn:{const:"2026-12-16"},analysisVersion:{const:"kdf-constants-2"},purpose:{enum:["key-expansion","password-based-derivation"]},passwordStorage:{const:"unknown"},parameterEvidence:{const:"bounded-constants-and-arithmetic"},
      parameters:object({digest:{enum:["sha1","sha224","sha256","sha384","sha512","sha3224","sha3256","sha3384","sha3512","md5"]},iterations:{type:"integer"},outputBytes:{type:"integer"},N:{type:"integer"},r:{type:"integer"},p:{type:"integer"},saltLiteral:{type:"boolean"},saltBytes:{type:"integer",minimum:0}},[]),
      unknownParameters:array({enum:["digest","iterations","outputBytes","N","r","p","saltLiteral"]}),warnings:array(object({code:nonempty,message:nonempty}))}),
    operation:{enum:[...CRYPTO_OPERATIONS]},algorithmStatus:{enum:["known-family","unresolved-key-type"]},
    keySizeStatus:{enum:["unverified","literal-configuration"]},keySizeBits:{type:"integer",minimum:512,maximum:65536},
    projectHash: hash, callChains: array(array(edge)) }, ["resolvedCallee", "algorithm", "evidence", "conditional", "method"]),
}, ["id", "evidenceHash", "review", "path", "line", "matchedText", "assessment", "assessmentReason"]);
Object.assign(location.properties.dataFlow,{allOf:[
  {if:{required:["operation"]},then:{required:["algorithmStatus","keySizeStatus"]}},
  {if:{properties:{keySizeStatus:{const:"literal-configuration"}},required:["keySizeStatus"]},then:{required:["keySizeBits"]}}
]});
const inventory = object({ algorithm: nonempty, category: { enum: ["Asymmetric", "Hash", "Symmetric", "Protocol", "Key Exchange"] },
  severity: { enum: ["Critical", "High", "Medium"] }, occurrences: { type: "integer", minimum: 1 }, files: array(text, 1), reviewRequired: { type: "boolean" },
  reason: text, recommendedChange: text, example: text, confidence: text, sourceReferences: array(text),
  contentProvenance: object({ version: text, license: text, method: text }), locations: array(location, 1) });
const summary = object({ totalFilesScanned: count, totalFindings: count, reviewRequired: count, staleReviews: count, inventoryOnly: count,
  bytesScanned: count, incomplete: { type: "boolean" } });
const coverage = object({ path: text, reason: text });
const outcome = { enum: ["unclassified-failure", "timeout", "client-unavailable", "certificate-failure", "unsupported-client-group", "protocol-rejected", "network-failure", "validated"] };
const handshake = { ...object({ outcome, certificateValidation: { enum: ["valid", "failed", "unknown"] }, protocol: nullable(text), cipher: nullable(text),
  negotiatedGroup: nullable(text), certificateSignatureAlgorithm: nullable(text), connectedAddress: nullable(text),
  verifiedHybridKeyExchange: { type: "boolean" }, rawEvidence: text, exitCode: nullable({ type: "integer" }), errorCode: nullable(text) },
  ["outcome", "certificateValidation", "verifiedHybridKeyExchange", "negotiatedGroup", "rawEvidence"]),
  if: { properties: { verifiedHybridKeyExchange: { const: true } } },
  then: { required: ["protocol"], properties: { outcome: { const: "validated" }, certificateValidation: { const: "valid" }, protocol: { const: "TLSv1.3" }, negotiatedGroup: { const: "X25519MLKEM768" } } } };
const command = object({ output: text, exitCode: nullable({ type: "integer" }), errorCode: nullable(text) });
const tls = object({ target: object({ host: text, port: text, origin: text }), observedAt: date, clientVersion: text,
  clientCapabilities: command, postQuantumAuthentication: { const: "not established" }, caSource: text, baseline: handshake, hybrid: handshake, scope: text });
const flowCounters = object({ resolvedCalls: count, unresolvedCalls: count, interproceduralCalls: count, skippedCalls: { type: "object", additionalProperties: count },
  limitReached: { type: "boolean" } }, ["resolvedCalls", "unresolvedCalls", "interproceduralCalls", "skippedCalls", "limitReached"], true);
const flow = object({...flowCounters.properties,project:object({hash,modules:count,incomplete:{type:"boolean"},countersScope:nonempty,
  issues:array(object({path:text,module:text,reason:nonempty})),aggregate:flowCounters},["hash","modules","incomplete","countersScope","issues"])},flowCounters.required,true);
const snapshot = object({ schemaVersion: { const: "1.0" }, collectedAt: date, environmentId: nonempty,
  origin: { enum: ["local", "image-build", "deployed"] }, imageDigest: nullable({ type: "string", pattern: "^sha256:[a-f0-9]{64}$" }),
  pythonVersion: nonempty, opensslVersion: nullable(text), packages: array(object({ name: nonempty, version: nonempty })), errors: array(text) });
const staging = object({ schemaVersion: { const: "1.0" }, recipe: object({ id: { const: "openssl35-hybrid-tls" }, version: { const: "1.0.0" } }, ["id", "version"], true),
  recipeSha256: hash, toolVersion: text, clientVersion: text, nodeVersion: text, platform: text, architecture: text,
  implementation: git, startedAt: date, finishedAt: date, environment: { const: "ephemeral loopback staging" },
  port: nullable({ type: "integer", minimum: 1, maximum: 65535 }), certificatePemSha256: nullable(hash),
  stages: array(object({ name: { enum: ["before", "after", "rollback"] }, configuration: nonempty, observedAt: date, probes: tls,
    classical: handshake, smoke: object({ status: count, certificateValidated: { type: "boolean" } }), passed: { type: "boolean" } })),
  failures: array(text), passed: { type: "boolean" }, intentionalFailureExercise: { type: "boolean" }, finalState: nonempty, scope: nonempty });
const report = object({ schemaVersion: { const: "1.13" }, tool: { const: "QuantumSafe Scanner" }, generatedAt: date,
  syntaxAnalysis: object({ analyzerVersion: text, pythonAnalyzerVersion: nullable(text), files: array(object({ path: text, status: text, flow }, ["path", "status"])),
    pythonProject: nullable(object({ status: text, projectHash: hash, modules: count, resolvedCalls: count, limitReached: { type: "boolean" } },
      ["status", "projectHash", "modules", "resolvedCalls", "limitReached"], true)) }),
  tlsProbes: array(tls), connectionMap: object({ references: array({ type: "object" }), publicEndpoints: array({ type: "object" }), providerHops: array({ type: "object" }), limitations: text }),
  python: object({ dependencies: object({ declarations: array({ type: "object" }), files: array({ type: "object" }), issues: array({ type: "object" }) }, ["declarations", "files", "issues"], true),
    runtime: nullable(object({ source: { enum: ["imported", "collected"] }, snapshot })), runtimeError: nullable(text), declaredImages: array({ type: "object" }),
    imageIdentityStatus: text, runtimeStatus: text, deployedRuntimeStatus: text }),
  provenance: object({ toolVersion: text, ruleSetVersion: hash, findingIdVersion: { const: "qs1" }, projectIdentity: hash, gitBefore: git, gitAfter: git,
    options: { type: "object" }, sourceFiles: array(object({ path: text, sha256: hash })) }),
  reviewRecords: object({ unmatched: array(reviewRecord) }), actionRecords: object({ unmatched: array(actionRecord) }),
  scope: nonempty, limitations: array(nonempty, 1), summary, inventory: array(inventory), pqcSignals: array(object({ path: text, signals: array(text) })),
  coverage: object({ skipped: array(coverage), longLines: array(object({ path: text, count })), errors: array(coverage) }), migrationActions: array(action) });
const redactedFinding = object({ ordinal: { type: "integer", minimum: 1 }, assessment: { enum: ["inventory-only", "needs-review"] },
  reviewStatus: { enum: ["unreviewed", "current", "stale"] }, actionState: { enum: states },
  evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "verified", "unknown"] }, planReadiness: { enum: ["not-required", "needs-operator-input", "operator-supplied"] } });
const redacted = object({ schemaVersion: { const: "1.0" }, format: { const: "quantumsafe-redacted" }, sourceSchemaVersion: { const: "1.13" }, toolVersion: text,
  disclosure: object({ profile: { const: "restricted" }, removed: array(nonempty), retained: array(nonempty), correlation: text }), summary,
  inventory: array(object({ algorithm: nonempty, category: inventory.properties.category, severity: inventory.properties.severity,
    occurrences: count, filesCount: count, reviewRequired: { type: "boolean" }, findings: array(redactedFinding) })),
  tlsConnections: array(object({ ordinal: { type: "integer", minimum: 1 }, baselineOutcome: outcome, hybridOutcome: outcome,
    certificateValidation: { enum: ["valid", "failed", "unknown"] }, verifiedHybridKeyExchange: { type: "boolean" } })) });
const root = path.resolve("schemas");
mkdirSync(root, { recursive: true });
for (const [name, schema] of Object.entries({ "inventory-1.13": report, "actions-1.0": object({ schemaVersion: { const: "1.0" }, projectIdentity: hash, records: array(actionRecord) }),
  "reviews-1.0": object({ schemaVersion: { const: "1.0" }, projectIdentity: hash, records: array(reviewRecord) }), "redacted-1.0": redacted,
  "python-snapshot-1.0": snapshot, "staging-1.0": staging })) {
  writeFileSync(path.join(root, name + ".schema.json"), JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", $id: "https://quantumsafe.invalid/schemas/" + name + ".schema.json", ...schema }, null, 2) + "\n");
}

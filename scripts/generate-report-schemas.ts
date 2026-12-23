import { TLS_SOURCE_CONFIDENCE, TLS_SOURCE_CONSUMERS, TLS_SOURCE_LIMIT, TLS_SOURCE_MODES,
  PROJECT_TLS_REASONS, TLS_ADMISSION_COUNTS, TLS_ADMISSION_REASONS, TLS_SOURCE_REASONS, TLS_SOURCE_ROLES, TLS_SOURCE_SETTINGS, TLS_SOURCE_UNVERIFIED } from "../src/lib/source-tls-report";
import { AES_FIELDS, AES_OPTIONAL_ENUM_FIELDS, AES_LENGTHS, AES_MAX_OBSERVED_BYTES, AES_REASONS, AES_ARGUMENT_TRACE_KINDS, AES_TRACE_KINDS,
  AES_PROVIDER_CALLEE, AES_BUFFER_CALLEE, AES_GENERATION_CALLEE, AES_CALLEE_ROLES, AES_AUTH_RULES, AES_TAGGED_FIELDS, AES_BIT_LENGTHS } from "../src/lib/aes-evidence";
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
const bool = { type: "boolean" };
const evidenceScope = { enum: ["source-bound", "metadata-only"] };
const scopedStatus = { enum: ["unreviewed", "current", "stale", "metadata-match", "scope-unknown"] };
const optional = <T extends ReturnType<typeof object>>(schema: T, ...names: string[]) =>
  ({ ...schema, required: schema.required.filter(name => !names.includes(name)) });
const present = (key: string, value: object) => ({ required: [key], properties: { [key]: value } });
const states = ["inventory-observation", "review-required", "migration-planned", "change-implemented", "blocked", "verified-for-stated-scope"];
const requestedStates = states.filter(state => state !== "verified-for-stated-scope");
const plan = object({ supportedVersions: array(nonempty, 1), prerequisites: array(nonempty, 1), proposedChange: nonempty,
  compatibilityTests: array(nonempty, 1), rollback: array(nonempty, 1), verificationCommands: array(nonempty, 1),
  dataSensitivity: nonempty, retentionAssumptions: nonempty });
const actionRecord = optional(object({ actionId: { type: "string", pattern: "^qsa1-[a-f0-9]{64}$" }, evidenceHash: hash,
  requestedState: nullable({ enum: requestedStates }), owner: text, reason: text, updatedBy: text,
  updatedAt: nullable(date), plan: nullable(plan), evidenceScope }), "evidenceScope");
Object.assign(actionRecord, { allOf: [
  { if: { properties: { requestedState: { enum: requestedStates } } }, then: {
    properties: { owner: nonempty, reason: nonempty, updatedBy: nonempty, updatedAt: date } } },
  { if: { properties: { requestedState: { enum: ["migration-planned", "change-implemented", "blocked"] } } }, then: { properties: { plan } } },
] });
const reviewRecord = optional(object({ findingId: { type: "string", pattern: "^qs1-[a-f0-9]{64}$" }, evidenceHash: hash,
  decision: { enum: ["unreviewed", "accepted", "dismissed"] }, reviewer: text, reason: text, reviewedAt: nullable(date), evidenceScope }), "evidenceScope");
const action = optional(object({ ...plan.properties,
  id: { type: "string", pattern: "^qsa1-[a-f0-9]{64}$" },
  subject: object({ kind: { enum: ["source-finding", "tls-connection"] }, findingId: nullable(text), origin: nullable(text) }),
  evidenceHash: hash, title: nonempty, state: { enum: states }, evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "verified", "unknown"] },
  recordStatus: scopedStatus, evidenceScope, recordApplied: bool, operatorRecord: nullable(actionRecord), priority: { enum: ["none", "high", "medium"] },
  owner: nonempty, component: nonempty, reason: nonempty, planReadiness: { enum: ["not-required", "needs-operator-input", "operator-supplied"] },
  verification: object({ status: { enum: ["unverified", "verified"] }, scope: nonempty, observedAt: nullable(date), changeAttribution: nonempty }),
}), "evidenceScope", "recordApplied");
Object.assign(action, { allOf: [{ if: { properties: { state: { const: "verified-for-stated-scope" } } }, then: {
  properties: { subject: { properties: { kind: { const: "tls-connection" } } }, evidenceStatus: { const: "verified" },
    verification: { properties: { status: { const: "verified" }, observedAt: date } } } } },
  { if: { properties: { subject: { properties: { kind: { const: "source-finding" } } } } }, then: {
    properties: { evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "unknown"] },
      verification: { properties: { status: { const: "unverified" }, observedAt: { type: "null" } } } } } },
  { if: present("evidenceScope", { const: "metadata-only" }), then: {
    properties: { recordApplied: {const: false}, recordStatus: {not: {const: "current"}},
      state: {enum: ["inventory-observation", "review-required"]}, evidenceStatus: {enum: ["unknown", "observed", "inferred"]} } } },
  { if: present("recordStatus", { const: "metadata-match" }), then: {required: ["evidenceScope", "recordApplied"],
    properties: {evidenceScope: {const: "metadata-only"}, recordApplied: {const: false}, operatorRecord: {...actionRecord, properties:{...actionRecord.properties,evidenceScope:{const:"metadata-only"}},
      required:[...actionRecord.required,"evidenceScope"]}} } },
  { if: present("recordApplied", { const: true }), then: {required: ["evidenceScope"],
    properties: {evidenceScope: {const: "source-bound"}, recordStatus: {const: "current"}, operatorRecord: actionRecord} } }
] });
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
const aes = {
  ...object({
    ...Object.fromEntries([...Object.entries(AES_FIELDS), ...Object.entries(AES_OPTIONAL_ENUM_FIELDS)]
      .map(([key, values]) => [key, { enum: [...values] }])),
    ...Object.fromEntries(AES_LENGTHS.map(key => [key, { type: "integer", minimum: 0, maximum: AES_MAX_OBSERVED_BYTES }])),
    ...Object.fromEntries(Object.entries(AES_BIT_LENGTHS).map(([key, maximum]) => [key, {...line, maximum}])),
    aadSupplied: { type: "boolean" }, reasons: { ...array({ enum: [...AES_REASONS] }), uniqueItems: true },
  }, [...Object.keys(AES_FIELDS), "reasons"]),
  allOf: [
    { if: { properties: { role: { enum: ["encrypt", "tag-generate"] } } }, then: { properties: { direction: { const: "encrypt" } } } },
    { if: { properties: { role: { enum: ["decrypt", "tag-verify"] } } }, then: { properties: { direction: { const: "decrypt" } } } },
    { if: { properties: { reasons: { contains: { const: "literal-key" } } } }, then: { properties: { keySource: { const: "literal" } } } },
    { if: { properties: { reasons: { contains: { const: "possible-reuse" } } } },
      then: { properties: { direction: { const: "encrypt" }, mode: { enum: ["CBC", "CTR", "GCM"] } } } },
    ...Object.entries(AES_AUTH_RULES).map(([auth, rule]) => {
      const constraints = Object.fromEntries(Object.entries(rule).filter(([key]) => key !== "callee"));
      return {
      if: { properties: { authentication: { const: auth } } },
      then: { required: Object.keys(constraints), properties: { mode: { const: "GCM" },
        ...Object.fromEntries(Object.entries(constraints).map(([key, expected]) => [key, { const: expected }])) } },
      };
    }),
    { if: {required:["authenticationOrder"]}, then: {properties: {mode:{const:"GCM"},direction:{const:"decrypt"},
      provider:{enum:["cryptography","pycryptodome"]},role:{enum:["decrypt","update"]}}} },
    { if: {required:["counterLengthBits"]}, then: {properties: {provider:{const:"web-crypto"},mode:{const:"CTR"}}} },
    { if: {required:["tagLengthBits"]}, then: {properties: {provider:{const:"web-crypto"},mode:{const:"GCM"}}} },
    { if: {required:["configuredKeyBits"]}, then: {properties: {provider:{enum:["node-crypto","web-crypto"]}}} },
    ...AES_TAGGED_FIELDS.map(([length, source]) => ({ if: { required: [length] },
      then: { properties: { [source]: { not: { const: "not-applicable" } } } } })),
    { if: { properties: { mode: { enum: ["ECB", "CBC", "CTR"] } } },
      then: { not: { anyOf: [{ required: ["tagBytes"] }, { required: ["aadSupplied"] }] },
        properties: { authentication: { enum: ["unknown", "not-applicable"] }, tagFormat: { enum: ["unknown", "not-applicable"] } } } },
    { if: { properties: { mode: { enum: ["unknown", "unsupported"] } } },
      then: { not: { anyOf: [{ required: ["tagBytes"] }, { required: ["aadSupplied"] }] },
        properties: { authentication: { const: "unknown" }, tagFormat: { const: "unknown" } } } },
  ],
};
const aesShape = (properties: Record<string, object>) => ({ properties: { aes: { properties } } });
const aesRole = (role: string, direction?: string) => aesShape({ role: { const: role },
  ...(direction ? { direction: { const: direction } } : {}) });
const aesFlowConstraints = [
  ...Object.entries(AES_PROVIDER_CALLEE).map(([provider, pattern]) => ({ if: aesShape({provider:{const:provider}}),
    then: {properties:{resolvedCallee:{pattern}}} })),
  ...([["Cipheriv","encrypt"],["Decipheriv","decrypt"]] as const).map(([context,direction]) => ({
    if:{properties:{resolvedCallee:{pattern:"^node:crypto\\.(?:"+context+"\\.|create"+context+"$)"}}},
    then:aesShape({direction:{const:direction}})
  })),
  { if: aesShape({ mode: { const: "GCM" } }), then: { properties: { algorithm: { const: "AES-GCM" } } },
    else: { properties: { algorithm: { const: "AES API" } } } },
  ...Object.entries(AES_AUTH_RULES).flatMap(([auth, rule]) => "callee" in rule ? [{
    if: aesShape({ authentication: { const: auth } }), then: { properties: { resolvedCallee: { pattern: rule.callee } } },
  }] : []),
  { if: {properties:{resolvedCallee:{pattern:AES_BUFFER_CALLEE}}},
    then: {properties:{aes:{properties:{mode:{const:"GCM"},authentication:{const:"unknown"}},
      not:{required:["authenticationOrder"]}}}} },
  ...Object.entries(AES_CALLEE_ROLES).map(([pattern, role]) => ({
    if: { properties: { resolvedCallee: { pattern } } }, then: aesShape({ role: { const: role } }),
  })),
  { if: { not: { anyOf: Object.keys(AES_CALLEE_ROLES).map(pattern => ({ properties: { resolvedCallee: { pattern } } })) } },
    then: aesRole("configuration") },
  ...([["encryption", [aesRole("encrypt"), aesRole("update", "encrypt")]],
    ["decryption", [aesRole("decrypt"), aesRole("update", "decrypt")]], ["verification", [aesRole("tag-verify")]],
    ["symmetric-key-generation", [{ properties: { resolvedCallee: { pattern: AES_GENERATION_CALLEE } } }]],
  ] as const).map(([operation, alternatives]) => ({ if: { anyOf: alternatives }, then: { properties: { operation: { const: operation } } } })),
  { if: { not: { anyOf: [aesRole("encrypt"), aesRole("decrypt"), aesRole("tag-verify"), aesRole("update", "encrypt"),
    aesRole("update", "decrypt"), { properties: { resolvedCallee: { pattern: AES_GENERATION_CALLEE } } }] } },
    then: { properties: { operation: { const: "aead-configuration" } } } },
];
const location = object({ id: { type: "string", pattern: "^qs1-[a-f0-9]{64}$" }, evidenceHash: hash,
  evidenceScope, review: optional(object({ status: scopedStatus, record: nullable(reviewRecord), decisionApplied: bool }), "decisionApplied"), path: text, line,
  column: line, matchedText: text, assessment: { enum: ["inventory-only", "needs-review"] }, assessmentReason: text,
  sourceContext: object({ kind: nonempty, analyzerVersion: nonempty, parserVersion: nonempty }),
  dataFlow: object({ resolvedCallee: nonempty, algorithm: nonempty, evidence: { type: "array" }, conditional: { type: "boolean" }, method: nonempty,
    jwt, password, aes,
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
  {if:{required:["aes"]},then:{required:["operation"],not:{anyOf:["jwt","nacl","password","kdf","keySizeBits","projectHash"]
    .map(field => ({required:[field]}))},allOf:aesFlowConstraints,
    properties:{algorithmStatus:{const:"known-family"},keySizeStatus:{const:"unverified"},
      evidence:{...array({ ...object({line,kind:{enum:[...AES_TRACE_KINDS]},path:text,
        column:{...line,maximum:Number.MAX_SAFE_INTEGER}},["line","kind"]),
        if:{required:["column"]},then:{properties:{kind:{enum:[...AES_ARGUMENT_TRACE_KINDS]}}}
      }),maxItems:8}}},else:{properties:{evidence:array(evidenceStep)}}},
  {if:{properties:{algorithm:{const:"AES API"}},required:["algorithm"]},then:{required:["aes"]}},
  {if:{required:["operation"]},then:{required:["algorithmStatus","keySizeStatus"]}},
  {if:{properties:{keySizeStatus:{const:"literal-configuration"}},required:["keySizeStatus"]},then:{required:["keySizeBits"]}}
]});
Object.assign(location, {allOf: [
  { if: { required: ["dataFlow"], properties: { dataFlow: { required: ["aes"] } } },
    then: { properties: { matchedText: { anyOf: Object.values(AES_PROVIDER_CALLEE).map(pattern => ({pattern})) } } } },
  { if: present("evidenceScope",{const:"metadata-only"}), then: {properties:{review:{properties:{
    status:{not:{const:"current"}},decisionApplied:{const:false}}}}} },
  { if: {properties:{review:present("status",{const:"metadata-match"})}}, then:{required:["evidenceScope"],
    properties:{evidenceScope:{const:"metadata-only"},review:{required:["decisionApplied"],properties:{
      record:{...reviewRecord, ...present("evidenceScope",{const:"metadata-only"}),properties:{...reviewRecord.properties,evidenceScope:{const:"metadata-only"}},required:[...reviewRecord.required,"evidenceScope"]},decisionApplied:{const:false}}}}} },
  { if: {properties:{review:present("decisionApplied",{const:true})}}, then:{required:["evidenceScope"],
    properties:{evidenceScope:{const:"source-bound"},review:{properties:{status:{const:"current"}, record:reviewRecord}}}} },
] });
const inventory = object({ algorithm: nonempty, category: { enum: ["Asymmetric", "Hash", "Symmetric", "Protocol", "Key Exchange"] },
  severity: { enum: ["Critical", "High", "Medium"] }, occurrences: { type: "integer", minimum: 1 }, files: array(text, 1), reviewRequired: { type: "boolean" },
  reason: text, recommendedChange: text, example: text, confidence: text, sourceReferences: array(text),
  contentProvenance: object({ version: text, license: text, method: text }), locations: array(location, 1) });
const summary = optional(object({ totalFilesScanned: count, totalFindings: count, reviewRequired: count, staleReviews: count, inventoryOnly: count,
  bytesScanned: count, incomplete: { type: "boolean" }, metadataMatchedReviews: count, scopeUnknownReviews: count }), "metadataMatchedReviews", "scopeUnknownReviews");
const coverage = object({ path: text, reason: text });
const legacyOutcome = { enum: ["unclassified-failure", "timeout", "client-unavailable", "certificate-failure", "unsupported-client-group", "protocol-rejected", "network-failure", "validated"] };
const outcome = { enum: [...legacyOutcome.enum, "capability-query-failed"] };
const legacyHandshake = { ...object({ outcome: legacyOutcome, certificateValidation: { enum: ["valid", "failed", "unknown"] }, protocol: nullable(text), cipher: nullable(text),
  negotiatedGroup: nullable(text), certificateSignatureAlgorithm: nullable(text), connectedAddress: nullable(text),
  verifiedHybridKeyExchange: { type: "boolean" }, rawEvidence: text, exitCode: nullable({ type: "integer" }), errorCode: nullable(text) },
  ["outcome", "certificateValidation", "verifiedHybridKeyExchange", "negotiatedGroup", "rawEvidence"]),
  if: { properties: { verifiedHybridKeyExchange: { const: true } } },
  then: { required: ["protocol"], properties: { outcome: { const: "validated" }, certificateValidation: { const: "valid" }, protocol: { const: "TLSv1.3" }, negotiatedGroup: { const: "X25519MLKEM768" } } } };
const unknownReason = nullable({ enum: [
  "not-reported", "ambiguous", "certificate-source-unavailable", "certificate-source-invalid",
  "verification-context-unavailable", "verification-not-successful", "probe-not-attempted", "signature-type-only",
] });
const tlsReasons = { enum: [
  "verification-passed", "verification-not-reported", "verification-rejected", "hostname-mismatch",
  "chain-validation-failed", "contradictory-evidence", "malformed-evidence", "client-not-found",
  "command-timeout", "command-output-limit", "command-error", "command-nonzero", "local-group-unsupported",
  "capability-query-failed", "capability-output-unrecognized", "local-group-not-listed", "protocol-rejected",
  "connection-failed",
] };
const unknownTlsFieldNames = [
  "protocol", "cipher", "connectedAddress", "negotiatedGroup", "peerHandshakeSignatureScheme",
  "leafCertificatePublicKeyType", "leafCertificateIssuerSignatureAlgorithm", "presentedCertificateChainLength",
  "verificationTargetHost", "hostnameValidation",
] as const;
const v2Fields = {
  evidenceVersion: { const: "2.0" }, reason: tlsReasons, outcome,
  certificateValidation: { enum: ["valid", "failed", "unknown"] }, protocol: nullable(text),
  cipher: nullable(text), connectedAddress: nullable(text), negotiatedGroup: nullable(text),
  peerHandshakeSignatureScheme: nullable(text), leafCertificatePublicKeyType: nullable(text),
  leafCertificateIssuerSignatureAlgorithm: nullable(text),
  presentedCertificateChainLength: nullable({ type: "integer", minimum: 1, maximum: 32 }),
  verificationTargetHost: nullable(nonempty), hostnameValidation: { enum: ["valid", "failed", "unknown"] },
  certificateEvidenceSource: nullable({ const: "same-connection-x509" }),
  unknownReasons: object(Object.fromEntries(unknownTlsFieldNames.map(name => [name, unknownReason]))),
  rawEvidence: text, exitCode: nullable({ type: "integer" }), errorCode: nullable(text),
  verifiedHybridKeyExchange: { type: "boolean" },
};
const certifiedFields = ["leafCertificatePublicKeyType", "leafCertificateIssuerSignatureAlgorithm", "presentedCertificateChainLength"];
const v2Handshake = {
  ...object(v2Fields),
  allOf: [
    ...unknownTlsFieldNames.map(field => ({
      if: { properties: { [field]: { const: field === "hostnameValidation" ? "unknown" : null } } },
      then: { properties: { unknownReasons: { properties: { [field]: { not: { type: "null" } } } } } },
      else: { properties: { unknownReasons: { properties: { [field]: { type: "null" } } } } },
    })),
    { if: { properties: { certificateEvidenceSource: { type: "null" } } },
      then: { properties: Object.fromEntries(certifiedFields.map(field => [field, { type: "null" }])) } },
    { if: { properties: { verifiedHybridKeyExchange: { const: true } } },
      then: { properties: { reason: { const: "verification-passed" }, outcome: { const: "validated" },
        certificateValidation: { const: "valid" }, hostnameValidation: { const: "valid" },
        protocol: { const: "TLSv1.3" }, cipher: nonempty, negotiatedGroup: { const: "X25519MLKEM768" },
        verificationTargetHost: nonempty, exitCode: { const: 0 }, errorCode: { type: "null" } } } },
  ],
};
// Nested evidence is versioned independently of the enclosing compatibility contract.
const handshakeDefinitions = { tlsHandshake: { oneOf: [legacyHandshake, v2Handshake] } };
const handshake = { $ref: "#/definitions/tlsHandshake" };
const command = object({ output: text, exitCode: nullable({ type: "integer" }), errorCode: nullable(text) });
const tls = object({ target: object({ host: text, port: text, origin: text }), observedAt: date, clientVersion: text,
  clientCapabilities: command, postQuantumAuthentication: { const: "not established" }, caSource: text, baseline: handshake, hybrid: handshake, scope: text });
const flowCounters = object({ resolvedCalls: count, unresolvedCalls: count, interproceduralCalls: count, skippedCalls: { type: "object", additionalProperties: count },
  limitReached: { type: "boolean" } }, ["resolvedCalls", "unresolvedCalls", "interproceduralCalls", "skippedCalls", "limitReached"], true);
const flow = object({...flowCounters.properties,project:object({hash:nullable(hash),modules:count,incomplete:{type:"boolean"},countersScope:nonempty,
  issues:array(object({path:text,module:text,reason:nonempty})),aggregate:flowCounters},["hash","modules","incomplete","countersScope","issues"])},flowCounters.required,true);
const snapshot = object({ schemaVersion: { const: "1.0" }, collectedAt: date, environmentId: nonempty,
  origin: { enum: ["local", "image-build", "deployed"] }, imageDigest: nullable({ type: "string", pattern: "^sha256:[a-f0-9]{64}$" }),
  pythonVersion: nonempty, opensslVersion: nullable(text), packages: array(object({ name: nonempty, version: nonempty })), errors: array(text) });
const staging = { definitions: handshakeDefinitions, ...object({ schemaVersion: { const: "1.0" }, recipe: object({ id: { const: "openssl35-hybrid-tls" }, version: { const: "1.0.0" } }, ["id", "version"], true),
  recipeSha256: hash, toolVersion: text, clientVersion: text, nodeVersion: text, platform: text, architecture: text,
  implementation: git, startedAt: date, finishedAt: date, environment: { const: "ephemeral loopback staging" },
  port: nullable({ type: "integer", minimum: 1, maximum: 65535 }), certificatePemSha256: nullable(hash),
  stages: array(object({ name: { enum: ["before", "after", "rollback"] }, configuration: nonempty, observedAt: date, probes: tls,
    classical: handshake, smoke: object({ status: count, certificateValidated: { type: "boolean" } }), passed: { type: "boolean" } })),
  failures: array(text), passed: { type: "boolean" }, intentionalFailureExercise: { type: "boolean" }, finalState: nonempty, scope: nonempty }) };
const tlsLanguage = object({ mode:{enum:TLS_SOURCE_MODES}, inputs:count,
  reasons:{...array({enum:TLS_SOURCE_REASONS}),uniqueItems:true} });
const tlsSourceHeader = {
  version:{const:"tls-source-1"}, evidenceKind:{const:"static-configuration"},
  scope:{enum:["local-project","web-upload"]},
  coverage:object({python:tlsLanguage,node:tlsLanguage}),
  boundaries:object(Object.fromEntries(Object.entries(TLS_SOURCE_UNVERIFIED).map(([key,value])=>[key,{const:value}]))),
};
const tlsCoordinate = {...line,maximum:Number.MAX_SAFE_INTEGER};
const tlsSite = optional(object({ line:tlsCoordinate, column:tlsCoordinate,
  input:tlsCoordinate, invocation:optional(object({input:tlsCoordinate,line:tlsCoordinate,column:tlsCoordinate}),"input"),
  consumer:{enum:TLS_SOURCE_CONSUMERS}, role:{enum:TLS_SOURCE_ROLES}, confidence:{enum:TLS_SOURCE_CONFIDENCE},
  settings:{...array({oneOf:Object.entries(TLS_SOURCE_SETTINGS).map(([name,values])=>object({name:{const:name},value:{enum:values}}))}),
    maxItems:Object.keys(TLS_SOURCE_SETTINGS).length,uniqueItems:true} }),"invocation");
const tlsProjectMembers = (maxItems:number) => object({
  members:{...array(tlsCoordinate),maxItems,uniqueItems:true},
  reasons:{...array({enum:PROJECT_TLS_REASONS}),maxItems:PROJECT_TLS_REASONS.length,uniqueItems:true},
});
const tlsProjectGraph = object({version:{const:"tls-project-1"},inputs:{...count,maximum:Number.MAX_SAFE_INTEGER},
  python:tlsProjectMembers(128),node:tlsProjectMembers(64)});
const tlsAdmissionCount={...count,maximum:Number.MAX_SAFE_INTEGER};
const tlsAdmissionLanguage=(maxAdmitted:number)=>object({
  ...Object.fromEntries(TLS_ADMISSION_COUNTS.map(field=>[field,tlsAdmissionCount])),
  admitted:{...tlsAdmissionCount,maximum:maxAdmitted},
  reasons:{...array({enum:TLS_ADMISSION_REASONS}),uniqueItems:true,maxItems:TLS_ADMISSION_REASONS.length},
});
const tlsSourceAdmission=object({version:{const:"tls-admission-1"},python:tlsAdmissionLanguage(128),node:tlsAdmissionLanguage(64)});
const tlsSource = {
  ...optional(object({...tlsSourceHeader, projectGraph:tlsProjectGraph,admission:tlsSourceAdmission,
    observations:{...array(tlsSite),maxItems:TLS_SOURCE_LIMIT}}),"projectGraph","admission"),
  allOf:[
    {if:{properties:{scope:{const:"web-upload"}},required:["scope"]},then:{not:{anyOf:[{required:["projectGraph"]},{required:["admission"]}]}}},
    {if:{not:{required:["projectGraph"]}},then:{properties:{observations:{items:{
      properties:{invocation:{not:{required:["input"]}}},
    }}}}},
  ],
};
const restrictedTlsSource=optional(object({...tlsSourceHeader,scope:{const:"local-project"},admission:tlsSourceAdmission,counts:object({
  observations:{...count,maximum:TLS_SOURCE_LIMIT},explicitReview:{...count,maximum:TLS_SOURCE_LIMIT},
  unknownOrConditional:{...count,maximum:TLS_SOURCE_LIMIT}})}),"admission");
const report = { definitions: handshakeDefinitions, ...optional(object({ sourceTls:{...tlsSource,properties:{...tlsSource.properties,scope:{const:"local-project"}}}, schemaVersion: { const: "1.13" }, tool: { const: "QuantumSafe Scanner" }, generatedAt: date,
  syntaxAnalysis: object({ analyzerVersion: text, pythonAnalyzerVersion: nullable(text), files: array(object({ path: text, status: text, flow }, ["path", "status"])),
    pythonProject: nullable(object({ status: text, projectHash: nullable(hash), modules: count, resolvedCalls: count, limitReached: { type: "boolean" } },
      ["status", "projectHash", "modules", "resolvedCalls", "limitReached"], true)) }),
  tlsProbes: array(tls), connectionMap: object({ references: array({ type: "object" }), publicEndpoints: array({ type: "object" }), providerHops: array({ type: "object" }), limitations: text }),
  python: object({ dependencies: object({ declarations: array({ type: "object" }), files: array({ type: "object" }), issues: array({ type: "object" }) }, ["declarations", "files", "issues"], true),
    runtime: nullable(object({ source: { enum: ["imported", "collected"] }, snapshot })), runtimeError: nullable(text), declaredImages: array({ type: "object" }),
    imageIdentityStatus: text, runtimeStatus: text, deployedRuntimeStatus: text }),
  provenance: object({ toolVersion: text, ruleSetVersion: hash, findingIdVersion: { const: "qs1" }, projectIdentity: hash, gitBefore: git, gitAfter: git,
    options: { type: "object" }, sourceFiles: array(object({ path: text, sha256: hash })) }),
  reviewRecords: object({ unmatched: array(reviewRecord) }), actionRecords: object({ unmatched: array(actionRecord) }),
  scope: nonempty, limitations: array(nonempty, 1), summary, inventory: array(inventory), pqcSignals: array(object({ path: text, signals: array(text) })),
  coverage: object({ skipped: array(coverage), longLines: array(object({ path: text, count })), errors: array(coverage) }), migrationActions: array(action) }),"sourceTls") };
const redactedFinding = optional(object({ ordinal: line, assessment: { enum: ["inventory-only", "needs-review"] },
  reviewStatus: scopedStatus, actionState: { enum: states },
  evidenceScope: {enum: [...evidenceScope.enum, "unknown"]}, decisionApplied: bool, recordApplied: bool, actionRecordStatus: scopedStatus,
  evidenceStatus: { enum: ["observed", "inferred", "reviewer-confirmed", "verified", "unknown"] }, planReadiness: { enum: ["not-required", "needs-operator-input", "operator-supplied"] } }),
  "evidenceScope", "decisionApplied", "recordApplied", "actionRecordStatus");
Object.assign(redactedFinding, {allOf:[
  {if:present("evidenceScope",{enum:["metadata-only","unknown"]}),then:{properties:{
    decisionApplied:{const:false}, recordApplied:{const:false}, reviewStatus:{not:{const:"current"}},
    actionRecordStatus:{not:{const:"current"}}, actionState:{enum:["inventory-observation","review-required"]},
    evidenceStatus:{enum:["unknown","observed","inferred"]}}}},
  {if:{anyOf:[present("decisionApplied",{const:true}),present("recordApplied",{const:true})]},then:{
    required:["evidenceScope"],properties:{evidenceScope:{const:"source-bound"}}}},
  {if:{anyOf:[present("reviewStatus",{const:"metadata-match"}),present("actionRecordStatus",{const:"metadata-match"})]},then:{
    required:["evidenceScope"],properties:{evidenceScope:{const:"metadata-only"}}}},
]});
const redacted = optional(object({ sourceTls:restrictedTlsSource, schemaVersion: { const: "1.0" }, format: { const: "quantumsafe-redacted" }, sourceSchemaVersion: { const: "1.13" }, toolVersion: text,
  disclosure: object({ profile: { const: "restricted" }, removed: array(nonempty), retained: array(nonempty), correlation: text }), summary,
  inventory: array(object({ algorithm: nonempty, category: inventory.properties.category, severity: inventory.properties.severity,
    occurrences: count, filesCount: count, reviewRequired: { type: "boolean" }, findings: array(redactedFinding) })),
  tlsConnections: array({ ...object({ ordinal: { type: "integer", minimum: 1 }, baselineOutcome: outcome, hybridOutcome: outcome,
    certificateValidation: { enum: ["valid", "failed", "unknown"] }, verifiedHybridKeyExchange: { type: "boolean" },
    evidenceVersion: { enum: ["2.0", "legacy-ambiguous"] },
  }, ["ordinal", "baselineOutcome", "hybridOutcome", "certificateValidation", "verifiedHybridKeyExchange"]),
    if: { required: ["evidenceVersion"], properties: { evidenceVersion: { const: "legacy-ambiguous" } } },
    then: { properties: { certificateValidation: { const: "unknown" }, verifiedHybridKeyExchange: { const: false } } },
  }) }),"sourceTls");
const root = path.resolve("schemas");
mkdirSync(root, { recursive: true });
for (const [name, schema] of Object.entries({ "inventory-1.13": report, "actions-1.0": object({ schemaVersion: { const: "1.0" }, projectIdentity: hash, records: array(actionRecord) }),
  "reviews-1.0": object({ schemaVersion: { const: "1.0" }, projectIdentity: hash, records: array(reviewRecord) }), "redacted-1.0": redacted,
  "python-snapshot-1.0": snapshot, "staging-1.0": staging, "source-tls-1.0": tlsSource })) {
  writeFileSync(path.join(root, name + ".schema.json"), JSON.stringify({ $schema: "http://json-schema.org/draft-07/schema#", $id: "https://quantumsafe.invalid/schemas/" + name + ".schema.json", ...schema }, null, 2) + "\n");
}

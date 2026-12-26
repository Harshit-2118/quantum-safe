import { readCanonicalJavascriptHmac } from "./hmac-source-evidence";
import { AES_API_RULE, SHA384_API_RULE, HMAC_SHA256_API_RULE, HMAC_SHA512_API_RULE, DETECTION_RULES, naclSources, naclWarnings, type Finding, type JwtAnalysis } from "./crypto-rules";
import { AES_ARGUMENT_TRACE_KINDS, AES_TRACE_KINDS, aesReviewReason, readAesEvidence } from "./aes-evidence";
import { classifyNodeApi, type CryptoOperation } from "./crypto-api";
import { analyzeKdf, type KdfInput } from "./kdf-parameters";
import { analyzePassword, saltSources, type PasswordParameters } from "./password-parameters";

type Flow = NonNullable<Finding["dataFlow"]>;
const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value) && Object.getPrototypeOf(value) === Object.prototype;
const member = <T>(values: readonly T[], value: unknown): value is T => values.includes(value as T);
function list<T>(value: unknown, allowed: readonly T[], cap = 32): T[] | undefined {
  if (!Array.isArray(value) || value.length > cap || !Array.from(value).every(item => member(allowed, item))) return;
  return [...new Set(value as T[])];
}
const coord = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
const rules = new Map([...DETECTION_RULES, AES_API_RULE].map(rule => [rule.name, rule]));
// These rules are intentionally excluded from lexical scoring. A protected
// source report may retain their canonical inventory-only family label when
// the fresh scanner supplied a matching, supported source binding. Never
// reuse the caller's rule object/text, raw site or trace, or infer execution.
export function privateTypedDigestRule(hit:Finding) {
  const f=hit.dataFlow;
  if(hit.assessment!=="inventory-only" || !f || f.algorithm!==hit.rule.name ||
     typeof f.conditional!=="boolean" || typeof f.resolvedCallee!=="string")return;
  if(hit.rule.name===SHA384_API_RULE.name && /^(?:hashlib\.(?:sha384|new|file_digest)|node:crypto\.(?:createHash|hash)|(?:node:crypto\.)?webcrypto\.subtle\.digest)$/.test(f.resolvedCallee))
    return SHA384_API_RULE;
  const macRule = hit.rule.name===HMAC_SHA256_API_RULE.name ? HMAC_SHA256_API_RULE :
    hit.rule.name===HMAC_SHA512_API_RULE.name ? HMAC_SHA512_API_RULE : undefined;
  if(!macRule)return;
  if(["hmac.new","hmac.digest"].includes(f.resolvedCallee)) return macRule;
  // All JavaScript typed-only consumers enforce the same source proof.
  // The metadata projection never returns the proof or any source text.
  if(readCanonicalJavascriptHmac(hit))return macRule;
}

const traces = [...AES_TRACE_KINDS, "key-size-literal", "bounded-private-site", "declared-body-only",
  "node-util-promisify", "kdf-dictionary-constant", "kdf-factory-return", "kdf-options-dictionary", "kdf-options-object"];
const flags = ["enabled", "disabled", "unknown", "omitted"] as const;
const selection = ["explicit", "unknown", "omitted"] as const;
const claims = ["exp", "nbf", "iat", "aud", "iss", "sub", "jti"] as const;
const targets = ["issuer", "audience", "subject"] as const;
const targetStates = ["supplied", "null", "omitted", "unknown"] as const;
const algorithms = ["none", "HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "ES256", "ES256K",
  "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"] as const;
const rsaSizeLabels = [512,1024,2048,3072,4096];
const python = new Map<string, [string, CryptoOperation]>();
function apis(prefix: string, family: string, methods: Record<string, CryptoOperation>) {
  for (const [method, operation] of Object.entries(methods)) python.set(prefix + method, [family, operation]);
}
for (const prefix of ["jwt.", "jwt.PyJWT."]) apis(prefix, "PyJWT API",
  {encode:"token-encoding", decode:"token-decoding", decode_complete:"token-decoding"});
apis("bcrypt.", "bcrypt API", {gensalt:"salt-generation", hashpw:"password-hashing", checkpw:"password-verification"});
apis("argon2.low_level.", "Argon2 API", {hash_secret:"password-hashing",hash_secret_raw:"password-hashing", verify_secret:"password-verification"});
apis("argon2.PasswordHasher.", "Argon2 API", {hash:"password-hashing", verify:"password-verification", check_needs_rehash:"rehash-check"});
for (const box of ["nacl.public.Box", "nacl.public.SealedBox", "nacl.secret.SecretBox"]) {
  apis(box + ".", box.startsWith("nacl.secret") ? "PyNaCl SecretBox API" : "PyNaCl Box API", {encrypt:"encryption",decrypt:"decryption"});
}
apis("nacl.signing.", "Ed25519", {SigningKey:"signature-configuration", VerifyKey:"verification-configuration",
  "SigningKey.generate":"key-generation", "SigningKey.sign":"signing", "VerifyKey.verify":"verification"});
apis("nacl.public.", "X25519", {"PrivateKey.generate":"key-generation"});
for (const provider of ["Crypto", "Cryptodome"]) {
  apis(provider + ".PublicKey.", "RSA key generation", {"RSA.generate":"key-generation"});
  apis(provider + ".PublicKey.", "EC key generation", {"ECC.generate":"key-generation"});
  apis(provider + ".Protocol.KDF.", "PBKDF2 API", {PBKDF2:"key-derivation"});
  apis(provider + ".Protocol.KDF.", "scrypt API", {scrypt:"key-derivation"});
  apis(provider + ".Cipher.", "ChaCha20-Poly1305", {"ChaCha20_Poly1305.new":"aead-configuration"});
}
for (const [name, rule] of [["rsa.generate_private_key", "RSA key generation"], ["ec.generate_private_key", "EC key generation"],
  ["ed25519.Ed25519PrivateKey.generate","Ed25519"], ["x25519.X25519PrivateKey.generate","X25519"], ["x448.X448PrivateKey.generate","X448"]]) {
  apis("cryptography.hazmat.primitives.asymmetric.", rule, {[name]:"key-generation"});
}
apis("cryptography.hazmat.primitives.ciphers.aead.", "ChaCha20-Poly1305",
  {ChaCha20Poly1305:"aead-configuration","ChaCha20Poly1305.generate_key":"symmetric-key-generation",
    "ChaCha20Poly1305.encrypt":"encryption","ChaCha20Poly1305.decrypt":"decryption",
    "ChaCha20Poly1305.encrypt_into":"encryption","ChaCha20Poly1305.decrypt_into":"decryption"});
apis("hashlib.", "scrypt API", {scrypt:"key-derivation"});
apis("hashlib.", "PBKDF2 API", {pbkdf2_hmac:"key-derivation"});

function jwtEvidence(raw: unknown, operation: CryptoOperation): JwtAnalysis | undefined {
  if (!record(raw) || !member(selection, raw.algorithmSelection)) return;
  const reported = list(raw.algorithms, algorithms);
  if (!reported || (raw.algorithmSelection === "omitted" && reported.length)) return;
  const warnings = reported.includes("none") ? ["unsigned-algorithm-selected"] : [];
  const result: JwtAnalysis = { algorithmSelection:raw.algorithmSelection, algorithms:reported, warnings };
  if (operation === "token-encoding") return result;
  if (!member(flags, raw.verifySignature) || !member(flags, raw.strictAudience) || !record(raw.claimChecks) ||
      !record(raw.claimArguments) || !member(selection, raw.requiredClaimsStatus)) return;
  const requiredClaims = list(raw.requiredClaims, claims);
  const checks = raw.claimChecks, args = raw.claimArguments;
  if (!requiredClaims || (raw.requiredClaimsStatus === "omitted" && requiredClaims.length) ||
      !claims.every(name => member(flags, checks[name])) || !targets.every(name => member(targetStates, args[name]))) return;
  const claimChecks = Object.fromEntries(claims.map(name => [name,checks[name]])) as NonNullable<JwtAnalysis["claimChecks"]>;
  const claimArguments = Object.fromEntries(targets.map(name => [name,args[name]])) as NonNullable<JwtAnalysis["claimArguments"]>;
  if (raw.verifySignature === "disabled") warnings.push("signature-verification-disabled");
  for (const claim of claims) if (claimChecks[claim] === "disabled") warnings.push("claim-check-disabled-" + claim);
  return {...result,verifySignature:raw.verifySignature,strictAudience:raw.strictAudience,claimChecks,claimArguments,requiredClaims,
    requiredClaimsStatus:raw.requiredClaimsStatus};
}

function evidenceSpecification(callee:string, algorithm:string, bits:number|undefined): [string,CryptoOperation,"known-family"|"unresolved-key-type"] | undefined {
  const bound = python.get(callee);
  if (bound) {
    const [family,operation] = bound;
    return [family === "RSA key generation" && bits !== undefined && rsaSizeLabels.includes(bits) ? "RSA-" + bits : family, operation,
      family === "PyJWT API" ? "unresolved-key-type" : "known-family"];
  }
  if (!callee.startsWith("node:crypto.")) return;
  const method=callee.slice("node:crypto.".length);
  const fixedNodeMethods = ["pbkdf2","pbkdf2Sync","scrypt","scryptSync","hkdf","hkdfSync","sign","verify",
    "createSign","createVerify","createCipheriv","createDecipheriv","generateKeyPair","generateKeyPairSync"];
  if (!fixedNodeMethods.includes(method)) return;
  const keyFamily = algorithm === "RSA key generation" || (bits !== undefined && algorithm === "RSA-" + bits) ? "rsa" :
    new Map([["EC key generation","ec"],["DSA","dsa"],["Ed25519","ed25519"],["Ed448","ed448"],
      ["X25519","x25519"],["X448","x448"],["DH Generic (quantum)","dh"]]).get(algorithm);
  const observation = classifyNodeApi(method, algorithm === "ChaCha20-Poly1305" ? "chacha20-poly1305" : keyFamily, bits);
  return observation && [observation.rule, observation.operation, observation.algorithmStatus];
}

// Privacy boundary for whole-scope CLI and protected browser results. No object
// spreads of source-derived metadata; paths are optional report-local ordinals.
export function projectPrivateFlow(hit: Finding, alias?: (file:string)=>string): Flow | undefined {
  const flow = hit.dataFlow;
  if (!record(flow) || typeof flow.resolvedCallee !== "string" || typeof flow.algorithm !== "string" ||
      hit.rule.name !== flow.algorithm || typeof flow.conditional !== "boolean") return;
  const {resolvedCallee, algorithm, conditional} = flow;
  const path = (value: unknown) => {
    if (!alias || typeof value !== "string") return {};
    const label = alias(value);
    return /^file-[0-9]{4,}$/.test(label) ? {path:label} : {};
  };
  const aes = readAesEvidence(flow.aes,resolvedCallee,algorithm,flow.operation);
  if (flow.aes !== undefined && !aes) return;
  const ops = Array.isArray(flow.evidence) ? flow.evidence : [];
  const evidence = ops.slice(0, aes ? 8 : 16).flatMap(step =>
    record(step) && coord(step.line) && member(aes ? AES_TRACE_KINDS : traces, step.kind)
      ? [{...path(step.path), line:step.line, kind:step.kind,
          ...(aes && member(AES_ARGUMENT_TRACE_KINDS,step.kind) && coord(step.column) ? {column:step.column} : {})}] : []);
  if (aes) return {resolvedCallee,algorithm,conditional,evidence,aes,operation:flow.operation as CryptoOperation,
    algorithmStatus:"known-family",keySizeStatus:"unverified",method:"bounded-private-aes"};
  const size = flow.keySizeBits;
  const bits = typeof size === "number" && Number.isSafeInteger(size) && size >= 512 && size <= 65536 ? size : undefined;
  if ((flow.keySizeStatus === "literal-configuration") !== (bits !== undefined) || (size !== undefined && bits === undefined)) return;
  const spec = evidenceSpecification(resolvedCallee,algorithm,bits);
  if (!spec || algorithm !== spec[0] || flow.operation !== spec[1] || flow.algorithmStatus !== spec[2] ||
      (flow.keySizeStatus !== "literal-configuration" && flow.keySizeStatus !== "unverified") ||
      (bits !== undefined && !(spec[1] === "key-generation" && (algorithm === "RSA key generation" || algorithm === "RSA-" + bits)))) return;
  const operation = spec[1];
  const output: Flow = {resolvedCallee,algorithm,operation,algorithmStatus:spec[2],keySizeStatus:flow.keySizeStatus,
    ...(bits === undefined ? {} : {keySizeBits:bits}), conditional,evidence,method:"bounded-private-static-flow"};

  if (algorithm === "PyJWT API") {
    const jwt = jwtEvidence(flow.jwt,operation);
    if (!jwt) return;
    output.jwt = jwt;
  }
  if (algorithm === "bcrypt API" || algorithm === "Argon2 API") {
    if (!record(flow.password) || !record(flow.password.parameters)) return;
    const observed = flow.password.parameters;
    if (!member(saltSources,observed.saltSource)) return;
    const parameters: PasswordParameters = {saltSource:observed.saltSource};
    for (const key of algorithm === "bcrypt API" ? (["rounds"] as const) :
      (["timeCost","memoryKiB","parallelism","outputBytes","saltBytes"] as const)) {
      if (observed[key] === undefined) continue;
      const value = observed[key];
      if (typeof value !== "number" || !Number.isSafeInteger(value)) return;
      parameters[key] = value;
    }
    if (algorithm === "Argon2 API" && observed.variant !== undefined) {
      if (!member(["Argon2id","Argon2i","Argon2d"] as const,observed.variant)) return;
      parameters.variant = observed.variant;
    }
    output.password = analyzePassword(parameters,operation,resolvedCallee);
  }
  if (resolvedCallee.startsWith("nacl.") && flow.nacl !== undefined) {
    if (!record(flow.nacl) || !member(naclSources,flow.nacl.keySource) ||
        !member([...naclSources,"provider-managed","embedded","not-applicable"] as const,flow.nacl.nonceSource)) return;
    const warnings = list(flow.nacl.warnings,naclWarnings,naclWarnings.length);
    if (!warnings) return;
    output.nacl = {keySource:flow.nacl.keySource,nonceSource:flow.nacl.nonceSource,warnings};
  }
  if (operation === "key-derivation" && record(flow.kdf) && record(flow.kdf.parameters)) {
    const raw = flow.kdf.parameters;
    const parameters:KdfInput = {};
    for (const key of ["iterations","outputBytes","N","r","p","saltBytes"] as const) {
      const value = raw[key];
      if (value === undefined) continue;
      if (typeof value !== "number" || !Number.isSafeInteger(value) || (key === "saltBytes" && value < 0)) return;
      parameters[key] = value;
    }
    if (member(["sha1","sha224","sha256","sha384","sha512","sha3224","sha3256","sha3384","sha3512","md5"],raw.digest)) parameters.digest = raw.digest as string;
    if (typeof raw.saltLiteral === "boolean") parameters.saltLiteral = raw.saltLiteral;
    output.kdf = analyzeKdf(algorithm,parameters);
  }
  return output;
}

export function privateFindingMetadata(hit: Finding, alias?: (file:string)=>string) {
  const dataFlow = projectPrivateFlow(hit,alias);
  const rule = dataFlow?.aes ? {...AES_API_RULE,name:dataFlow.algorithm} : rules.get(hit.rule.name) ?? privateTypedDigestRule(hit) ?? AES_API_RULE;
  const explanation = dataFlow?.aes ? aesReviewReason(dataFlow.aes) : rule.explanation;
  const assessment = dataFlow?.aes
    ? (dataFlow.aes.reasons.length || dataFlow.aes.authenticationOrder === "before-check" ? "needs-review" : "inventory-only")
    : hit.assessment === "inventory-only" ? "inventory-only" : "needs-review";
  return {rule, dataFlow, assessment:assessment as NonNullable<Finding["assessment"]>,
    explanation, matchedText:dataFlow?.resolvedCallee ?? "Source excerpt withheld",
    assessmentReason:dataFlow?.aes ? explanation :
      "Source details are withheld. This classification is metadata only; confirm actual use before applying a decision."};
}

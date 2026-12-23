// Bounded source observations, not claims about runtime execution or protection.
export const AES_EVIDENCE_VERSION = "aes-static-1";
export const AES_PROVIDERS = ["cryptography", "pycryptodome", "node-crypto", "web-crypto"] as const;
export const AES_MODES = ["ECB", "CBC", "CTR", "GCM", "unknown", "unsupported"] as const;
export const AES_ROLES = ["configuration", "context", "encrypt", "decrypt", "update", "aad",
  "tag-generate", "tag-verify", "tag-supply", "finalize", "parameter-read", "key-import", "key-generate"] as const;
export const AES_DIRECTIONS = ["encrypt", "decrypt", "unknown"] as const;
export const AES_SOURCES = ["literal", "random", "deterministic", "non-crypto-random", "generated",
  "provider-managed", "caller-supplied", "unknown", "not-applicable"] as const;
export const AES_TAG_FORMATS = ["appended", "separate", "unknown", "not-applicable"] as const;
export const AES_AUTHENTICATION = ["unknown", "not-applicable", "appended-tag", "separate-tag-output",
  "tag-supplied", "verify-attempt", "same-context-verify-observed"] as const;
export const AES_ARGUMENT_TRACE_KINDS = ["aes-key-argument", "aes-iv-argument", "aes-nonce-argument",
  "aes-counter-argument", "aes-tag-argument", "aes-output-use", "aes-tag-check"] as const;
export const AES_TRACE_KINDS = ["import", "assignment", "argument", "return", "return-call", "provider-construction",
  "bounded-iterator-target", "declared-body-only", "aes-configuration", "aes-operation", "aes-parameter",
  "aes-key-generator", "aes-binding", "call", "aes-source-position", ...AES_ARGUMENT_TRACE_KINDS] as const;
export const AES_REASONS = ["mode-review", "literal-key", "input-handling", "possible-reuse", "authentication-review"] as const;
export const AES_ARGUMENTS = ["ivArgument", "nonceArgument", "counterArgument", "tagArgument"] as const;
export const AES_ARGUMENT_STATES = ["supplied", "omitted", "unknown", "not-applicable"] as const;
export const AES_COUNTER_KINDS = ["full-block", "nonce-prefix-and-counter", "custom", "not-applicable", "unknown"] as const;
export const AES_LENGTHS = ["keyBytes", "ivBytes", "nonceBytes", "tagBytes"] as const;
export const AES_MAX_OBSERVED_BYTES = 256;
export const AES_BIT_LENGTHS = { configuredKeyBits: 256, counterLengthBits: 128, tagLengthBits: 128 } as const;
export const AES_AUTHENTICATION_ORDERS = ["before-check", "after-check-attempt", "buffered", "unknown"] as const;
type Member<T extends readonly string[]> = T[number];
type Source = Member<typeof AES_SOURCES>;
export type AesEvidence = {
  version: typeof AES_EVIDENCE_VERSION;
  provider: Member<typeof AES_PROVIDERS>;
  mode: Member<typeof AES_MODES>;
  role: Member<typeof AES_ROLES>;
  direction: Member<typeof AES_DIRECTIONS>;
  keySource: Source; ivSource: Source; nonceSource: Source; counterSource: Source;
  authentication: Member<typeof AES_AUTHENTICATION>;
  tagFormat: Member<typeof AES_TAG_FORMATS>;
  reasons: Member<typeof AES_REASONS>[];
  keyBytes?: number; ivBytes?: number; nonceBytes?: number; tagBytes?: number;
  aadSupplied?: boolean;
  configuredKeyBits?: number;
  counterLengthBits?: number;
  tagLengthBits?: number;
  authenticationOrder?: Member<typeof AES_AUTHENTICATION_ORDERS>;
  ivArgument?: Member<typeof AES_ARGUMENT_STATES>; nonceArgument?: Member<typeof AES_ARGUMENT_STATES>;
  counterArgument?: Member<typeof AES_ARGUMENT_STATES>; tagArgument?: Member<typeof AES_ARGUMENT_STATES>;
  counterKind?: Member<typeof AES_COUNTER_KINDS>;
};

export const AES_FIELDS = {
  version: [AES_EVIDENCE_VERSION], provider: AES_PROVIDERS, mode: AES_MODES, role: AES_ROLES, direction: AES_DIRECTIONS,
  keySource: AES_SOURCES.filter(source => source !== "not-applicable"), ivSource: AES_SOURCES, nonceSource: AES_SOURCES,
  counterSource: AES_SOURCES, authentication: AES_AUTHENTICATION, tagFormat: AES_TAG_FORMATS,
} as const;
export const AES_OPTIONAL_ENUM_FIELDS = { ivArgument: AES_ARGUMENT_STATES, nonceArgument: AES_ARGUMENT_STATES,
  counterArgument: AES_ARGUMENT_STATES, tagArgument: AES_ARGUMENT_STATES, counterKind: AES_COUNTER_KINDS, authenticationOrder: AES_AUTHENTICATION_ORDERS } as const;
const fields = new Set([...Object.keys(AES_FIELDS), ...Object.keys(AES_OPTIONAL_ENUM_FIELDS), ...AES_LENGTHS, ...Object.keys(AES_BIT_LENGTHS), "aadSupplied", "reasons"]);
const record = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
const member = (values: readonly string[], value: unknown): boolean => typeof value === "string" && values.includes(value);

export const AES_CRYPTODOME_CALLEE = "^(?:Crypto|Cryptodome)\\.Cipher\\.AES\\.(?:new|encrypt|decrypt|encrypt_and_digest|decrypt_and_verify|digest|verify|update|iv|nonce)$";
export const AES_CRYPTOGRAPHY_CALLEE = "^cryptography\\.hazmat\\.primitives\\.ciphers\\.(?:aead\\.AESGCM(?:\\.(?:encrypt|decrypt|encrypt_into|decrypt_into|generate_key))?|Cipher(?:\\.(?:encryptor|decryptor))?|CipherContext\\.(?:update|update_into|finalize|finalize_with_tag|authenticate_additional_data|tag))$";
export const AES_NODE_CALLEE = "^node:crypto\\.(?:createCipheriv|createDecipheriv|Cipheriv\\.(?:update|final|setAAD|getAuthTag)|Decipheriv\\.(?:update|final|setAAD|setAuthTag))$";
export const AES_WEB_CALLEE = "^webcrypto\\.subtle\\.(?:encrypt|decrypt|importKey|generateKey)$";
export const AES_PROVIDER_CALLEE = {
  cryptography: AES_CRYPTOGRAPHY_CALLEE, pycryptodome: AES_CRYPTODOME_CALLEE,
  "node-crypto": AES_NODE_CALLEE, "web-crypto": AES_WEB_CALLEE,
} as const;
export const AES_BUFFER_CALLEE = "\\.AESGCM\\.(?:encrypt_into|decrypt_into)$";
export const AES_GENERATION_CALLEE = "\\.(?:generate_key|generateKey)$";
export const AES_CALLEE_ROLES = {
  "\\.(?:encrypt|encrypt_into|encrypt_and_digest)$": "encrypt",
  "\\.(?:decrypt|decrypt_into|decrypt_and_verify)$": "decrypt",
  "\\.(?:encryptor|decryptor)$": "context",
  "\\.(?:CipherContext|Cipheriv|Decipheriv)\\.(?:update|update_into)$": "update",
  "(?:\\.authenticate_additional_data|\\.AES\\.update|\\.setAAD)$": "aad",
  "\\.(?:digest|getAuthTag)$": "tag-generate",
  "\\.setAuthTag$": "tag-supply",
  "\\.(?:verify|finalize_with_tag)$": "tag-verify",
  "\\.(?:finalize|final)$": "finalize",
  "\\.importKey$": "key-import",
  "\\.generateKey$": "key-generate",
  "\\.(?:nonce|iv|tag)$": "parameter-read",
} as const;
const calleeRoles = Object.entries(AES_CALLEE_ROLES).map(([pattern, role]) => [new RegExp(pattern), role] as const);
const generationCallee = new RegExp(AES_GENERATION_CALLEE);
const callees = Object.fromEntries(Object.entries(AES_PROVIDER_CALLEE).map(([name, pattern]) => [name, new RegExp(pattern)]));

// Authentication evidence can describe only the API shape that produced it.
export const AES_AUTH_RULES = {
  "appended-tag": { direction: "encrypt", tagFormat: "appended", callee: "(?:\\.AESGCM\\.encrypt|^webcrypto\\.subtle\\.encrypt)$" },
  "separate-tag-output": { direction: "encrypt", tagFormat: "separate", callee: "(?:\\.AES\\.(?:encrypt_and_digest|digest)|\\.Cipheriv\\.getAuthTag)$" },
  "tag-supplied": { tagFormat: "separate", tagArgument: "supplied", callee: "\\.(?:Cipher(?:\\.(?:encryptor|decryptor))?|Decipheriv\\.setAuthTag)$" },
  "verify-attempt": { direction: "decrypt", callee: "\\.(?:AESGCM\\.decrypt|AES\\.(?:decrypt_and_verify|verify)|CipherContext\\.finalize(?:_with_tag)?|Decipheriv\\.final|subtle\\.decrypt)$" },
  "same-context-verify-observed": { direction: "decrypt" },
} satisfies Partial<Record<AesEvidence["authentication"], { direction?: AesEvidence["direction"];
  tagFormat?: AesEvidence["tagFormat"]; tagArgument?: AesEvidence["tagArgument"]; callee?: string }>>;
export const AES_TAGGED_FIELDS = [["ivBytes", "ivSource"], ["nonceBytes", "nonceSource"]] as const;

export function readAesEvidence(raw: unknown, callee: unknown, algorithm: unknown, operation: unknown): AesEvidence | undefined {
  if (!record(raw) || Object.keys(raw).some(key => !fields.has(key))) return;
  for (const [key, values] of Object.entries(AES_FIELDS))
    if (!Object.hasOwn(raw, key) || !member(values, raw[key])) return;
  for (const [key, values] of Object.entries(AES_OPTIONAL_ENUM_FIELDS))
    if (Object.hasOwn(raw, key) && !member(values, raw[key])) return;
  if (!Array.isArray(raw.reasons) || raw.reasons.length > AES_REASONS.length ||
      new Set(raw.reasons).size !== raw.reasons.length || !raw.reasons.every(reason => member(AES_REASONS, reason))) return;
  for (const key of AES_LENGTHS) {
    const length = raw[key];
    if (Object.hasOwn(raw, key) && (typeof length !== "number" || !Number.isSafeInteger(length) ||
        length < 0 || length > AES_MAX_OBSERVED_BYTES)) return;
  }
  for (const [key, max] of Object.entries(AES_BIT_LENGTHS)) {
    const length = raw[key];
    if (Object.hasOwn(raw, key) && (typeof length !== "number" || !Number.isSafeInteger(length) || length < 1 || length > max)) return;
  }
  if (Object.hasOwn(raw, "aadSupplied") && typeof raw.aadSupplied !== "boolean") return;
  const out = raw as AesEvidence;
  if (typeof callee !== "string" || !callees[out.provider].test(callee) ||
      algorithm !== (out.mode === "GCM" ? "AES-GCM" : "AES API")) return;
  if (out.role !== (calleeRoles.find(([pattern]) => pattern.test(callee))?.[1] ?? "configuration")) return;
  const expected = out.role === "encrypt" ? "encryption" : out.role === "decrypt" ? "decryption" :
    out.role === "tag-verify" ? "verification" : generationCallee.test(callee) ?
      "symmetric-key-generation" : out.role === "update" && out.direction !== "unknown" ?
        out.direction === "encrypt" ? "encryption" : "decryption" : "aead-configuration";
  if (operation !== expected) return;
  if ((out.role === "encrypt" && out.direction !== "encrypt") ||
      (out.role === "decrypt" && out.direction !== "decrypt") ||
      (out.role === "tag-generate" && out.direction !== "encrypt") ||
      (out.role === "tag-verify" && out.direction !== "decrypt")) return;
  // Caller-owned output buffers do not establish successful authentication or output ordering.
  if (new RegExp(AES_BUFFER_CALLEE).test(callee) &&
      (out.mode !== "GCM" || out.authentication !== "unknown" || out.authenticationOrder !== undefined)) return;
  if (out.authenticationOrder !== undefined && (out.mode !== "GCM" || out.direction !== "decrypt" ||
      !["cryptography", "pycryptodome"].includes(out.provider) || !["decrypt", "update"].includes(out.role))) return;
  if (out.counterLengthBits !== undefined && (out.provider !== "web-crypto" || out.mode !== "CTR")) return;
  if (out.tagLengthBits !== undefined && (out.provider !== "web-crypto" || out.mode !== "GCM")) return;
  if (out.configuredKeyBits !== undefined && !["node-crypto", "web-crypto"].includes(out.provider)) return;
  if ((callee === "node:crypto.createCipheriv" || callee.includes(".Cipheriv.")) && out.direction !== "encrypt") return;
  if ((callee === "node:crypto.createDecipheriv" || callee.includes(".Decipheriv.")) && out.direction !== "decrypt") return;
  if (out.reasons.includes("literal-key") && out.keySource !== "literal") return;
  if (out.reasons.includes("possible-reuse") && (out.direction !== "encrypt" || !["CBC", "CTR", "GCM"].includes(out.mode))) return;
  for (const [auth, {callee: pattern, ...constraints}] of Object.entries(AES_AUTH_RULES) as [string, {
    callee?: string; direction?: AesEvidence["direction"]; tagFormat?: AesEvidence["tagFormat"]; tagArgument?: AesEvidence["tagArgument"];
  }][]) if (out.authentication === auth && (out.mode !== "GCM" || (pattern && !new RegExp(pattern).test(callee)) ||
      Object.entries(constraints).some(([key, expected]) => raw[key] !== expected))) return;
  for (const [length, source] of AES_TAGGED_FIELDS) if (out[length] !== undefined && out[source] === "not-applicable") return;
  if (["ECB", "CBC", "CTR"].includes(out.mode) &&
      (out.tagBytes !== undefined || out.aadSupplied !== undefined || (!["not-applicable", "unknown"].includes(out.authentication) || !["not-applicable", "unknown"].includes(out.tagFormat)))) return;
  if (["unknown", "unsupported"].includes(out.mode) && (out.tagBytes !== undefined || out.aadSupplied !== undefined ||
      out.authentication !== "unknown" || out.tagFormat !== "unknown")) return;
  return { ...out, reasons: [...out.reasons] };
}

const lead = "Bound AES source evidence does not establish execution, successful authentication, a vulnerability, or post-quantum protection.";
export function aesReviewReason(evidence: AesEvidence): string {
  const checks: Record<Member<typeof AES_REASONS>, string> = {
    "mode-review": "Confirm the intended security purpose and whether the surrounding construction provides integrity.",
    "literal-key": "Confirm whether the literal key is test-only; review provisioning and rotation if this is production code.",
    "input-handling": evidence.mode === "CBC"
      ? "Review the CBC IV source and unpredictability at encryption."
      : evidence.mode === "CTR" ? "Review per-key counter allocation and whether counter ranges overlap."
        : "Review per-key nonce handling and uniqueness when required by the selected mode.",
    "possible-reuse": evidence.mode === "CBC"
      ? "Distinct encryption sites may reuse a CBC IV with the same key; review the IV lifecycle."
      : evidence.mode === "CTR" ? "Distinct encryption sites may start with the same key and counter input; review counter ranges."
        : "Distinct encryption sites may reuse a GCM nonce with the same key; review nonce allocation.",
    "authentication-review": "Confirm how authentication evidence is delivered and checked before unauthenticated plaintext is trusted.",
  };
  const ordering = evidence.authenticationOrder === "before-check"
    ? "The source hands off a decryption result before a matching authentication attempt; inspect whether the consumer trusts it."
    : evidence.authenticationOrder === "after-check-attempt"
      ? "A matching authentication attempt precedes this observed handoff; successful runtime authentication is not established."
      : evidence.authenticationOrder === "buffered" ? "The result stays in local buffering in the modeled region." : "";
  return [lead, ordering, ...AES_REASONS.filter(code => evidence.reasons.includes(code)).map(code => checks[code])].filter(Boolean).join(" ");
}

/** Conservative, parser-independent privacy gate; not an AES detector. */
export function hasPotentialPythonAes(source: string): boolean {
  return /\b(?:AES(?:GCM)?|MODE_(?:ECB|CBC|CTR|GCM))\b|\bcryptography\.hazmat\.primitives\.ciphers\b|\b(?:Crypto|Cryptodome)\.Cipher\b/.test(source);
}

/** Disclose less when a source may contain AES, even if syntax fails. Not a detector. */
export function hasPotentialAesSource(source: string): boolean {
  return hasPotentialPythonAes(source) || /\b(?:aes-(?:128|192|256|gcm|ctr|cbc)|create(?:Cipher|Decipher)iv|webcrypto|subtle)\b/i.test(source);
}

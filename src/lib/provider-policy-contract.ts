/** Pure shared closed policy fact relation and generated schema fragments. */
import { naclSources, naclWarnings } from "./nacl-policy-types";
import { AES_MODES, AES_REASONS, AES_SOURCES, AES_AUTHENTICATION, AES_AUTHENTICATION_ORDERS } from "./aes-evidence";
import { saltSources } from "./password-parameters";

export const providerPolicyFamilies = ["python-jwt", "python-kdf", "node-kdf", "python-password",
  "python-aes", "node-aes", "python-nacl"] as const;
export type Family = typeof providerPolicyFamilies[number];
type Rule = { provider: string; operation: string; context: string; settings: Readonly<Record<string, readonly string[] | number>> };
type Dict = Record<string, unknown>;

const MAX_SAFE = Number.MAX_SAFE_INTEGER;
export const claims = ["exp", "nbf", "iat", "aud", "iss", "sub", "jti"] as const;
export const targets = ["audience", "issuer", "subject"] as const;
const statuses = ["omitted", "enabled", "disabled", "unknown"] as const;
const targetStatuses = ["omitted", "null", "supplied", "unknown"] as const;
const selection = ["omitted", "explicit", "unknown"] as const;
export const kdfNames = ["PBKDF2 API", "scrypt API", "HKDF API"] as const;
const jwtSettings = {
  "algorithm-selection": selection, "verify-signature": statuses, "strict-audience": statuses,
  ...Object.fromEntries(claims.map(name => ["verify-" + name, statuses])),
  "required-claims": selection, ...Object.fromEntries(targets.map(name => [name + "-argument", targetStatuses])),
};
// Keep common quantities separated across KDFs with different purposes and
// parameter roles even when they share one provider/operation.
const kdfShared = (name: string) => ({ [name+"-output-bytes"]:-MAX_SAFE, [name+"-salt-bytes"]:0,
  [name+"-salt-source"]:["literal", "not-literal", "unknown"] as const });
const passwordKdfSettings = {...kdfShared("pbkdf2"),...kdfShared("scrypt"),iterations:-MAX_SAFE,N:-MAX_SAFE,r:-MAX_SAFE,p:-MAX_SAFE};
const nodeAesProviders = ["node-crypto", "web-crypto"] as const;
export const pythonAesProviders = ["cryptography", "pycryptodome"] as const;
const aesRoles: Record<string, readonly (readonly [string, string])[]> = {
  cryptography: [
    ["configuration","aead-configuration"], ["configuration","symmetric-key-generation"],
    ["context","aead-configuration"], ["tag-verify","verification"], ["encrypt","encryption"],
    ["decrypt","decryption"], ["update","encryption"], ["update","decryption"], ["update","aead-configuration"],
    ["aad","aead-configuration"], ["finalize","aead-configuration"], ["parameter-read","aead-configuration"],
  ],
  pycryptodome: [
    ["configuration","aead-configuration"], ["encrypt","encryption"], ["decrypt","decryption"],
    ["tag-generate","aead-configuration"], ["tag-verify","verification"], ["aad","aead-configuration"],
    ["parameter-read","aead-configuration"],
  ],
  "node-crypto": [
    ["configuration","aead-configuration"], ["update","encryption"], ["update","decryption"],
    ["aad","aead-configuration"], ["tag-generate","aead-configuration"], ["tag-supply","aead-configuration"],
    ["finalize","aead-configuration"],
  ],
  "web-crypto": [
    ["encrypt","encryption"], ["decrypt","decryption"], ["key-import","aead-configuration"],
    ["key-generate","symmetric-key-generation"],
  ],
};
const aesSettings = { mode: AES_MODES, "key-source": AES_SOURCES.filter(v => v !== "not-applicable"), "iv-source": AES_SOURCES,
  "nonce-source": AES_SOURCES, "counter-source": AES_SOURCES, authentication: AES_AUTHENTICATION,
  "review-category": AES_REASONS } as const;
const aesRules = (providers: readonly string[]): Rule[] => providers.flatMap(provider =>
  aesRoles[provider].map(([context, operation]) => ({
    provider, operation, context,
    settings: (provider === "cryptography" || provider === "pycryptodome") && operation === "decryption"
      ? { ...aesSettings, "authentication-order": AES_AUTHENTICATION_ORDERS }
      : aesSettings,
  })));
const passwordSettings = { "salt-source": saltSources } as const;
const argonSettings = { ...passwordSettings, "time-cost": -MAX_SAFE, "memory-kib": -MAX_SAFE, "parallelism": -MAX_SAFE,
  "output-bytes": -MAX_SAFE, "salt-bytes": -MAX_SAFE, "variant": ["Argon2id", "Argon2i", "Argon2d", "unknown"] } as const;
const naclSettings = { "key-source": naclSources, "nonce-source": [...naclSources, "provider-managed", "embedded", "not-applicable"],
  "review-category": naclWarnings } as const;
const rules: Record<Family, Rule[]> = {
  "python-jwt": [
    {provider:"pyjwt", operation:"token-decoding", context:"explicit-arguments", settings:jwtSettings},
    {provider:"pyjwt", operation:"token-encoding", context:"explicit-arguments", settings:{"algorithm-selection":selection}},
  ],
  "python-kdf": ["hashlib","pycryptodome"].map(provider => ({provider, operation:"key-derivation", context:"password-based-derivation",
    settings:passwordKdfSettings})),
  "node-kdf": [
    {provider:"node-crypto", operation:"key-derivation", context:"password-based-derivation",
      settings:passwordKdfSettings},
    {provider:"node-crypto", operation:"key-derivation", context:"key-expansion", settings:kdfShared("hkdf")},
  ],
  "python-password": [
    ...([["salt-generation","salt-generation"], ["password-hashing","hashing"], ["password-verification","verification"]] as const)
      .map(([operation,context]) => ({provider:"bcrypt",operation,context,
        settings:context === "verification" ? passwordSettings : {...passwordSettings, rounds:-MAX_SAFE}})),
    ...([["password-hashing","hashing"], ["password-hashing","raw-derivation"],
      ["password-verification","verification"], ["rehash-check","rehash-policy"]] as const)
      .map(([operation,context]) => ({provider:"argon2",operation,context,
        settings:context === "verification" ? passwordSettings : argonSettings})),
  ],
  "python-aes": aesRules(pythonAesProviders),
  "node-aes": aesRules(nodeAesProviders),
  "python-nacl": [
    ...["box","sealed-box","secret-box"].flatMap(context => ["encryption","decryption"].map(operation =>
      ({provider:"pynacl",operation,context,settings:naclSettings}))),
    ...["signature-configuration","signing","key-generation"].map(operation =>
      ({provider:"pynacl",operation,context:"signing-key",settings:naclSettings})),
  ],
};
const fields = ["provider","operation","context","setting","value"] as const;
const record = (value: unknown): value is Dict => typeof value === "object" && value !== null &&
  Object.getPrototypeOf(value) === Object.prototype;
const oneOf = (values: readonly string[], value: unknown): value is string =>
  typeof value === "string" && values.includes(value);

/** Shared predicate for generated output validation. Only fixed own fields accepted. */
export function validProviderPolicyFact(family: string, fact: unknown): boolean {
  if (!oneOf(providerPolicyFamilies,family) || !record(fact) || Object.keys(fact).length !== fields.length ||
      !fields.every(field => Object.hasOwn(fact, field))) return false;
  return rules[family as Family].some(({provider,operation,context,settings}) => {
    if (fact.provider !== provider || fact.operation !== operation || fact.context !== context ||
        typeof fact.setting !== "string" || !Object.hasOwn(settings,fact.setting)) return false;
    const domain = settings[fact.setting];
    return typeof domain === "number" ? fact.value === "unknown" ||
      (typeof fact.value === "number" && Number.isSafeInteger(fact.value) && fact.value >= domain) :
      oneOf(domain,fact.value);
  });
}

/** Generated from the same relation as the runtime reader; count is outer. */
export const providerPolicyFactSchemas = Object.fromEntries(providerPolicyFamilies.map(family => [family,{
  type:"object", required:[...fields], additionalProperties:false,
  properties:{provider:{type:"string"},operation:{type:"string"},context:{type:"string"},setting:{type:"string"},
    value:{type:["integer","string"]}},
  anyOf:rules[family].flatMap(({provider,operation,context,settings}) => Object.entries(settings).map(([setting,domain]) => ({
    properties:{provider:{const:provider},operation:{const:operation},context:{const:context},setting:{const:setting},
      value:typeof domain === "number" ? {anyOf:[{const:"unknown"},{type:"integer",minimum:domain,maximum:MAX_SAFE}]} : {enum:[...domain]}},
  }))),
}])) as Record<Family,unknown>;

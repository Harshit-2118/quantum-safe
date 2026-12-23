/** Closed non-TLS policy distributions for validated inventory reports.
 * Never derives identity, protection, runtime state, or review actions. */
import { AES_API_RULE, DETECTION_RULES, type Finding } from "./crypto-rules";
import { projectPrivateFlow } from "./private-flow";

import { claims, targets, kdfNames, pythonAesProviders, providerPolicyFamilies, validProviderPolicyFact, type Family } from "./provider-policy-contract";
export { providerPolicyFamilies, validProviderPolicyFact, providerPolicyFactSchemas } from "./provider-policy-contract";
type Coverage = "complete" | "partial" | "unavailable";
type PolicyFact = { provider: string; operation: string; context: string; setting: string; value: string | number };
type PolicyProjection = { family: Family; coverage: Coverage; facts: (PolicyFact & { count: number })[] };
type PolicySite = { family: Family; fact: PolicyFact };
type Flow = NonNullable<Finding["dataFlow"]>;
type Dict = Record<string, unknown>;
const MAX_LOCATIONS = 100_000, MAX_UNIQUE_FACTS = 50_000;
const record = (value: unknown): value is Dict => typeof value === "object" && value !== null &&
  Object.getPrototypeOf(value) === Object.prototype;
const oneOf = (values: readonly string[], value: unknown): value is string =>
  typeof value === "string" && values.includes(value);
const flowRules = new Map([...DETECTION_RULES,AES_API_RULE].map(rule => [rule.name,rule]));
const invalid = (): never => { throw new Error("invalid closed provider evidence"); };


function siteFacts(bucket: string, row: Dict): PolicySite[] {
  if (!Object.hasOwn(row,"dataFlow")) return [];
  const raw = row.dataFlow;
  if (!record(raw)) return invalid();
  // Ignore unrelated inventory families, but do not silently accept
  // contradictory ancillary evidence on a supported row.
  const carriers = ["jwt","kdf","password","aes","nacl"].filter(key => Object.hasOwn(raw,key));
  if (!carriers.length) return [];
  if (carriers.length !== 1) return invalid();
  const rule = flowRules.get(bucket);
  if (!rule) return invalid();
  const flow = projectPrivateFlow({rule,dataFlow:raw} as unknown as Finding);
  if (!flow?.operation) return invalid();
  const {operation,resolvedCallee} = flow;
  const facts: PolicySite[] = [];
  const emit = (family: Family, provider: string, context: string, settings: readonly (readonly [string, unknown])[]) => {
    for (const [setting,value] of settings) {
      const fact = {provider,operation,context,setting,value};
      if (!validProviderPolicyFact(family,fact)) return invalid();
      facts.push({family,fact:fact as PolicyFact});
    }
  };

  if (carriers[0] === "jwt" && flow.jwt) {
    const jwt = flow.jwt;
    const entries: [string,unknown][] = [["algorithm-selection",jwt.algorithmSelection]];
    if (operation === "token-decoding" && jwt.claimChecks && jwt.claimArguments) {
      entries.push(["verify-signature",jwt.verifySignature],["strict-audience",jwt.strictAudience],
        ["required-claims",jwt.requiredClaimsStatus]);
      for (const claim of claims) entries.push(["verify-"+claim,jwt.claimChecks[claim]]);
      for (const target of targets) entries.push([target+"-argument",jwt.claimArguments[target]]);
    } else if (operation === "token-encoding" && record(raw.jwt) &&
        ["verifySignature","claimChecks","claimArguments","requiredClaimsStatus","requiredClaims","strictAudience"]
          .some(name => Object.hasOwn(raw.jwt as Dict,name))) return invalid();
    emit("python-jwt","pyjwt","explicit-arguments",entries);
  } else if (carriers[0] === "kdf" && flow.kdf && oneOf(kdfNames,bucket)) {
    const {kdf} = flow, param = kdf.parameters, visible = raw.kdf;
    // Require the projected KDF object and exact scope; lexical syntax-only
    // values, arbitrary warning messages, and caller-input values are not facts.
    if (!record(visible) || visible.purpose !== kdf.purpose || visible.analysisVersion !== kdf.analysisVersion ||
        visible.parameterEvidence !== kdf.parameterEvidence || visible.passwordStorage !== "unknown") return invalid();
    const unknown = visible.unknownParameters;
    if (!Array.isArray(unknown) || unknown.length !== kdf.unknownParameters.length ||
        new Set(unknown).size !== kdf.unknownParameters.length ||
        !kdf.unknownParameters.every(name => unknown.includes(name))) return invalid();
    if ((bucket !== "scrypt API" && ["N","r","p"].some(key => Object.hasOwn(param,key))) ||
        (bucket !== "PBKDF2 API" && param.iterations !== undefined)) return invalid();
    const name = bucket === "PBKDF2 API" ? "pbkdf2" : bucket === "scrypt API" ? "scrypt" : "hkdf";
    const entries: [string,unknown][] = [
      [name+"-output-bytes",param.outputBytes ?? "unknown"],[name+"-salt-bytes",param.saltBytes ?? "unknown"],
      [name+"-salt-source",param.saltLiteral === true ? "literal" : param.saltLiteral === false ? "not-literal" : "unknown"],
    ];
    if (bucket === "PBKDF2 API") entries.push(["iterations",param.iterations ?? "unknown"]);
    if (bucket === "scrypt API") for (const field of ["N","r","p"] as const) entries.push([field,param[field] ?? "unknown"]);
    const ns = resolvedCallee.startsWith("node:crypto.") ? "node-crypto" : resolvedCallee.startsWith("hashlib.")
      ? "hashlib" : /^(?:Crypto|Cryptodome)\.Protocol\.KDF\./.test(resolvedCallee) ? "pycryptodome" : null;
    if (!ns) return invalid();
    emit(ns === "node-crypto" ? "node-kdf" : "python-kdf",ns,kdf.purpose,entries);
  } else if (carriers[0] === "password" && flow.password && (bucket === "Argon2 API" || bucket === "bcrypt API")) {
    const {password} = flow, param = password.parameters, isBcrypt = bucket === "bcrypt API";
    if (!record(raw.password) || raw.password.purpose !== password.purpose || raw.password.passwordStorage !== "unknown")
      return invalid();
    const entries: [string,unknown][] = [["salt-source",param.saltSource]];
    if (password.purpose !== "verification") {
      if (isBcrypt) entries.push(["rounds",param.rounds ?? "unknown"]);
      else {
        entries.push(["time-cost",param.timeCost ?? "unknown"],["memory-kib",param.memoryKiB ?? "unknown"],
          ["parallelism",param.parallelism ?? "unknown"],["output-bytes",param.outputBytes ?? "unknown"],
          ["salt-bytes",param.saltBytes ?? "unknown"]);
        entries.push(["variant",param.variant ?? "unknown"]);
      }
    }
    emit("python-password",isBcrypt ? "bcrypt" : "argon2",password.purpose,entries);
  } else if (carriers[0] === "aes" && flow.aes) {
    const {aes} = flow;
    const entries: [string,unknown][] = [
      ["mode",aes.mode],["key-source",aes.keySource],["iv-source",aes.ivSource],["nonce-source",aes.nonceSource],
      ["counter-source",aes.counterSource],["authentication",aes.authentication],
    ];
    if (aes.authenticationOrder !== undefined) entries.push(["authentication-order",aes.authenticationOrder]);
    for (const category of aes.reasons) entries.push(["review-category",category]);
    emit(oneOf(pythonAesProviders,aes.provider) ? "python-aes" : "node-aes",aes.provider,aes.role,entries);
  } else if (carriers[0] === "nacl" && flow.nacl) {
    const {nacl} = flow;
    const context = resolvedCallee.startsWith("nacl.public.Box.") ? "box" :
      resolvedCallee.startsWith("nacl.public.SealedBox.") ? "sealed-box" :
      resolvedCallee.startsWith("nacl.secret.SecretBox.") ? "secret-box" :
      resolvedCallee.startsWith("nacl.signing.SigningKey") ? "signing-key" : null;
    if (!context) return invalid();
    emit("python-nacl","pynacl",context,[["key-source",nacl.keySource],["nonce-source",nacl.nonceSource],
      ...nacl.warnings.map(warning => ["review-category",warning] as const)]);
  } else return invalid();
  return facts;
}

export function projectProviderSite(bucketAlgorithm: string, row: unknown): PolicySite[] {
  return record(row) ? siteFacts(bucketAlgorithm,row) : invalid();
}

const sourceLanguage = (path: string) => /\.py$/i.test(path) ? "python" :
  /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(path) ? "node" : undefined;

/** Per-report counts; opaque path labels are used only for local proof. */
export function projectProviderPolicy(report: unknown): PolicyProjection[] {
  if (!record(report) || report.schemaVersion !== "1.13" || !record(report.summary) ||
      !record(report.syntaxAnalysis) || !Array.isArray(report.inventory) || report.inventory.length > 4096 ||
      !Array.isArray(report.syntaxAnalysis.files) || report.syntaxAnalysis.files.length > MAX_LOCATIONS)
    return invalid();
  const syntax = report.syntaxAnalysis, files = new Map<string, Dict>(), supported = new Set<string>();
  const observedLanguage = new Map<string,string>();
  for (const file of syntax.files as unknown[]) {
    if (!record(file) || typeof file.path !== "string" || files.has(file.path)) return invalid();
    files.set(file.path,file);
    // Source-bound extension provides language proof only with actual flow
    // enabled and returned. Opaque filenames deliberately lose this proof.
    if (file.status === "parsed" && record(file.flow)) {
      const language = sourceLanguage(file.path);
      if (language === "python" && typeof syntax.pythonAnalyzerVersion === "string") supported.add(language);
      if (language === "node" && typeof syntax.analyzerVersion === "string") supported.add(language);
    }
  }
  let count = 0, unique = 0;
  const buckets = new Set<string>();
  const totals = new Map<Family,Map<string,PolicyFact & {count:number}>>();
  for (const family of providerPolicyFamilies) totals.set(family,new Map());
  for (const bucket of report.inventory) {
    if (!record(bucket) || typeof bucket.algorithm !== "string" || buckets.has(bucket.algorithm) ||
        !Array.isArray(bucket.locations) || (count += bucket.locations.length) > MAX_LOCATIONS) return invalid();
    buckets.add(bucket.algorithm);
    for (const row of bucket.locations) {
      if (!record(row)) return invalid();
      for (const {family,fact} of siteFacts(bucket.algorithm,row)) {
        const language = family.startsWith("python-") ? "python" : "node";
        const file = typeof row.path === "string" ? files.get(row.path) : undefined;
        if (typeof row.path === "string") {
          const ext = sourceLanguage(row.path), prior = observedLanguage.get(row.path);
          if ((ext && ext !== language) || (prior && prior !== language) ||
              (file && file.status !== "parsed")) return invalid();
          observedLanguage.set(row.path,language);
        }
        if (file?.status === "parsed" && record(file.flow) &&
            (language === "python" ? typeof syntax.pythonAnalyzerVersion === "string" : typeof syntax.analyzerVersion === "string"))
          supported.add(language);
        const target = totals.get(family)!;
        const key = JSON.stringify([fact.provider,fact.operation,fact.context,fact.setting,fact.value]);
        const found = target.get(key);
        if (found) found.count++;
        else {
          if (++unique > MAX_UNIQUE_FACTS) return invalid();
          target.set(key,{...fact,count:1});
        }
      }
    }
  }
  // Overall coverage can reflect unavailable syntax or opaque exclusions
  // that cannot honestly be attributed to a narrower unaffected family.
  const limited = report.summary.incomplete !== false || [...files.values()].some(file => {
    if (file.status !== "parsed" && file.status !== "unsupported-language") return true;
    const flow = file.flow;
    return record(flow) && (flow.limitReached === true || (record(flow.project) && flow.project.incomplete === true));
  });
  return providerPolicyFamilies.map(family => {
    const target = totals.get(family)!;
    const language = family.startsWith("python-") ? "python" : "node";
    return { family, coverage: supported.has(language) ? limited ? "partial" : "complete" : target.size ? "partial" : "unavailable",
      facts:[...target].sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0).map(([,fact]) => fact) };
  });
}

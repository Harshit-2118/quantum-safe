import type { QuantumScoreReport } from "./quantum-score";
import type {PasswordAnalysis} from "./password-parameters";
import type {KdfAnalysis} from "./kdf-parameters";
import type { AesEvidence } from "./aes-evidence";
import type { CryptoOperation } from "./crypto-api";

export interface DetectionRule {
  name: string;
  pattern: string;
  category: 'Asymmetric' | 'Hash' | 'Symmetric' | 'Protocol' | 'Key Exchange';
  severity: 'Critical' | 'High' | 'Medium';
  recommendation: string;
  explanation: string;
  fixedExample: string;
  realWorldAttack: string;
  migrationDeadline: string;
  commonLocation: string;
  communityConsensus: string;
  businessRisk: string;
  detectionConfidence: string;
  /** When true, the pattern matches case-sensitively (for acronyms that
   *  collide with common English words: IDEA, SEED, ARIA, Tiger). */
  caseSensitive?: boolean;
  sourceReferences?: string[];
  contentProvenance?: { version: string; license: string; method: string };
}

import { naclSources, naclWarnings } from "./nacl-policy-types";
export { naclSources, naclWarnings } from "./nacl-policy-types";
type NaclAnalysis = {
  keySource: typeof naclSources[number];
  nonceSource: typeof naclSources[number] | "provider-managed" | "embedded" | "not-applicable";
  warnings: (typeof naclWarnings[number])[];
};

type JwtSetting = "enabled" | "disabled" | "unknown" | "omitted";
type JwtSelection = "explicit" | "unknown" | "omitted";
export type JwtAnalysis = {
  algorithmSelection: JwtSelection; algorithms: string[]; warnings: string[];
  verifySignature?: JwtSetting; strictAudience?: JwtSetting;
  claimChecks?: Record<"exp"|"nbf"|"iat"|"aud"|"iss"|"sub"|"jti", JwtSetting>;
  requiredClaims?: string[]; requiredClaimsStatus?: JwtSelection;
  claimArguments?: Record<"issuer"|"audience"|"subject", "supplied"|"null"|"unknown"|"omitted">;
};

export interface Finding {
  column?: number;
  sourceContext?: { kind: string; analyzerVersion: string; parserVersion: string };
  dataFlow?: { resolvedCallee: string; algorithm: string; evidence: { path?: string; line: number; column?: number; kind: string }[];
    aes?:AesEvidence;nacl?:NaclAnalysis;password?:PasswordAnalysis;jwt?:JwtAnalysis;kdf?:KdfAnalysis;operation?:CryptoOperation;algorithmStatus?:"known-family"|"unresolved-key-type";
    keySizeStatus?:"unverified"|"literal-configuration";keySizeBits?:number;
    projectHash?: string;
    callChains?: { path?: string; functionPath?: string; line: number; functionLine: number }[][];
    conditional: boolean; method: string };
  assessment?: "inventory-only" | "needs-review";
  assessmentReason?: string;
  id: string;
  file: string;
  line: number;
  matchedText: string;
  rule: DetectionRule;
  explanation: string;
}

export interface ScanResult {
  findings: Finding[];
  summary: {
    totalFilesScanned: number;
    totalFindings: number;
    critical: number;
    high: number;
    medium: number;
    uniqueAlgorithms: string[];
  };
  /** Multi-factor quantum readiness assessment (score v2). */
  readiness: QuantumScoreReport;
}

import identifiers from "./rule-identifiers.json";
import { authoredPattern, authoredAdvice } from "./rule-content";

// Algorithm and API identifiers are retained as factual compatibility labels.
// Patterns and guidance are independently authored in rule-content.ts.
export const DETECTION_RULES: DetectionRule[] = identifiers.map(([name, category, severity]) => ({
  name, category: category as DetectionRule["category"], severity: severity as DetectionRule["severity"],
  ...authoredPattern(name), ...authoredAdvice(name, category),
}));

export const AES_API_RULE: DetectionRule = {
  name: "AES API", category: "Symmetric", severity: "Medium",
  ...authoredPattern("AES-GCM"), ...authoredAdvice("AES-GCM", "Symmetric"),
  explanation: "Bound AES source inventory; mode, purpose and runtime use require review.",
  recommendation: "Review this AES observation in context. Confirm key provenance, initialization input handling and whether authentication is needed and checked; no PQ replacement is inferred.",
  sourceReferences: ["https://cryptography.io/en/stable/hazmat/primitives/symmetric-encryption/",
    "https://cryptography.io/en/stable/hazmat/primitives/aead/", "https://pycryptodome.readthedocs.io/en/latest/src/cipher/aes.html",
    "https://nodejs.org/api/crypto.html", "https://nodejs.org/api/webcrypto.html", "https://www.w3.org/TR/WebCryptoAPI/"],
};

/** Bound-only SHA-384 inventory. Intentionally excluded from DETECTION_RULES:
 * no lexical rule activation, no legacy ruleSetVersion or readiness change. */
export const SHA384_API_RULE:DetectionRule={
  name:"SHA-384",category:"Hash",severity:"Medium",pattern:"(?!)",caseSensitive:true,
  ...authoredAdvice("SHA-384","Hash"),
  explanation:"A supported source binding selects the SHA-384 digest API; execution, purpose and runtime protection are unverified.",
  recommendation:"Inventory the digest call and confirm its purpose and consumers before proposing any change.",
  fixedExample:"Record the bound digest call and consuming format; no replacement is prescribed.",
  realWorldAttack:"A static digest selector does not establish a vulnerability or incident.",
  migrationDeadline:"Determine applicable policy and deployment requirements; this observation prescribes no deadline.",
  commonLocation:"Bound Node crypto or WebCrypto digest APIs.",
  communityConsensus:"Review the documented algorithm and its use in context.",
  businessRisk:"Depends on purpose, data and runtime use; no deployment claim follows from this source observation.",
  detectionConfidence:"Bound static digest evidence; purpose and execution remain unverified.",
  sourceReferences:["https://csrc.nist.gov/pubs/fips/180-4/upd1/final","https://nodejs.org/api/crypto.html","https://nodejs.org/api/webcrypto.html"],
  contentProvenance:{version:"authored-2026-12-23",license:"MIT",method:"Typed-only source-bound digest inventory; excluded from lexical catalog."},
};


// Bound-only HMAC-SHA256 inventory. No lexical catalog or score credit.
export const HMAC_SHA256_API_RULE:DetectionRule={
  ...SHA384_API_RULE,
  name:"HMAC-SHA256",
  explanation:"A supported source binding selects HMAC with SHA-256. A construction or one-shot computation provides no evidence that a MAC was consumed, verified or deployed.",
  recommendation:"Inventory the MAC construction and confirm its key origin, message consumers and authentication purpose. No replacement is prescribed.",
  fixedExample:"Record the bound MAC construction and consuming protocol; no replacement is prescribed.",
  commonLocation:"Bound Python HMAC, Node createHmac or WebCrypto HMAC with an explicit supported SHA-256 selector and source evidence.",
  detectionConfidence:"Bound static message-authentication configuration; purpose and execution remain unverified.",
  sourceReferences:["https://docs.python.org/3/library/hmac.html","https://nodejs.org/api/crypto.html","https://nodejs.org/api/webcrypto.html"],
  contentProvenance:{version:"authored-2026-12-23",license:"MIT",method:"Typed-only source-bound MAC inventory; excluded from lexical catalog."},
};

export const HMAC_SHA384_API_RULE:DetectionRule={
  ...HMAC_SHA256_API_RULE,
  name:"HMAC-SHA384",
  explanation:"A bound Node createHmac call selects SHA-384. Key strength, message use and verification remain unverified.",
  commonLocation:"Node createHmac with a static SHA-384 selector.",
};
export const HMAC_SHA512_API_RULE:DetectionRule={
  ...HMAC_SHA256_API_RULE,
  name:"HMAC-SHA512",
  explanation:"A supported source binding selects HMAC with SHA-512. A construction or one-shot computation provides no evidence that a MAC was consumed, verified or deployed.",
  commonLocation:"Bound Python HMAC, Node createHmac or WebCrypto HMAC with an explicit supported SHA-512 selector and source evidence.",
};

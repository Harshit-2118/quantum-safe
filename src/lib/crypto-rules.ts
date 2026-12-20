import type { QuantumScoreReport } from "./quantum-score";
import type {PasswordAnalysis} from "./password-parameters";
import type {KdfAnalysis} from "./kdf-parameters";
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

export const naclSources = ["unknown","literal","random","non-crypto-random","deterministic","generated","public-key"] as const;
export const naclWarnings = ["hardcoded-key","review-key-generator","predictable-nonce-source","possible-nonce-reuse"] as const;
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
  dataFlow?: { resolvedCallee: string; algorithm: string; evidence: { path?: string; line: number; kind: string }[];
    nacl?:NaclAnalysis;password?:PasswordAnalysis;jwt?:JwtAnalysis;kdf?:KdfAnalysis;operation?:CryptoOperation;algorithmStatus?:"known-family"|"unresolved-key-type";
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

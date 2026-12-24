/** Opt-in typed source-only policy evidence. Shape validation is mandatory. */
export type PolicyScope = "local" | "restricted";
export type PolicyAdvice = {
 operationId: string | null; family: string; provider: string; operation: string;
 sourceEvidence: string; purpose: string; purposeBasis: "user-declared" | "unknown";
 selection: string; owner: string; constraints: string[]; uncertainty: string;
 decision: "unsupported" | "inventory-only" | "review-required"; reason: string;
 priority: string; approvalRequired: true; stale: boolean;
 beforeEvidence: "inventory-bound"; afterEvidence: "not-collected"; completion: "unverified";
 validation: string[]; rollback: string[];
};
export type PolicyData = {
 serviceId: string | null; category: string; classificationBasis: "user-declared" | "unknown";
 exposure: string; retentionDeclarations: string[]; declaredPeriodsDays: number[];
 declaredHorizonsDays: number[]; effectiveRetentionDays: null; state: "conflicting" | "unknown" | "declared";
 reasons: string[]; priority: string; deploymentEvidence: "not-collected";
};
export type DependencyEvidence = {
 scopeOrdinal: number | null; ecosystem: string; name: string; role: string;
 version: string | null; state: string; conditional: boolean; reason: string; runtimeUse: "not-verified";
 environmentOrdinal?: number; provider?: string; order?: number;
};
export type AdvancedPolicyEvidence = {
 version: 1; kind: "quantumsafe-policy-evidence"; disclosure: PolicyScope;
 inventoryDigest: string | null; coverage: "complete" | "partial";
 advice: PolicyAdvice[]; dataDeclarations: PolicyData[]; dependencies: DependencyEvidence[];
 deliveryEvidence: "source-only"; humanReview: "pending"; deploymentEvidence: "not-collected"; score: null;
};
export function readAdvancedPolicy(value: unknown, validate: (value: unknown) => boolean): AdvancedPolicyEvidence {
 if (!validate(value)) throw Error("invalid advanced policy evidence");
 const x = value as AdvancedPolicyEvidence;
 if (x.deploymentEvidence !== "not-collected" || x.humanReview !== "pending" || x.score !== null) throw Error("unsupported deployment or review claim");
 if (x.disclosure === "restricted") {
  if (x.inventoryDigest !== null || x.advice.some(r=>r.operationId!==null) || x.dataDeclarations.some(r=>r.serviceId!==null) || x.dependencies.some(r=>r.scopeOrdinal!==null || r.environmentOrdinal!==undefined)) throw Error("restricted policy identity disclosure");
 } else {
  if (!x.inventoryDigest || new Set(x.advice.map(r=>r.operationId)).size!==x.advice.length) throw Error("local policy identity");
 }
 if (x.advice.some(r=>!r.approvalRequired || r.completion!=="unverified" || r.afterEvidence!=="not-collected") || x.dataDeclarations.some(r=>r.effectiveRetentionDays!==null) || x.dependencies.some(r=>r.runtimeUse!=="not-verified")) throw Error("unsupported runtime statement");
 return x;
}

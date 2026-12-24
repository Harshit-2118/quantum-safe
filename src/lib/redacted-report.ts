import { restrictTlsSource, type TlsSourceReport } from "./source-tls-report";
import { AES_API_RULE, SHA384_API_RULE, HMAC_SHA256_API_RULE, HMAC_SHA512_API_RULE, DETECTION_RULES } from "./crypto-rules";
import type { MigrationAction } from "./migration-actions";
import { assertContract } from "./report-contracts";
import { toolVersion, type EvidenceScope, type RecordStatus, type Review } from "./cli-evidence";
import { isVerifiedHybridProbe } from "./tls-inventory";

type Input = {
  sourceTls?:TlsSourceReport;
  summary: { totalFilesScanned: number; totalFindings: number; reviewRequired: number; staleReviews: number; inventoryOnly: number; bytesScanned: number; incomplete: boolean };
  inventory: { algorithm: string; occurrences: number; files: string[]; reviewRequired: boolean;
    locations: { id: string; evidenceHash?: string; evidenceScope?: EvidenceScope; assessment?: string;
      dataFlow?: { aes?: unknown }; review: { status: string; decisionApplied?: boolean; record?: Review | null } }[] }[];
  migrationActions: MigrationAction[];
  tlsProbes: { baseline: { outcome: string }; hybrid: { outcome: string; certificateValidation: string; evidenceVersion?: string; verifiedHybridKeyExchange?: boolean } }[];
};

// Construct an allowlist projection. Never serialize then scrub a full report.
export function redactReport(report: Input) {
  let ordinal = 0;
  const s = report.summary;
  let reviewRequired = 0, staleReviews = 0, metadataMatchedReviews = 0, scopeUnknownReviews = 0;
  const inventory = report.inventory.map(item => {
    const typedRule=item.algorithm===SHA384_API_RULE.name?SHA384_API_RULE:item.algorithm===HMAC_SHA256_API_RULE.name?HMAC_SHA256_API_RULE:item.algorithm===HMAC_SHA512_API_RULE.name?HMAC_SHA512_API_RULE:undefined;
    // Typed-only inventory labels are not lexical catalog
    // match. Protected source reports may omit flow details; require at least
    // one location and inventory-only assessment before projecting it.
    if(typedRule&&(!Array.isArray(item.locations)||!item.locations.length||
       !item.locations.every(location=>location.assessment==="inventory-only")))
      throw new Error("Cannot redact non-inventory typed digest evidence.");
    const rule = item.algorithm === AES_API_RULE.name ? AES_API_RULE :
      typedRule ?? DETECTION_RULES.find(rule => rule.name === item.algorithm);
    if (!rule) throw new Error("Cannot redact an unknown algorithm label.");
    const findings = item.locations.map(location => {
      const action = report.migrationActions.find(action => action.subject.findingId === location.id);
      if (!action) throw new Error("Cannot redact a finding without its action.");
      const declaredScope = location.evidenceScope;
      const explicitlyScoped = (declaredScope === "metadata-only" || declaredScope === "source-bound") &&
        action.evidenceScope === declaredScope && typeof location.review.decisionApplied === "boolean" &&
        typeof action.recordApplied === "boolean" && (!location.dataFlow?.aes || declaredScope === "metadata-only");
      const evidenceScope: EvidenceScope | "unknown" = explicitlyScoped ? declaredScope : "unknown";
      // A hash match never grants trust in an unscoped or inconsistent archive.
      const statusFor = (status: string, record: {evidenceScope?: EvidenceScope; evidenceHash: string} | null | undefined): RecordStatus => {
        if (status === "unreviewed" || status === "stale" || status === "scope-unknown") return status;
        if (!record || !location.evidenceHash || record.evidenceHash !== location.evidenceHash ||
          action.evidenceHash !== location.evidenceHash || (record.evidenceScope && record.evidenceScope !== evidenceScope)) return "scope-unknown";
        if (evidenceScope === "metadata-only" && status === "metadata-match" && record.evidenceScope === evidenceScope) return "metadata-match";
        return evidenceScope === "source-bound" && status === "current" ? "current" : "scope-unknown";
      };
      const reviewStatus = statusFor(location.review.status, location.review.record);
      const actionRecordStatus = statusFor(action.recordStatus, action.operatorRecord);
      const decisionApplied = reviewStatus === "current" && location.review.decisionApplied === true &&
        !!location.review.record && location.review.record.decision !== "unreviewed";
      const recordApplied = actionRecordStatus === "current" && action.recordApplied === true &&
        action.operatorRecord?.requestedState === action.state;
      const observation = location.assessment === "inventory-only" ||
        (decisionApplied && location.review.record?.decision === "dismissed");
      const actionState = recordApplied ? action.state : observation ? "inventory-observation" : "review-required";
      const evidenceStatus = recordApplied || decisionApplied ? "reviewer-confirmed" :
        action.evidenceStatus === "inferred" ? "inferred" : "observed";
      const planReadiness = actionState === "inventory-observation" ? "not-required" :
        recordApplied && action.operatorRecord?.plan ? "operator-supplied" : "needs-operator-input";
      reviewRequired += Number(actionState !== "inventory-observation");
      staleReviews += Number(reviewStatus === "stale");
      metadataMatchedReviews += Number(reviewStatus === "metadata-match");
      scopeUnknownReviews += Number(reviewStatus === "scope-unknown");
      return { ordinal: ++ordinal, assessment: location.assessment, evidenceScope, reviewStatus, decisionApplied,
        actionState, actionRecordStatus, recordApplied, evidenceStatus, planReadiness };
    });
    return { algorithm: rule.name, category: rule.category, severity: rule.severity,
      occurrences: item.occurrences, filesCount: item.files.length,
      reviewRequired: findings.some(finding => finding.actionState !== "inventory-observation"), findings };
  });
  const result = {
    schemaVersion: "1.0", format: "quantumsafe-redacted", sourceSchemaVersion: "1.13", toolVersion,
    disclosure: { profile: "restricted",
      removed: ["Paths, source, hashes, Git and project identities", "Origins, addresses, ports, timestamps and raw probe output",
        "Actors, reasons, plans, commands, runtime and dependency values"],
      retained: ["Bundled algorithm labels, severity and counts", "Assessment, evidence scope, review authority and action enums", "Aggregate coverage and TLS outcomes"],
      correlation: "Ordinals are local to this export. Counts and algorithms can still identify a project; this is data minimization, not guaranteed anonymity." },
    summary: { totalFilesScanned: s.totalFilesScanned, totalFindings: s.totalFindings, reviewRequired,
      staleReviews, metadataMatchedReviews, scopeUnknownReviews, inventoryOnly: s.inventoryOnly,
      bytesScanned: s.bytesScanned, incomplete: s.incomplete },
    inventory,
    ...(report.sourceTls ? {sourceTls:restrictTlsSource(report.sourceTls)} : {}),
    tlsConnections: report.tlsProbes.map((probe, index) => {
      const current = probe.hybrid.evidenceVersion === "2.0";
      const verified = current && isVerifiedHybridProbe(probe);
      return {
        ordinal: index + 1, baselineOutcome: probe.baseline.outcome, hybridOutcome: probe.hybrid.outcome,
        evidenceVersion: current ? "2.0" : "legacy-ambiguous",
        certificateValidation: current && (!probe.hybrid.verifiedHybridKeyExchange || verified)
          ? probe.hybrid.certificateValidation : "unknown",
        verifiedHybridKeyExchange: verified,
      };
    }),
  };
  assertContract("redacted", result);
  return result;
}

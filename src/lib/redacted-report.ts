import { DETECTION_RULES } from "./crypto-rules";
import type { MigrationAction } from "./migration-actions";
import { assertContract } from "./report-contracts";
import { toolVersion } from "./cli-evidence";

type Input = {
  summary: { totalFilesScanned: number; totalFindings: number; reviewRequired: number; staleReviews: number; inventoryOnly: number; bytesScanned: number; incomplete: boolean };
  inventory: { algorithm: string; occurrences: number; files: string[]; reviewRequired: boolean;
    locations: { id: string; assessment?: string; review: { status: string } }[] }[];
  migrationActions: MigrationAction[];
  tlsProbes: { baseline: { outcome: string }; hybrid: { outcome: string; certificateValidation: string; verifiedHybridKeyExchange: boolean } }[];
};

// Construct an allowlist projection. Never serialize then scrub a full report.
export function redactReport(report: Input) {
  let ordinal = 0;
  const s = report.summary;
  const result = {
    schemaVersion: "1.0", format: "quantumsafe-redacted", sourceSchemaVersion: "1.13", toolVersion,
    disclosure: { profile: "restricted",
      removed: ["Paths, source, hashes, Git and project identities", "Origins, addresses, ports, timestamps and raw probe output",
        "Actors, reasons, plans, commands, runtime and dependency values"],
      retained: ["Bundled algorithm labels, severity and counts", "Assessment, review and action enums", "Aggregate coverage and TLS outcomes"],
      correlation: "Ordinals are local to this export. Counts and algorithms can still identify a project; this is data minimization, not guaranteed anonymity." },
    summary: { totalFilesScanned: s.totalFilesScanned, totalFindings: s.totalFindings, reviewRequired: s.reviewRequired,
      staleReviews: s.staleReviews, inventoryOnly: s.inventoryOnly, bytesScanned: s.bytesScanned, incomplete: s.incomplete },
    inventory: report.inventory.map(item => {
      const rule = DETECTION_RULES.find(rule => rule.name === item.algorithm);
      if (!rule) throw new Error("Cannot redact an unknown algorithm label.");
      return { algorithm: rule.name, category: rule.category, severity: rule.severity,
        occurrences: item.occurrences, filesCount: item.files.length, reviewRequired: item.reviewRequired,
        findings: item.locations.map(location => {
          const action = report.migrationActions.find(action => action.subject.findingId === location.id);
          if (!action) throw new Error("Cannot redact a finding without its action.");
          return { ordinal: ++ordinal, assessment: location.assessment, reviewStatus: location.review.status,
            actionState: action.state, evidenceStatus: action.evidenceStatus, planReadiness: action.planReadiness };
        }) };
    }),
    tlsConnections: report.tlsProbes.map((probe, index) => ({ ordinal: index + 1, baselineOutcome: probe.baseline.outcome,
      hybridOutcome: probe.hybrid.outcome, certificateValidation: probe.hybrid.certificateValidation,
      verifiedHybridKeyExchange: probe.hybrid.verifiedHybridKeyExchange })),
  };
  assertContract("redacted", result);
  return result;
}

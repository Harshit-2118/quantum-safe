import { readTlsSourceReport, readTlsSourceRestricted } from "./source-tls-report";
import sourceTls from "../../schemas/source-tls-1.0.schema.json";
import Ajv from "ajv";
import { createHash } from "node:crypto";
import type { EvidenceScope, RecordStatus, Review } from "./cli-evidence";
import type { ActionRecord } from "./migration-actions";
import { isVerifiedHybridProbe } from "./tls-inventory";
import inventory from "../../schemas/inventory-1.13.schema.json";
import actions from "../../schemas/actions-1.0.schema.json";
import reviews from "../../schemas/reviews-1.0.schema.json";
import redacted from "../../schemas/redacted-1.0.schema.json";
import snapshot from "../../schemas/python-snapshot-1.0.schema.json";
import staging from "../../schemas/staging-1.0.schema.json";

const ajv = new Ajv({ allErrors: true, jsonPointers: true, coerceTypes: false, useDefaults: false, removeAdditional: false });
const validators = { inventory: ajv.compile(inventory), actions: ajv.compile(actions), reviews: ajv.compile(reviews), redacted: ajv.compile(redacted), snapshot: ajv.compile(snapshot), staging: ajv.compile(staging), "source-tls":ajv.compile(sourceTls) };
export type ContractName = keyof typeof validators;
type IntegrityReport = {
  summary: { totalFindings: number; metadataMatchedReviews?: number; scopeUnknownReviews?: number };
  inventory: { occurrences: number; locations: {
    id: string; evidenceHash: string; evidenceScope?: EvidenceScope; assessment: string; dataFlow?: { aes?: unknown };
    review: { status: RecordStatus; record: Review | null; decisionApplied?: boolean };
  }[] }[];
  migrationActions: { id: string; evidenceHash: string; evidenceScope?: EvidenceScope; state: string; verification: { observedAt: string | null };
    evidenceStatus: string; recordStatus: RecordStatus; operatorRecord: ActionRecord | null; recordApplied?: boolean;
    subject: { kind: string; findingId: string | null; origin: string | null } }[];
  tlsProbes: ReportProbe[];
};
type HandshakeClaim = { evidenceVersion?: string; verifiedHybridKeyExchange: boolean };
type ReportProbe = { target: { origin: string }; observedAt: string; baseline: HandshakeClaim; hybrid: HandshakeClaim };
const currentHandshake = (value: HandshakeClaim) => value.evidenceVersion === "2.0";

function coherentProbe(probe: ReportProbe) {
  // A single s_client pair is either current evidence or a legacy archive.
  return currentHandshake(probe.baseline) === currentHandshake(probe.hybrid) &&
    (!currentHandshake(probe.hybrid) ||
      ((!probe.hybrid.verifiedHybridKeyExchange || isVerifiedHybridProbe(probe)) &&
        (!probe.baseline.verifiedHybridKeyExchange || isVerifiedHybridProbe({ ...probe, hybrid: probe.baseline }))));
}

/** Call after schema validation. Archived values are preserved, not reinterpreted. */
export function hasLegacyTlsEvidence(name: ContractName, value: unknown): boolean {
  if (name === "inventory") return (value as IntegrityReport).tlsProbes.some(p => !currentHandshake(p.hybrid));
  if (name === "staging") return (value as { stages: { probes: ReportProbe }[] }).stages.some(s => !currentHandshake(s.probes.hybrid));
  if (name === "redacted") return (value as { tlsConnections: { evidenceVersion?: string }[] }).tlsConnections.some(p => p.evidenceVersion !== "2.0");
  return false;
}
export function assertContract(name: ContractName, value: unknown): void {
  if (!validators[name](value)) throw new Error("Data does not match the committed " + name + " JSON Schema contract.");
  const wrapper=value as {sourceTls?:unknown;summary?:{incomplete?:boolean};
    syntaxAnalysis?:{files?:{path:string}[]}};
  const staticSection=wrapper?.sourceTls;
  const parsedStatic=name==="inventory" && staticSection!==undefined ? readTlsSourceReport(staticSection) : undefined;
  const parsedRestricted=name==="redacted" && staticSection!==undefined ? readTlsSourceRestricted(staticSection) : undefined;
  if ((name === "source-tls" && !readTlsSourceReport(value)) ||
      (name === "inventory" && staticSection !== undefined && (!parsedStatic ||
        (Object.values(parsedStatic.coverage).some(scope=>scope.mode==="partial") && wrapper.summary?.incomplete!==true))) ||
      (name === "redacted" && staticSection !== undefined && (!parsedRestricted ||
        (parsedRestricted.admission && Object.values(parsedRestricted.coverage).some(scope=>scope.mode==="partial") &&
          wrapper.summary?.incomplete!==true)))) {
    throw new Error("Static TLS evidence integrity check failed.");
  }
  if (parsedStatic?.projectGraph) {
    const labels = new Map<string,number>();
    for (const file of wrapper.syntaxAnalysis?.files ?? []) labels.set(file.path,(labels.get(file.path) ?? 0)+1);
    for (const input of [...parsedStatic.projectGraph.python.members,...parsedStatic.projectGraph.node.members]) {
      const canonical = "file-" + String(input).padStart(4,"0");
      if (labels.get(canonical) !== 1) throw new Error("Static TLS project references unknown or ambiguous input.");
    }
  }
  if (name === "staging") {
    const { stages } = value as { stages: { probes: ReportProbe; classical: HandshakeClaim }[] };
    if (stages.some(stage => !coherentProbe(stage.probes) ||
      currentHandshake(stage.classical) !== currentHandshake(stage.probes.hybrid) ||
      (currentHandshake(stage.classical) && stage.classical.verifiedHybridKeyExchange))) {
      throw new Error("Staging TLS evidence integrity check failed.");
    }
  }
  if (name === "redacted") {
    const report = value as {
      summary: { reviewRequired:number; staleReviews:number; metadataMatchedReviews?:number; scopeUnknownReviews?:number };
      inventory: { reviewRequired:boolean; findings:{
        assessment:string; evidenceScope?: EvidenceScope | "unknown"; reviewStatus:RecordStatus;
        decisionApplied?:boolean; recordApplied?:boolean; actionRecordStatus?:RecordStatus;
        actionState:string; evidenceStatus:string;
      }[] }[];
    };
    const findings = report.inventory.flatMap(item => item.findings);
    const fail = () => { throw new Error("Restricted report review integrity check failed."); };
    // No authority is inferred from old projections that lacked scoped flags.
    for (const finding of findings) {
      const { evidenceScope: scope, decisionApplied, recordApplied } = finding;
      if (!scope) {
        if (decisionApplied !== undefined || recordApplied !== undefined || finding.actionRecordStatus !== undefined ||
            finding.reviewStatus === "metadata-match") fail();
        continue;
      }
      if (typeof decisionApplied !== "boolean" || typeof recordApplied !== "boolean" || !finding.actionRecordStatus ||
          (decisionApplied && finding.reviewStatus !== "current") ||
          recordApplied !== (finding.actionRecordStatus === "current") ||
          ((finding.reviewStatus === "metadata-match" || finding.actionRecordStatus === "metadata-match") && scope !== "metadata-only") ||
          (scope !== "source-bound" && (decisionApplied || recordApplied || finding.reviewStatus === "current")) ||
          (finding.evidenceStatus === "reviewer-confirmed") !== (decisionApplied || recordApplied)) fail();
      if (!recordApplied && !decisionApplied &&
          finding.actionState !== (finding.assessment === "inventory-only" ? "inventory-observation" : "review-required")) fail();
    }
    if ((report.summary.metadataMatchedReviews !== undefined && report.summary.metadataMatchedReviews !==
          findings.filter(finding => finding.reviewStatus === "metadata-match").length) ||
        (report.summary.scopeUnknownReviews !== undefined && report.summary.scopeUnknownReviews !==
          findings.filter(finding => finding.reviewStatus === "scope-unknown").length)) fail();
    if (report.summary.metadataMatchedReviews !== undefined && report.summary.scopeUnknownReviews !== undefined &&
        (report.summary.staleReviews !== findings.filter(finding => finding.reviewStatus === "stale").length ||
          report.summary.reviewRequired !== findings.filter(finding => finding.actionState !== "inventory-observation").length ||
          report.inventory.some(item => item.reviewRequired !== item.findings.some(finding => finding.actionState !== "inventory-observation")))) fail();
  }
  if (name !== "inventory") return;
  const report = value as IntegrityReport;
  const locations = report.inventory.flatMap(item => item.locations);
  const fail = () => { throw new Error("Inventory report cross-record integrity check failed."); };
  if (report.tlsProbes.some(probe => !coherentProbe(probe)) ||
    report.summary.totalFindings !== locations.length || new Set(locations.map(item => item.id)).size !== locations.length ||
    report.inventory.some(item => item.occurrences !== item.locations.length) ||
    new Set(report.migrationActions.map(item => item.id)).size !== report.migrationActions.length) fail();
  if ((report.summary.metadataMatchedReviews !== undefined && report.summary.metadataMatchedReviews !==
      locations.filter(location => location.review.status === "metadata-match").length) ||
      (report.summary.scopeUnknownReviews !== undefined && report.summary.scopeUnknownReviews !==
      locations.filter(location => location.review.status === "scope-unknown").length)) fail();
  for (const location of locations) {
    const actions = report.migrationActions.filter(action => action.subject.findingId === location.id);
    if (actions.length !== 1 || actions[0].subject.kind !== "source-finding" || actions[0].evidenceHash !== location.evidenceHash) fail();
    const action = actions[0];
    const scope = location.evidenceScope;
    if (!scope) {
      // Archive shape stays readable, but cannot assert new authority fields.
      if (location.review.decisionApplied !== undefined || action.evidenceScope !== undefined || action.recordApplied !== undefined ||
        location.review.status === "metadata-match" || action.recordStatus === "metadata-match") fail();
      continue;
    }
    if (location.dataFlow?.aes && scope !== "metadata-only") fail();
    if (action.evidenceScope !== scope || typeof action.recordApplied !== "boolean" || typeof location.review.decisionApplied !== "boolean") fail();
    if (location.review.record && location.review.record.findingId !== location.id) fail();
    if (action.operatorRecord && action.operatorRecord.actionId !== action.id) fail();
    const matches = (status: RecordStatus, record: {evidenceHash:string;evidenceScope?:EvidenceScope} | null) => {
      if (status !== "current" && status !== "metadata-match") return true;
      if (!record || record.evidenceHash !== location.evidenceHash ||
        (record.evidenceScope && record.evidenceScope !== scope)) return false;
      return status === "current" ? scope === "source-bound" : scope === "metadata-only" && record.evidenceScope === scope;
    };
    if (!matches(location.review.status, location.review.record) || !matches(action.recordStatus, action.operatorRecord)) fail();
    const reviewApplied = location.review.status === "current" && location.review.record?.decision !== "unreviewed";
    const actionApplied = action.recordStatus === "current" && action.operatorRecord?.requestedState !== null;
    if (location.review.decisionApplied !== reviewApplied || action.recordApplied !== actionApplied) fail();
    const fallback = location.assessment === "inventory-only" ||
      (reviewApplied && location.review.record?.decision === "dismissed") ? "inventory-observation" : "review-required";
    if (action.state !== (actionApplied ? action.operatorRecord?.requestedState : fallback) ||
      (action.evidenceStatus === "reviewer-confirmed") !== (reviewApplied || actionApplied)) fail();
  }
  for (const action of report.migrationActions) {
    if (action.subject.kind === "source-finding" && !locations.some(item => item.id === action.subject.findingId)) fail();
    if (action.state === "verified-for-stated-scope") {
      const probes = report.tlsProbes.filter(p => p.target.origin === action.subject.origin);
      const hasCurrent = probes.some(p => currentHandshake(p.hybrid));
      const matched = hasCurrent
        ? probes.some(probe => currentHandshake(probe.hybrid) && isVerifiedHybridProbe(probe) &&
          action.verification.observedAt === probe.observedAt &&
          action.evidenceHash === createHash("sha256").update(JSON.stringify(probe)).digest("hex"))
        // Preserve the historical reader: never send this boolean through the current
        // TLS action predicate or promote it into a restricted current-evidence claim.
        : probes.some(probe => probe.hybrid.verifiedHybridKeyExchange);
      if (action.subject.kind !== "tls-connection" || !matched) fail();
    }
  }
}

import {auditFieldFinding} from "./field-purpose";
import { readFile } from "node:fs/promises";
import { compareReviewEvidence, digest, evidenceScopeOf, resolveFindingReview, type EvidenceScope, type RecordStatus, type Review } from "./cli-evidence";
import type { Finding } from "./crypto-rules";
import { assertContract } from "./report-contracts";
import { isVerifiedHybridProbe } from "./tls-inventory";

export const ACTION_STATES = ["inventory-observation", "review-required", "migration-planned", "change-implemented", "blocked"] as const;
export type RequestedActionState = typeof ACTION_STATES[number];
export type ActionPlan = {
  supportedVersions: string[]; prerequisites: string[]; proposedChange: string;
  compatibilityTests: string[]; rollback: string[]; verificationCommands: string[];
  dataSensitivity: string; retentionAssumptions: string;
};
export type ActionRecord = {
  actionId: string; evidenceHash: string; evidenceScope?: EvidenceScope; requestedState: RequestedActionState | null;
  owner: string; reason: string; updatedBy: string; updatedAt: string | null; plan: ActionPlan | null;
};
export type ActionStore = { schemaVersion: "1.0"; projectIdentity: string; records: ActionRecord[] };
export type MigrationAction = ActionPlan & {
  id: string; subject: { kind: "source-finding" | "tls-connection"; findingId: string | null; origin: string | null };
  evidenceHash: string; title: string; state: RequestedActionState | "verified-for-stated-scope";
  evidenceStatus: "observed" | "inferred" | "reviewer-confirmed" | "verified" | "unknown";
  recordStatus: RecordStatus; evidenceScope?: EvidenceScope; recordApplied?: boolean; operatorRecord: ActionRecord | null;
  priority: "none" | "high" | "medium"; owner: string; component: string; reason: string;
  planReadiness: "not-required" | "needs-operator-input" | "operator-supplied";
  verification: { status: "unverified" | "verified"; scope: string; observedAt: string | null; changeAttribution: string };
};

export async function loadActions(file: string | undefined, projectIdentity: string): Promise<ActionStore> {
  if (!file) return { schemaVersion: "1.0", projectIdentity, records: [] };
  const parsed = JSON.parse(await readFile(file, "utf8"));
  assertContract("actions", parsed);
  if (parsed.projectIdentity !== projectIdentity) throw new Error("Action store project identity does not match.");
  const ids = new Set<string>();
  for (const record of parsed.records as ActionRecord[]) {
    if (ids.has(record.actionId)) throw new Error("Action store contains duplicate records.");
    ids.add(record.actionId);
    if (record.requestedState !== null) {
      if (![record.owner, record.reason, record.updatedBy].every(value => value.trim()) || !record.updatedAt) {
        throw new Error("Action declarations require an owner, reason, actor, and timestamp.");
      }
      if (["migration-planned", "change-implemented"].includes(record.requestedState) && (!record.plan || record.owner === "unassigned")) {
        throw new Error("A planned or implemented action requires an assigned owner and a complete plan.");
      }
      if (record.requestedState === "blocked" && !record.plan?.prerequisites.length) {
        throw new Error("A blocked action must identify its prerequisites.");
      }
    }
  }
  return parsed;
}

export function sourceAction(finding: Finding & { evidenceHash: string; evidenceScope?: EvidenceScope },
  review: { status: string; record: Review | null }, record?: ActionRecord): MigrationAction {
  const evidenceScope = evidenceScopeOf(finding);
  const currentReview = resolveFindingReview(finding, review.record);
  const sourceReview = currentReview.decisionApplied;
  const observation = finding.assessment === "inventory-only" || (sourceReview && review.record?.decision === "dismissed");
  const actionId = "qsa1-" + digest("source:" + finding.id);
  const match = !record || record.requestedState === null ? "unreviewed" :
    record.actionId === actionId ? compareReviewEvidence(finding, record) : "scope-unknown";
  const declared = record !== undefined && match === "current" && record.requestedState !== null;
  const supplied = declared && record.plan;
  const state = declared ? record.requestedState! : observation ? "inventory-observation" : "review-required";
  const effectiveObservation = state === "inventory-observation";
  return {
    id: actionId, subject: { kind: "source-finding", findingId: finding.id, origin: null },
    evidenceHash: finding.evidenceHash, title: finding.rule.name,
    state,
    ...(evidenceScope ? { evidenceScope, recordApplied: declared } : {}),
    recordStatus: match === "current" && !declared ? "unreviewed" : match,
    operatorRecord: record ?? null, priority: effectiveObservation ? "none" : finding.rule.severity === "Medium" ? "medium" : "high",
    evidenceStatus: declared || (sourceReview && review.record && review.record.decision !== "unreviewed") ? "reviewer-confirmed" : finding.dataFlow ? "inferred" : "observed",
    owner: declared ? record.owner : "unassigned", component: "Application code or configuration owner",
    reason: declared ? record.reason : finding.assessmentReason ?? finding.explanation,
    planReadiness: effectiveObservation ? "not-required" : supplied ? "operator-supplied" : "needs-operator-input",
    supportedVersions: supplied ? supplied.supportedVersions : ["Target library and runtime versions require operator confirmation."],
    prerequisites: supplied ? supplied.prerequisites : ["Confirm the security purpose, data sensitivity, and control owner.", "Record the target library/runtime and a supported migration recipe before implementing a change."],
    proposedChange: supplied ? supplied.proposedChange : observation ? "Preserve this observation. No automatic cryptographic replacement is prescribed." : auditFieldFinding(finding).guidance,
    compatibilityTests: supplied ? supplied.compatibilityTests : ["Run the application's tests and check protocol/stored-format compatibility in staging."],
    rollback: supplied ? supplied.rollback : ["Record the previous artifact/configuration and an owner-approved rollback procedure before applying a change."],
    verificationCommands: supplied ? supplied.verificationCommands : ["npm run scan -- <project> --format json", "Record and run the chosen recipe's authenticated runtime verification commands."],
    dataSensitivity: supplied ? supplied.dataSensitivity : "unknown; requires application review",
    retentionAssumptions: supplied ? supplied.retentionAssumptions : "unknown; requires application review",
    verification: { status: "unverified", scope: "Source evidence and operator declarations only; runtime protection is unverified.", observedAt: null,
      changeAttribution: "No code or deployment change is performed by inventory collection." },
  };
}

type ProbeEvidence = { target: { origin: string; host?: string; port?: string }; observedAt: string; hybrid: unknown };
export function tlsAction(probe: ProbeEvidence): MigrationAction {
  const verified = isVerifiedHybridProbe(probe);
  return {
    id: "qsa1-" + digest("tls:" + probe.target.origin), subject: { kind: "tls-connection", findingId: null, origin: probe.target.origin },
    evidenceHash: digest(JSON.stringify(probe)), title: "Verify hybrid TLS key agreement", state: verified ? "verified-for-stated-scope" : "blocked",
    evidenceStatus: verified ? "verified" : "observed", recordStatus: "unreviewed", operatorRecord: null,
    priority: verified ? "none" : "high", owner: "TLS termination operator", component: "TLS termination endpoint",
    reason: verified ? "This explicitly requested probe validated hybrid key agreement and conventional endpoint identity." : "Current authenticated hybrid verification was not established; inspect the probe evidence and local capabilities.",
    planReadiness: verified ? "not-required" : "needs-operator-input",
    supportedVersions: ["Probe runtime must support X25519MLKEM768; the reference recipe supports OpenSSL 3.5.x s_server only."],
    prerequisites: ["Establish deployment identity and control of TLS termination.", "Confirm the trusted CA, client capabilities, confidentiality target, and fallback policy."],
    proposedChange: verified ? "No TLS edge change is established as necessary by this observation." : "Choose an operator-supported recipe after confirming endpoint ownership and the failed prerequisite.",
    compatibilityTests: ["Test the required conventional clients and report classical fallback separately."],
    rollback: ["Preserve the reviewed prior TLS configuration and verify restoration using the same authenticated client matrix."],
    verificationCommands: ["npm run scan -- <project> --tls <https-origin> --openssl <executable> --ca-file <ca-bundle> --format json"],
    dataSensitivity: "unknown; requires application review", retentionAssumptions: "unknown; requires application review",
    verification: { status: verified ? "verified" : "unverified", scope: "One endpoint and observation time. Hybrid key agreement only; PQ certificate authentication and other hops are not established.",
      observedAt: probe.observedAt, changeAttribution: "Endpoint assessment only. No migration or deployment change was performed by this scan." },
  };
}

export function actionTemplate(projectIdentity: string, actions: MigrationAction[], previous: ActionStore): ActionStore {
  const source = actions.filter(action => action.subject.kind === "source-finding");
  const ids = new Set(source.map(action => action.id));
  return { schemaVersion: "1.0", projectIdentity, records: source.map(action => action.operatorRecord ?? {
    actionId: action.id, evidenceHash: action.evidenceHash, ...(action.evidenceScope ? { evidenceScope: action.evidenceScope } : {}), requestedState: null,
    owner: "", reason: "", updatedBy: "", updatedAt: null, plan: null,
  }).concat(previous.records.filter(record => !ids.has(record.actionId))) };
}

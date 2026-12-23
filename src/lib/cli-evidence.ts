import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import type { Finding } from "./crypto-rules";
import { DETECTION_RULES } from "./crypto-rules";
import { privateFindingMetadata } from "./private-flow";
import packageInfo from "../../package.json";

export const digest = (value: string) => createHash("sha256").update(value).digest("hex");
export const ruleSetVersion = digest(JSON.stringify(DETECTION_RULES));
export const toolVersion = packageInfo.version;
export type EvidenceScope = "source-bound" | "metadata-only";
export type RecordStatus = "unreviewed" | "current" | "stale" | "metadata-match" | "scope-unknown";
type ScopedRecord = { evidenceHash: string; evidenceScope?: EvidenceScope };
type Observation = { id?: string; evidenceHash: string; evidenceScope?: EvidenceScope };
// Only objects produced by a fresh whole-source scan can supply legacy proof.
// A caller cannot acquire that authority by deserializing an old report.
const freshSourceObservations = new WeakMap<Observation, {id:string;evidenceHash:string}>();
const isFresh = (finding: Observation) => {
  const original = freshSourceObservations.get(finding);
  return !!original && original.id === finding.id && original.evidenceHash === finding.evidenceHash;
};
export const evidenceScopeOf = (finding: Observation): EvidenceScope | undefined =>
  finding.evidenceScope ?? (isFresh(finding) ? "source-bound" : undefined);
export function compareReviewEvidence(finding: Observation, record?: ScopedRecord | null): RecordStatus {
  if (!record) return "unreviewed";
  if (record.evidenceHash !== finding.evidenceHash) return "stale";
  const scope = evidenceScopeOf(finding);
  if (!scope || (record.evidenceScope && scope !== record.evidenceScope)) return "scope-unknown";
  if (scope === "metadata-only") return record.evidenceScope === scope ? "metadata-match" : "scope-unknown";
  return isFresh(finding) ? "current" : "scope-unknown";
}
export type Review = {
  findingId: string;
  evidenceHash: string;
  evidenceScope?: EvidenceScope;
  decision: "unreviewed" | "accepted" | "dismissed";
  reviewer: string;
  reason: string;
  reviewedAt: string | null;
};
export function resolveFindingReview(finding: Observation, record?: Review | null) {
  const status = !record || record.decision === "unreviewed" ? "unreviewed" :
    finding.id && record.findingId !== finding.id ? "scope-unknown" : compareReviewEvidence(finding, record);
  return { status, record: record ?? null, decisionApplied: status === "current" && !!record && record.decision !== "unreviewed" };
}
export type ReviewStore = { schemaVersion: "1.0"; projectIdentity: string; records: Review[] };

export function gitProvenance(root: string) {
  const git = (...args: string[]) => execFileSync("git", ["-c", "safe.directory=" + root, "-C", root, ...args], {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], timeout: 5000,
  }).trim();
  try {
    return { status: "available", commit: git("rev-parse", "HEAD"),
      dirty: git("status", "--porcelain", "--untracked-files=normal").length > 0 };
  } catch {
    return { status: "unknown", commit: null, dirty: null };
  }
}

export function identifyFindings(hits: Finding[], content: string) {
  const canonical = content.replace(/\r\n/g, "\n");
  const lines = canonical.split("\n");
  const occurrences = new Map<string, number>();
  return hits.map(hit => {
    const lineHash = digest(lines[hit.line - 1]);
    const key = JSON.stringify([hit.file, hit.rule.name, hit.matchedText, lineHash]);
    const occurrence = (occurrences.get(key) ?? 0) + 1;
    occurrences.set(key, occurrence);
    const result = { ...hit, evidenceScope: "source-bound" as const, id: "qs1-" + digest(key + ":" + occurrence),
      evidenceHash: digest(JSON.stringify([digest(canonical), ruleSetVersion, hit.rule, hit.assessment,
        ...(hit.sourceContext ? [hit.sourceContext] : []), ...(hit.dataFlow ? [hit.dataFlow] : [])])) };
    freshSourceObservations.set(result, {id:result.id,evidenceHash:result.evidenceHash});
    return result;
  });
}

// Identifiers and review evidence for a privacy-restricted input are
// derived from coordinates and exported observations, never source lines or bytes.
export function identifyPrivateFindings(hits: Finding[], alias?: (file:string)=>string): (Finding & {evidenceScope:"metadata-only"; evidenceHash:string})[] {
  const occurrences = new Map<string, number>();
  return hits.map(hit => {
    const metadata = privateFindingMetadata(hit,alias);
    // Existing AES and non-AES site ID namespaces are unchanged. In particular,
    // a newly retained non-AES operation does not rekey the associated record.
    const aesFlow = metadata.dataFlow?.aes ? metadata.dataFlow : undefined;
    const key = JSON.stringify([/\.py$/i.test(hit.file) ? "python-aes-site-v1" : "source-aes-site-v1",
      hit.file, hit.line, hit.column ?? 1, hit.rule.name, aesFlow?.resolvedCallee ?? null, aesFlow?.operation ?? null]);
    const occurrence = (occurrences.get(key) ?? 0) + 1;
    occurrences.set(key, occurrence);
    const fp = metadata.dataFlow;
    const fingerprintFlow = fp && {...fp,evidence:fp.evidence.map(({line,column,kind})=>({line,column,kind}))};
    return { ...metadata, file:hit.file, line:hit.line, column:hit.column, evidenceScope: "metadata-only" as const,
      id:"qs1-" + digest(key + ":" + occurrence),
      evidenceHash:digest(JSON.stringify(["closed-public-evidence-v3", occurrence, hit.line, hit.column,
        metadata.rule.name, metadata.assessment, fingerprintFlow])) };
  });
}

export async function loadReviews(file: string | undefined, projectIdentity: string): Promise<ReviewStore> {
  if (!file) return { schemaVersion: "1.0", projectIdentity, records: [] };
  const parsed = JSON.parse(await readFile(file, "utf8"));
  if (parsed?.schemaVersion !== "1.0" || parsed.projectIdentity !== projectIdentity || !Array.isArray(parsed.records)) {
    throw new Error("Review store schema or project identity does not match.");
  }
  const ids = new Set<string>();
  for (const record of parsed.records) {
    if (!record || typeof record.findingId !== "string" || !/^qs1-[a-f0-9]{64}$/.test(record.findingId) ||
        typeof record.evidenceHash !== "string" || !/^[a-f0-9]{64}$/.test(record.evidenceHash) ||
        (Object.hasOwn(record, "evidenceScope") && !["source-bound", "metadata-only"].includes(record.evidenceScope)) ||
        !["unreviewed", "accepted", "dismissed"].includes(record.decision) ||
        typeof record.reviewer !== "string" || typeof record.reason !== "string" ||
        (record.reviewedAt !== null && (typeof record.reviewedAt !== "string" || !Number.isFinite(Date.parse(record.reviewedAt)))) ||
        ids.has(record.findingId)) throw new Error("Review store contains an invalid or duplicate record.");
    if (record.decision !== "unreviewed" && (!record.reviewer.trim() || !record.reason.trim() || !record.reviewedAt)) {
      throw new Error("A review decision requires reviewer, reason, and reviewedAt.");
    }
    ids.add(record.findingId);
  }
  return parsed;
}

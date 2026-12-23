// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import { createHash } from "node:crypto";
import type { Finding } from "./crypto-rules";

/** Opt-in development prototype. It neither reads nor writes a review store. */
export const DEVELOPMENT_CANDIDATE_IDENTITY = "quantumsafe-development-candidates-v1" as const;

export type CandidateSource = {
  /** Caller-verified repository namespace. Do not derive it from a display URL. */
  repository: string;
  /** Caller-verified, normalized repository-relative POSIX path. */
  path: string;
  /** Digest of the exact source bytes; changing those bytes changes the scope. */
  sourceSha256: string;
  /** Legacy Git blob identity for those same bytes, used only for the crosswalk. */
  legacySourceBlob: string;
};

export type DevelopmentCandidateBatch = {
  source: CandidateSource;
  findings: readonly Finding[];
};

type Operation = NonNullable<NonNullable<Finding["dataFlow"]>["operation"]>;
type EvidenceVariant = { fingerprint: string; occurrences: number };

export type DevelopmentCandidate = {
  candidateId: string;
  sourceKey: string;
  legacyCandidateId: string;
  legacyBlobKey: string;
  line: number;
  column: number | null;
  rule: string;
  method: string | null;
  operation: Operation | null;
  /** Static binding evidence only; not an installed provider or runtime claim. */
  resolvedCallee: string | null;
  occurrences: number;
  variants: EvidenceVariant[];
};

export type CandidateConflictReason = "legacy-id-splits" | "legacy-id-reused-across-scopes" | "conflicting-evidence";
export type MigrationReason = CandidateConflictReason | "duplicate-legacy-records" | "missing-column";

export type DevelopmentCandidateIndex = {
  identityVersion: typeof DEVELOPMENT_CANDIDATE_IDENTITY;
  candidates: DevelopmentCandidate[];
  collisions: { legacyCandidateId: string; candidateIds: string[]; reasons: CandidateConflictReason[] }[];
};

export type LegacyCandidateReference = { candidateId: string; source: CandidateSource };
export type DevelopmentMigration = {
  legacyCandidateId: string;
  sourceKey: string;
  legacyRecords: number;
  candidateIds: string[];
  disposition: "unmatched" | "reference-only" | "renewed-review";
  reasons: MigrationReason[];
};

const hash = (parts: readonly unknown[]) => createHash("sha256").update(JSON.stringify(parts)).digest("hex");
const compare = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
const hexDigest = /^[a-f0-9]{64}$/;
const gitBlob = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;

function scopeKey(source: CandidateSource): string {
  if (typeof source.repository !== "string" || !source.repository || source.repository.trim() !== source.repository ||
      /[\u0000-\u001f\u007f]/.test(source.repository) ||
      typeof source.path !== "string" || /[\\:\u0000-\u001f\u007f]/.test(source.path) ||
      source.path.split("/").some(part => !part || part === "." || part === "..") ||
      typeof source.sourceSha256 !== "string" || !hexDigest.test(source.sourceSha256) ||
      typeof source.legacySourceBlob !== "string" || !gitBlob.test(source.legacySourceBlob)) {
    throw new Error("Expected a verified development source scope with normalized path and digests.");
  }
  return hash([DEVELOPMENT_CANDIDATE_IDENTITY, "source", source.repository, source.path, source.sourceSha256]);
}

const legacyBlobKeyFor = (sourceKey: string, blob: string) =>
  hash([DEVELOPMENT_CANDIDATE_IDENTITY, "legacy-blob", sourceKey, blob]);

function canonicalEvidence(finding: Finding): string {
  // Only the digest is returned. Evidence changes are allowed to alter the
  // fingerprint without reassigning the candidate's identity.
  const material = [finding.matchedText, finding.rule, finding.assessment ?? null,
    finding.assessmentReason ?? null, finding.sourceContext ?? null, finding.dataFlow ?? null];
  return JSON.stringify(material, (_key, part: unknown) => {
    if (part === null || typeof part !== "object" || Array.isArray(part)) return part;
    const object = part as Record<string, unknown>;
    return Object.fromEntries(Object.keys(object).sort(compare).map(key => [key, object[key]]));
  });
}

type ObservationGroup = Omit<DevelopmentCandidate, "variants"> & { evidence: Map<string, number> };

function conflictReasons(candidates: readonly DevelopmentCandidate[]): CandidateConflictReason[] {
  const reasons: CandidateConflictReason[] = [];
  const scopes = new Set(candidates.map(candidate => candidate.sourceKey));
  if (candidates.length > scopes.size) reasons.push("legacy-id-splits");
  if (scopes.size > 1) reasons.push("legacy-id-reused-across-scopes");
  if (candidates.some(candidate => candidate.variants.length > 1)) reasons.push("conflicting-evidence");
  return reasons;
}

function byLegacyId(candidates: readonly DevelopmentCandidate[]) {
  const grouped = new Map<string, DevelopmentCandidate[]>();
  for (const candidate of candidates) {
    const group = grouped.get(candidate.legacyCandidateId);
    if (group) group.push(candidate);
    else grouped.set(candidate.legacyCandidateId, [candidate]);
  }
  return grouped;
}

export function indexDevelopmentCandidates(batches: readonly DevelopmentCandidateBatch[]): DevelopmentCandidateIndex {
  const observed = new Map<string, ObservationGroup>();
  const blobs = new Map<string, string>();
  for (const { source, findings } of batches) {
    const sourceKey = scopeKey(source);
    const previousBlob = blobs.get(sourceKey);
    if (previousBlob !== undefined && previousBlob !== source.legacySourceBlob)
      throw new Error("Inconsistent legacy blob for the same development source scope.");
    blobs.set(sourceKey, source.legacySourceBlob);
    const legacyBlobKey = legacyBlobKeyFor(sourceKey, source.legacySourceBlob);
    for (const finding of findings) {
      const { line } = finding;
      const column = finding.column ?? null;
      if (finding.file !== source.path || !Number.isSafeInteger(line) || line < 1 ||
          (column !== null && (!Number.isSafeInteger(column) || column < 1)))
        throw new Error("Finding is outside the stated development source scope.");
      const rule = finding.rule.name;
      const method = finding.dataFlow?.method ?? null;
      const operation = finding.dataFlow?.operation ?? null;
      // A reference/regex hit, or older untyped flow, is not a typed operation.
      // Do not use its raw text or a guessed provider to refine its identity.
      const resolvedCallee = operation === null ? null : finding.dataFlow!.resolvedCallee;
      if (operation !== null && !resolvedCallee?.trim())
        throw new Error("A typed operation requires its static callee in development evidence.");
      // Preserve the existing queue's comparison key exactly, but never use it
      // as an approval or to join records across source scopes.
      const legacyCandidateId = hash([source.legacySourceBlob, line, column ?? 1, rule, method]);
      const candidateId = "qscd1-" + hash([DEVELOPMENT_CANDIDATE_IDENTITY, "candidate",
        sourceKey, line, column, rule, method, operation, resolvedCallee]);
      const fingerprint = hash([DEVELOPMENT_CANDIDATE_IDENTITY, "evidence", candidateId, canonicalEvidence(finding)]);
      let group = observed.get(candidateId);
      if (!group) {
        group = { candidateId, sourceKey, legacyCandidateId, legacyBlobKey, line, column, rule, method, operation, resolvedCallee,
          occurrences: 0, evidence: new Map() };
        observed.set(candidateId, group);
      }
      group.occurrences++;
      group.evidence.set(fingerprint, (group.evidence.get(fingerprint) ?? 0) + 1);
    }
  }

  const candidates = [...observed.values()].sort((a, b) => compare(a.candidateId, b.candidateId)).map(group => {
    const { evidence, ...candidate } = group;
    return { ...candidate, variants: [...evidence.entries()].sort(([a], [b]) => compare(a, b))
      .map(([fingerprint, occurrences]) => ({ fingerprint, occurrences })) };
  });
  const collisions = [...byLegacyId(candidates)].sort(([a], [b]) => compare(a, b)).flatMap(([legacyCandidateId, group]) => {
    const reasons = conflictReasons(group);
    return reasons.length ? [{ legacyCandidateId, candidateIds: group.map(candidate => candidate.candidateId), reasons }] : [];
  });
  return { identityVersion: DEVELOPMENT_CANDIDATE_IDENTITY, candidates, collisions };
}

/**
 * Compare metadata only. Even a unique exact-scope match is just a reference:
 * this function accepts no approval fields and never returns a review decision.
 */
export function classifyDevelopmentMigration(
  index: DevelopmentCandidateIndex, legacy: readonly LegacyCandidateReference[],
): DevelopmentMigration[] {
  if (index.identityVersion !== DEVELOPMENT_CANDIDATE_IDENTITY)
    throw new Error("Unsupported development candidate identity version.");
  const groups = byLegacyId(index.candidates);
  const prior = new Map<string, { legacyCandidateId: string; sourceKey: string; legacyRecords: number; proofs: Set<string> }>();
  for (const { candidateId: legacyCandidateId, source } of legacy) {
    if (typeof legacyCandidateId !== "string" || !hexDigest.test(legacyCandidateId))
      throw new Error("Invalid legacy candidate ID.");
    const sourceKey = scopeKey(source);
    const key = JSON.stringify([sourceKey, legacyCandidateId]);
    const proof = legacyBlobKeyFor(sourceKey, source.legacySourceBlob);
    const record = prior.get(key);
    if (record) {
      record.legacyRecords++;
      record.proofs.add(proof);
    } else prior.set(key, { legacyCandidateId, sourceKey, legacyRecords: 1, proofs: new Set([proof]) });
  }
  return [...prior.entries()].sort(([a], [b]) => compare(a, b)).map(([, { proofs, ...record }]) => {
    const group = groups.get(record.legacyCandidateId) ?? [];
    const matches = group.filter(candidate => candidate.sourceKey === record.sourceKey && proofs.has(candidate.legacyBlobKey));
    const reasons: MigrationReason[] = conflictReasons(group);
    if (record.legacyRecords > 1) reasons.push("duplicate-legacy-records");
    if (matches.some(candidate => candidate.column === null)) reasons.push("missing-column");
    return {
      ...record,
      candidateIds: matches.map(candidate => candidate.candidateId),
      disposition: matches.length === 0 ? "unmatched" : reasons.length > 0 ? "renewed-review" : "reference-only",
      reasons,
    };
  });
}

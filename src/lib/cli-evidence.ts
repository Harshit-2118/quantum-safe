import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import type { Finding } from "./crypto-rules";
import { DETECTION_RULES } from "./crypto-rules";
import packageInfo from "../../package.json";

export const digest = (value: string) => createHash("sha256").update(value).digest("hex");
export const ruleSetVersion = digest(JSON.stringify(DETECTION_RULES));
export const toolVersion = packageInfo.version;
export type Review = {
  findingId: string;
  evidenceHash: string;
  decision: "unreviewed" | "accepted" | "dismissed";
  reviewer: string;
  reason: string;
  reviewedAt: string | null;
};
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
    return { ...hit, id: "qs1-" + digest(key + ":" + occurrence),
      evidenceHash: digest(JSON.stringify([digest(canonical), ruleSetVersion, hit.rule, hit.assessment,
        ...(hit.sourceContext ? [hit.sourceContext] : []), ...(hit.dataFlow ? [hit.dataFlow] : [])])) };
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

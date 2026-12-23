/**
 * QuantumSafe Scanner — Quantum Readiness Score v2.1
 *
 * A multi-factor scoring model that replaces the naive linear deduction
 * (100 - critical*15 - high*8 - medium*3) with a weighted composite of
 * five independent 0-100 factors:
 *
 *   1. Algorithmic Risk   (35%) — severity-weighted, per unique algorithm,
 *                                 amplified by how often each is used.
 *   2. HNDL Exposure      (20%) — share of risk sitting in
 *                                 "harvest-now-decrypt-later" exposed paths
 *                                 (key exchange / asymmetric / protocol).
 *   3. Migration Urgency  (20%) — proximity of the earliest NIST/IETF
 *                                 deadline parsed from rule metadata.
 *   4. Crypto-Agility     (15%) — fixed baseline; unverified text references
 *                                 never establish active use or earn credit.
 *   5. Remediation Effort (10%) — breadth of the migration surface
 *                                 (unique algorithms x affected files).
 *
 * References: NIST IR 8547 (transition), SP 800-131A r3, FIPS 203/204/205,
 * CNSA 2.0 timeline, BSI TR-02102, ENISA PQC report.
 */

import type { Finding, DetectionRule } from "./crypto-rules";

// ---------------------------------------------------------------- types

export type Grade = "A" | "B" | "C" | "D" | "F";
export type Tone = "emerald" | "lime" | "amber" | "orange" | "red";
export type Level = "Low" | "Moderate" | "Elevated" | "Severe" | "High" | "Medium" | "Very High";

export interface ScoreFactor {
  key: "algorithms" | "hndl" | "urgency" | "agility" | "effort";
  label: string;
  /** 0-100, higher is better */
  score: number;
  /** weight in the final composite (0-1) */
  weight: number;
  /** human-readable explanation of this factor's value */
  detail: string;
}

export interface CategoryRisk {
  category: string;
  findings: number;
  uniqueAlgorithms: number;
  /** sum of severity weights (Critical 3 / High 2 / Medium 1) */
  riskPoints: number;
}

export interface TopRisk {
  name: string;
  severity: DetectionRule["severity"];
  category: string;
  occurrences: number;
  deadline: string;
}

export interface PqcAgility {
  /** Legacy field: files containing unverified text references; never scoring evidence. */
  filesWithPqc: number;
  /** Unverified text references, including comments/strings (e.g. "ML-KEM-768"). */
  signals: string[];
}

export interface QuantumScoreReport {
  /** composite 0-100 score, higher = more quantum-ready */
  score: number;
  grade: Grade;
  level: string;
  tone: Tone;
  advice: string;
  factors: ScoreFactor[];
  byCategory: CategoryRisk[];
  topRisks: TopRisk[];
  hndl: { level: Level; note: string };
  effort: { level: Level; uniqueAlgorithms: number; filesAffected: number; note: string };
  urgency: { earliestDeadlineYear: number | null; note: string };
  pqcSignals: string[];
}

// ---------------------------------------------------------------- constants

const SEVERITY_BASE: Record<DetectionRule["severity"], number> = {
  Critical: 16,
  High: 9,
  Medium: 4,
};

const SEVERITY_WEIGHT: Record<DetectionRule["severity"], number> = {
  Critical: 3,
  High: 2,
  Medium: 1,
};

const SEVERITY_RANK: Record<DetectionRule["severity"], number> = {
  Critical: 0,
  High: 1,
  Medium: 2,
};

/** Categories whose cryptography protects data in transit / long-lived
 *  key material — the classic harvest-now-decrypt-later surface. */
const HNDL_CATEGORIES = new Set<string>(["Asymmetric", "Key Exchange", "Protocol"]);

const CURRENT_YEAR = new Date().getFullYear();

/** Inventory-only text references; these may be comments, TODOs, strings or examples. */
const PQC_PATTERN =
  /ML-?KEM[\w-]*|ML-?DSA[\w-]*|SLH-?DSA[\w-]*|FN-?DSA[\w-]*|Kyber[\w-]*|Dilithium[\w-]*|SPHINCS\+?[\w-]*|X25519MLKEM768|X448MLKEM768|CHAMP\+?|\bHQC\b|\bPQC\b|post-?quantum/gi;

const FACTOR_WEIGHTS = {
  algorithms: 0.35,
  hndl: 0.2,
  urgency: 0.2,
  agility: 0.15,
  effort: 0.1,
} as const;

const GRADE_BANDS: { min: number; grade: Grade; level: string; tone: Tone; advice: string }[] = [
  {
    min: 85,
    grade: "A",
    level: "Low Detected Risk",
    tone: "emerald",
    advice:
      "Few or no scored pattern matches were found in the inspected input. This heuristic does not establish post-quantum protection; review coverage, cryptographic purpose and deployed connections.",
  },
  {
    min: 70,
    grade: "B",
    level: "Lower Detected Risk",
    tone: "lime",
    advice:
      "The inspected source has a lower relative pattern-risk score. Review the highest-severity findings, cryptographic purpose and coverage; this does not establish migration progress or deployed protection.",
  },
  {
    min: 55,
    grade: "C",
    level: "Moderate Detected Risk",
    tone: "amber",
    advice:
      "The inspected source contains scored legacy algorithm patterns. Review the observed uses, provenance, coverage and runtime evidence before making migration decisions.",
  },
  {
    min: 40,
    grade: "D",
    level: "Elevated Detected Risk",
    tone: "orange",
    advice:
      "The inspected source contains elevated scored risk patterns. Confirm whether and how the observations are used before planning changes; static matches do not confirm deployment.",
  },
  {
    min: 0,
    grade: "F",
    level: "High Detected Risk",
    tone: "red",
    advice:
      "The inspected source contains high-scored risk patterns. Verify purpose, coverage and actual deployed connections before prioritizing migration. This heuristic does not prescribe blanket replacements.",
  },
];

// ---------------------------------------------------------------- helpers

const clamp = (n: number, min = 0, max = 100) => Math.min(max, Math.max(min, n));

/** Extract unverified PQC/hybrid text references for inventory, not readiness credit. */
export function detectPqcSignals(content: string): string[] {
  const found = new Set<string>();
  for (const match of content.matchAll(PQC_PATTERN)) {
    found.add(match[0].replace(/-+$/, ""));
  }
  return [...found];
}

function parseEarliestDeadline(text: string): number | null {
  const years = [...text.matchAll(/\b(19|20)\d{2}\b/g)].map((m) => Number(m[0]));
  return years.length ? Math.min(...years) : null;
}

function urgencyScore(yearsLeft: number | null): number {
  if (yearsLeft === null) return 50;
  if (yearsLeft <= 0) return 5;
  if (yearsLeft <= 2) return 30;
  if (yearsLeft <= 5) return 55;
  if (yearsLeft <= 10) return 80;
  return 95;
}

/** Validate the shape and internal arithmetic of a grade received from the web API. */
export function isQuantumScoreReport(value: unknown): value is QuantumScoreReport {
  const record = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  const strings = (...values: unknown[]) => values.every(v => typeof v === "string");
  const amount = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
  const score = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0 && n <= 100;
  if (!record(value) || !amount(value.score) || !score(value.score) || !strings(value.advice) ||
      !Array.isArray(value.factors) || value.factors.length !== Object.keys(FACTOR_WEIGHTS).length ||
      !Array.isArray(value.byCategory) || !Array.isArray(value.topRisks) || !Array.isArray(value.pqcSignals)) return false;
  const band = GRADE_BANDS.find(b => (value.score as number) >= b.min)!;
  // Historical reports keep their numeric grade contract; older labels remain
  // readable, but current producers use explicitly static-pattern labels.
  const historical:Record<Grade,string>={A:"Low Detected Risk",B:"Prepared",C:"Transitioning",D:"At Risk",F:"Quantum-Vulnerable"};
  if (value.grade !== band.grade || value.tone !== band.tone ||
      (value.level !== band.level && value.level !== historical[band.grade])) return false;

  let composite = 0;
  const keys = new Set<string>();
  for (const factor of value.factors) {
    if (!record(factor) || typeof factor.key !== "string" || !Object.hasOwn(FACTOR_WEIGHTS, factor.key) ||
        keys.has(factor.key) || !score(factor.score) || !strings(factor.label, factor.detail)) return false;
    const weight = FACTOR_WEIGHTS[factor.key as keyof typeof FACTOR_WEIGHTS];
    if (factor.weight !== weight) return false;
    keys.add(factor.key);
    composite += factor.score * weight;
  }
  const levels: readonly Level[] = ["Low", "Moderate", "Elevated", "Severe", "High", "Medium", "Very High"];
  const note = (v: unknown) => record(v) && levels.some(level => v.level === level) && strings(v.note);
  return value.score === Math.round(composite) &&
    record(value.effort) && note(value.effort) && amount(value.effort.uniqueAlgorithms) && amount(value.effort.filesAffected) &&
    note(value.hndl) && record(value.urgency) && strings(value.urgency.note) &&
    (value.urgency.earliestDeadlineYear === null || amount(value.urgency.earliestDeadlineYear)) &&
    value.byCategory.every(item => record(item) && strings(item.category) && amount(item.findings) &&
      amount(item.uniqueAlgorithms) && amount(item.riskPoints)) &&
    value.topRisks.every(item => record(item) && strings(item.name, item.category, item.deadline) &&
      ["Critical", "High", "Medium"].some(severity => item.severity === severity) && amount(item.occurrences)) &&
    value.pqcSignals.every(item => typeof item === "string");
}

/** Preserve numeric report semantics when reading older saved web results.
 * Claims in historical text are not evidence; normalize the known presentation. */
export function normalizeQuantumScoreClaims(value:QuantumScoreReport):QuantumScoreReport {
  const band=GRADE_BANDS.find(b=>value.score>=b.min)!;
  return {...value,level:band.level,advice:band.advice,
    factors:value.factors.map(f=>({...f,detail:
      f.key==="algorithms"&&f.detail==="No quantum-vulnerable algorithms detected."?"No scored algorithm patterns were observed in the inspected scope; this is not proof of absence.":
      f.key==="hndl"&&f.detail==="Nothing exposed to harvest-now-decrypt-later adversaries."?"No scored transit/key-exchange risk patterns were observed; exposure remains unverified.":
      f.key==="effort"&&f.detail==="No migration work required."?"No scored findings to prioritize; migration need remains unverified.":
      f.key==="effort"?f.detail.replace(" to replace across "," to review across "):f.detail})),
    hndl:{...value.hndl,note:value.hndl.note==="No exposed cryptography."?"No scored exposure patterns observed; deployed exposure remains unverified.":
      value.hndl.note==="Share of risk that a store-now-decrypt-later adversary can exploit today."?"Share of weighted static risk patterns in transit/key-exchange categories; actual exposure is unverified.":value.hndl.note},
    effort:{...value.effort,note:value.effort.note.replace(" need replacement."," were observed for review.")}};
}

// ---------------------------------------------------------------- engine

export function buildQuantumScore(
  findings: Finding[],
  totalFiles: number,
  agility: PqcAgility = { filesWithPqc: 0, signals: [] }
): QuantumScoreReport {
  // AES source inventory and classical handling flags do not change PQ readiness.
  findings = findings.filter(finding => !finding.dataFlow?.aes);
  const totalFindings = findings.length;

  // ---- group by unique algorithm ------------------------------------
  const byAlgorithm = new Map<string, { rule: DetectionRule; count: number }>();
  const fileSet = new Set<string>();
  for (const f of findings) {
    fileSet.add(f.file);
    const entry = byAlgorithm.get(f.rule.name);
    if (entry) entry.count++;
    else byAlgorithm.set(f.rule.name, { rule: f.rule, count: 1 });
  }

  // ---- factor 1: algorithmic risk ------------------------------------
  let algorithmDeduction = 0;
  for (const { rule, count } of byAlgorithm.values()) {
    const base = SEVERITY_BASE[rule.severity];
    const amplification = 1 + 0.08 * Math.min(count - 1, 12);
    algorithmDeduction += Math.min(base * amplification, base * 2);
  }
  const algorithmsScore = totalFindings === 0 ? 100 : clamp(100 - Math.min(100, algorithmDeduction));

  // ---- factor 2: HNDL exposure ---------------------------------------
  let totalWeighted = 0;
  let hndlWeighted = 0;
  for (const f of findings) {
    const w = SEVERITY_WEIGHT[f.rule.severity];
    totalWeighted += w;
    hndlWeighted += HNDL_CATEGORIES.has(f.rule.category) ? w : w * 0.15;
  }
  const hndlRatio = totalWeighted === 0 ? 0 : hndlWeighted / totalWeighted;
  const hndlScore = clamp(Math.round(100 - 100 * hndlRatio));
  const hndlLevel: Level =
    hndlScore >= 80 ? "Low" : hndlScore >= 60 ? "Moderate" : hndlScore >= 35 ? "Elevated" : "Severe";

  // ---- factor 3: migration urgency ------------------------------------
  let earliest: number | null = null;
  let earliestName = "";
  for (const { rule } of byAlgorithm.values()) {
    const y = parseEarliestDeadline(rule.migrationDeadline);
    if (y !== null && (earliest === null || y < earliest)) {
      earliest = y;
      earliestName = rule.name;
    }
  }
  const yearsLeft = earliest === null ? null : earliest - CURRENT_YEAR;
  const urgencyScoreVal = totalFindings === 0 ? 100 : urgencyScore(yearsLeft);
  const urgencyNote =
    earliest === null
      ? "No explicit regulatory deadlines found in rule metadata for the detected algorithms."
      : yearsLeft !== null && yearsLeft <= 0
        ? `Earliest NIST/IETF deadline (${earliest}) for ${earliestName} has already passed — immediate remediation expected.`
        : `Earliest NIST/IETF deadline is ${earliest} (${yearsLeft} year${yearsLeft === 1 ? "" : "s"} left) for ${earliestName}.`;

  // ---- factor 4: crypto-agility ---------------------------------------
  // Preserve the pre-reference baseline and report shape. Even executable-looking
  // source text cannot prove active deployment, compatibility or protection.
  const agilityScore = totalFindings === 0 ? 100 : 40;
  const agilityDetail =
    agility.signals.length > 0
      ? `Unverified PQC/hybrid text references (${[...agility.signals].slice(0, 4).join(", ")}${agility.signals.length > 4 ? ", …" : ""}). Comments, TODOs and other text do not establish active use and earn no readiness credit.`
      : "Source text provides no verified crypto-agility evidence; no PQC readiness credit is awarded.";

  // ---- factor 5: remediation effort ------------------------------------
  const uniqueCount = byAlgorithm.size;
  const filesAffected = fileSet.size;
  const effortScore = totalFindings === 0 ? 100 : clamp(100 - (uniqueCount * 7 + filesAffected * 3));
  const effortLevel: Level =
    effortScore >= 80 ? "Low" : effortScore >= 55 ? "Medium" : effortScore >= 30 ? "High" : "Very High";

  // ---- composite --------------------------------------------------------
  const factors: ScoreFactor[] = [
    {
      key: "algorithms",
      label: "Algorithmic Risk",
      score: algorithmsScore,
      weight: FACTOR_WEIGHTS.algorithms,
      detail:
        totalFindings === 0
          ? "No scored algorithm patterns were observed in the inspected scope; this is not proof of absence."
          : `${uniqueCount} unique legacy algorithm${uniqueCount === 1 ? "" : "s"} across ${totalFindings} occurrence${totalFindings === 1 ? "" : "s"}.`,
    },
    {
      key: "hndl",
      label: "HNDL Exposure",
      score: hndlScore,
      weight: FACTOR_WEIGHTS.hndl,
      detail:
        totalFindings === 0
          ? "No scored transit/key-exchange risk patterns were observed; exposure remains unverified."
          : `${Math.round(hndlRatio * 100)}% of weighted risk sits in transit/key-exchange paths vulnerable to harvest-now-decrypt-later attacks.`,
    },
    {
      key: "urgency",
      label: "Migration Urgency",
      score: urgencyScoreVal,
      weight: FACTOR_WEIGHTS.urgency,
      detail: totalFindings === 0 ? "No deadlines to track." : urgencyNote,
    },
    {
      key: "agility",
      label: "Crypto-Agility",
      score: agilityScore,
      weight: FACTOR_WEIGHTS.agility,
      detail: totalFindings === 0
        ? `Baseline for no scored findings; runtime crypto-agility is unverified. ${agilityDetail}`
        : agilityDetail,
    },
    {
      key: "effort",
      label: "Remediation Effort",
      score: effortScore,
      weight: FACTOR_WEIGHTS.effort,
      detail:
        totalFindings === 0
          ? "No scored findings to prioritize; migration need remains unverified."
          : `${uniqueCount} algorithm${uniqueCount === 1 ? "" : "s"} to review across ${filesAffected} of ${totalFiles || filesAffected} file${(totalFiles || filesAffected) === 1 ? "" : "s"}.`,
    },
  ];

  const score = clamp(
    Math.round(factors.reduce((acc, f) => acc + f.score * f.weight, 0))
  );

  const band = GRADE_BANDS.find((b) => score >= b.min)!;

  // ---- breakdowns ---------------------------------------------------------
  const catMap = new Map<string, CategoryRisk>();
  for (const f of findings) {
    const c = catMap.get(f.rule.category) ?? {
      category: f.rule.category,
      findings: 0,
      uniqueAlgorithms: 0,
      riskPoints: 0,
    };
    c.findings++;
    c.riskPoints += SEVERITY_WEIGHT[f.rule.severity];
    catMap.set(f.rule.category, c);
  }
  // unique algorithms per category
  const catAlgos = new Map<string, Set<string>>();
  for (const f of findings) {
    const s = catAlgos.get(f.rule.category) ?? new Set<string>();
    s.add(f.rule.name);
    catAlgos.set(f.rule.category, s);
  }
  const byCategory = [...catMap.values()]
    .map((c) => ({ ...c, uniqueAlgorithms: catAlgos.get(c.category)?.size ?? 0 }))
    .sort((a, b) => b.riskPoints - a.riskPoints);

  const topRisks: TopRisk[] = [...byAlgorithm.values()]
    .sort((a, b) => {
      const r = SEVERITY_RANK[a.rule.severity] - SEVERITY_RANK[b.rule.severity];
      return r !== 0 ? r : b.count - a.count;
    })
    .slice(0, 5)
    .map(({ rule, count }) => ({
      name: rule.name,
      severity: rule.severity,
      category: rule.category,
      occurrences: count,
      deadline: rule.migrationDeadline,
    }));

  return {
    score,
    grade: band.grade,
    level: band.level,
    tone: band.tone,
    advice: band.advice,
    factors,
    byCategory,
    topRisks,
    hndl: {
      level: totalFindings === 0 ? "Low" : hndlLevel,
      note:
        totalFindings === 0
          ? "No scored exposure patterns observed; deployed exposure remains unverified."
          : "Share of weighted static risk patterns in transit/key-exchange categories; actual exposure is unverified.",
    },
    effort: {
      level: totalFindings === 0 ? "Low" : effortLevel,
      uniqueAlgorithms: uniqueCount,
      filesAffected,
      note: `${uniqueCount} algorithm${uniqueCount === 1 ? "" : "s"} across ${filesAffected} file${filesAffected === 1 ? "" : "s"} were observed for review.`,
    },
    urgency: { earliestDeadlineYear: earliest, note: urgencyNote },
    pqcSignals: agility.signals,
  };
}

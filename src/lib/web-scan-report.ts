import {projectClosureAdvice} from "./closure-policy";
import { readTlsSourceReport, tlsSourceGuidance, type TlsSourceReport } from "./source-tls-report";
import type { ScanResult } from "./crypto-rules";
import { discloseBrowserAesScope } from "./aes-disclosure";
import { buildQuantumScore, isQuantumScoreReport, normalizeQuantumScoreClaims } from "./quantum-score";
import type { WebScanCoverage, WebScanCoverageEntry, WebCoverageReason } from "./web-scan-coverage";

/** Coverage is absent in historical web JSON. Such reports are never promoted to complete. */
export type WebReportInput = Omit<ScanResult, "readiness"> & {
  readiness: ScanResult["readiness"] | null;
  coverage?: WebScanCoverage;
  sourceTls?:TlsSourceReport;
};

const reasons = [
  "line-length-limit", "regex-error", "unsupported-syntax", "syntax-error",
  "syntax-size-limit", "syntax-unavailable", "syntax-line-break-mismatch", "syntax-budget", "aes-binding-limit",
  "upload-read-error", "invalid-utf8", "empty-file",
] as const satisfies readonly WebCoverageReason[];

const modes = ["regex-only", "syntax", "syntax-fallback", "unscanned"] as const;
const severities = ["Critical", "High", "Medium"] as const;

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function count(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function inventory(result: unknown): Pick<ScanResult, "summary" | "findings"> | null {
  if (!record(result) || !record(result.summary) || !Array.isArray(result.findings)) return null;
  const { summary, findings } = result;
  if (![summary.totalFilesScanned, summary.totalFindings, summary.critical, summary.high, summary.medium].every(count) ||
      !Array.isArray(summary.uniqueAlgorithms) || !summary.uniqueAlgorithms.every(name => typeof name === "string")) return null;
  const ruleStrings = ["name", "pattern", "category", "recommendation", "explanation", "fixedExample",
    "realWorldAttack", "migrationDeadline", "commonLocation", "communityConsensus", "businessRisk", "detectionConfidence"];
  for (const finding of findings) {
    if (!record(finding) || !record(finding.rule) || typeof finding.file !== "string" ||
        typeof finding.id !== "string" || typeof finding.matchedText !== "string" ||
        typeof finding.explanation !== "string" || !count(finding.line) || finding.line === 0) return null;
    const rule = finding.rule;
    if (!severities.some(severity => rule.severity === severity) ||
        !ruleStrings.every(key => typeof rule[key] === "string")) return null;
  }
  // A semantic report can arrive through a transport other than this route.
  // Re-project such data before UI and export; malformed typed rows fail closed.
  let safeFindings = findings as ScanResult["findings"];
  if (Object.hasOwn(result,"sourceTls") || safeFindings.some(finding => Boolean(finding.dataFlow?.aes) || finding.rule.name === "AES API")) {
    if (!inventoryCountsAgree({summary: summary as ScanResult["summary"], findings: safeFindings})) return null;
    const inputs = new Map<string, number>();
    const projected: ScanResult["findings"] = [];
    for (const [index, finding] of safeFindings.entries()) {
      if (!inputs.has(finding.file)) inputs.set(finding.file, inputs.size + 1);
      const ordinal = Object.hasOwn(result,"sourceTls") ? Number(finding.file.match(/^Input ([1-9][0-9]*)$/)?.[1]) : inputs.get(finding.file)!;
      if (!Number.isSafeInteger(ordinal) || ordinal<1) return null;
      const safe = discloseBrowserAesScope(finding, index + 1, ordinal);
      if (!safe) return null;
      projected.push(safe);
    }
    safeFindings = projected;
    return { summary: {
      totalFilesScanned: summary.totalFilesScanned as number, totalFindings: summary.totalFindings as number,
      critical: summary.critical as number, high: summary.high as number, medium: summary.medium as number,
      uniqueAlgorithms: [...new Set(projected.map(finding => finding.rule.name))],
    }, findings: safeFindings.map(projectClosureAdvice) };
  }
  // Keep structurally safe legacy inventory even if its totals or coverage are inconsistent.
  return { summary: summary as ScanResult["summary"], findings: safeFindings.map(projectClosureAdvice) };
}

function inventoryCountsAgree(result: Pick<ScanResult, "summary" | "findings">): boolean {
  const { summary, findings } = result;
  if (summary.totalFindings !== findings.length) return false;
  const bySeverity = { Critical: 0, High: 0, Medium: 0 };
  const names = new Set<string>();
  for (const { rule } of findings) {
    bySeverity[rule.severity]++;
    names.add(rule.name);
  }
  return summary.critical === bySeverity.Critical && summary.high === bySeverity.High &&
    summary.medium === bySeverity.Medium && names.size === summary.uniqueAlgorithms.length &&
    names.size === new Set(summary.uniqueAlgorithms).size &&
    summary.uniqueAlgorithms.every(name => names.has(name));
}

/** Restrict exported coverage metadata to internally consistent, source-free fields. */
function checkedCoverage(value: unknown, scanned: number): WebScanCoverage | null {
  if (!record(value)) return null;
  const c = value;
  if (c.schemaVersion !== "1.0" || (c.status !== "complete" && c.status !== "partial") ||
      !count(c.inputsAttempted) || !count(c.inputsScanned) || !count(c.inputsUnscanned) ||
      !count(c.omittedLines) || c.inputsScanned !== scanned ||
      !Array.isArray(c.entries) || c.entries.length !== c.inputsAttempted ||
      c.inputsAttempted === 0 || c.inputsScanned + c.inputsUnscanned !== c.inputsAttempted) return null;

  const entries: WebScanCoverageEntry[] = [];
  const ids = { paste: new Set<number>(), upload: new Set<number>() };
  let unscanned = 0;
  let omitted = 0;
  let incomplete = 0;
  for (const entry of c.entries) {
    if (!record(entry) || (entry.input !== "upload" && entry.input !== "paste") || !count(entry.index) || entry.index === 0 ||
        (entry.status !== "complete" && entry.status !== "partial" && entry.status !== "unscanned") ||
        (entry.omittedLines !== null && !count(entry.omittedLines)) || !Array.isArray(entry.reasons)) return null;
    const mode = modes.find(mode => mode === entry.mode);
    if (!mode) return null;
    const codes: WebCoverageReason[] = [];
    for (const code of entry.reasons) {
      const reason = reasons.find(reason => reason === code);
      if (!reason || codes.includes(reason)) return null;
      codes.push(reason);
    }
    const done = entry.status === "complete";
    const unread = entry.status === "unscanned";
    if (done ? codes.length > 0 || entry.omittedLines !== 0 || mode === "syntax-fallback" : codes.length === 0) return null;
    if (entry.input === "paste" ? mode !== "regex-only" || entry.index !== 1 :
        (unread ? mode !== "unscanned" : mode !== "syntax" && mode !== "syntax-fallback")) return null;
    const readFailure = codes.includes("upload-read-error") || codes.includes("invalid-utf8");
    if (readFailure && !(entry.input === "upload" && unread)) return null;
    if ((entry.omittedLines === null) !== readFailure ||
        ((entry.omittedLines ?? 0) > 0) !== codes.includes("line-length-limit")) return null;
    const parserFallback = codes.some(code => ["unsupported-syntax", "syntax-error", "syntax-size-limit",
      "syntax-unavailable", "syntax-line-break-mismatch"].includes(code));
    if ((parserFallback && mode !== "syntax-fallback") ||
        (mode === "syntax-fallback" && !parserFallback && !codes.includes("line-length-limit")) ||
        ((codes.includes("syntax-budget") || codes.includes("aes-binding-limit")) && mode !== "syntax") ||
        (codes.includes("empty-file") && !unread)) return null;
    if (ids[entry.input].has(entry.index)) return null;
    ids[entry.input].add(entry.index);
    if (unread) unscanned++;
    if (!done) incomplete++;
    omitted += entry.omittedLines ?? 0;
    entries.push({ input: entry.input, index: entry.index, mode, status: entry.status, omittedLines: entry.omittedLines, reasons: codes });
  }
  if ([...ids.upload].some(index => index > ids.upload.size) || unscanned !== c.inputsUnscanned ||
      omitted !== c.omittedLines || (c.status === "complete") !== (incomplete === 0)) return null;
  return {
    schemaVersion: "1.0", status: c.status, inputsAttempted: c.inputsAttempted,
    inputsScanned: c.inputsScanned, inputsUnscanned: c.inputsUnscanned, omittedLines: c.omittedLines, entries,
  };
}

export function reportScope(result: unknown) {
  const inspected = inventory(result);
  let coverage = inspected && record(result) && inventoryCountsAgree(inspected)
    ? checkedCoverage(result.coverage, inspected.summary.totalFilesScanned) : null;
  const declaresTls=record(result) && Object.hasOwn(result,"sourceTls");
  const sourceTls=declaresTls ? readTlsSourceReport(result.sourceTls) : undefined;
  const uploads = new Map<number,WebScanCoverageEntry>(coverage?.entries.filter(entry=>entry.input === "upload").map(entry=>[entry.index,entry] as const));
  const eligibleTls = (entry: WebScanCoverageEntry | undefined) =>
    entry?.mode === "syntax" && entry.status !== "unscanned" && entry.omittedLines === 0;
  const findingEntry = (ordinal: number) => uploads.get(ordinal) ??
    (ordinal === uploads.size + 1 ? coverage?.entries.find(entry=>entry.input === "paste") : undefined);
  const validTls=!declaresTls || Boolean(coverage && sourceTls?.scope === "web-upload" && !sourceTls.projectGraph &&
    sourceTls.coverage.node.inputs <= [...uploads.values()].filter(eligibleTls).length &&
    sourceTls.observations.every(row=>row.invocation?.input === undefined && eligibleTls(uploads.get(row.input))) &&
    inspected?.findings.every(row=>{
      const entry = findingEntry(Number(row.file.slice(6)));
      return Boolean(entry && entry.status !== "unscanned");
    }));
  let readiness: ScanResult["readiness"] | null = null;
  if (coverage?.status === "complete") {
    const score = record(result) ? result.readiness : null;
    const protectedAes = inspected?.findings.some(finding => finding.dataFlow?.aes);
    const hasScoredFinding = inspected?.findings.some(finding => !finding.dataFlow?.aes && finding.assessment !== "inventory-only");
    // The model awards 100 only if there are no scored findings. Validate
    // report coherence without rescanning or reapplying date-sensitive scoring.
    if (isQuantumScoreReport(score) && (score.score !== 100) === hasScoredFinding) {
      readiness = (protectedAes || declaresTls) && inspected ? buildQuantumScore(inspected.findings.filter(finding=>finding.assessment !== "inventory-only"), inspected.summary.totalFilesScanned) : normalizeQuantumScoreClaims(score);
    }
    else coverage = null;
  }
  const status = coverage?.status ?? "unknown";
  const entryModes = modes.filter(mode => coverage?.entries.some(entry => entry.mode === mode));
  const reasonCodes = reasons.filter(reason => coverage?.entries.some(entry => entry.reasons.includes(reason)));
  const message = !validTls ? "Static TLS metadata is inconsistent; report withheld." : status === "complete"
    ? "Complete within the indicated analysis modes only; not evidence of runtime protection."
    : status === "partial"
      ? "Partial scan. Some work was omitted or used a fallback. Findings describe only inspected input; grade withheld."
      : "Coverage unknown. This report has missing, unsupported, or inconsistent coverage or score metadata; grade withheld.";
  return { inspected:validTls ? inspected : null, coverage:validTls ? coverage : null,
    readiness:validTls ? readiness : null, status:validTls ? status : "unknown", entryModes, reasonCodes, message,
    sourceTls:validTls ? sourceTls : undefined };
}

/** Browser transport boundary; never pass malformed inventory to a view or export. */
export function readWebReport(value: unknown): WebReportInput | null {
  const scope = reportScope(value);
  return scope.inspected && { ...scope.inspected, readiness: scope.readiness, coverage: scope.coverage ?? undefined,
    ...(scope.sourceTls ? {sourceTls:scope.sourceTls} : {}) };
}

export function buildWebJson(result: unknown) {
  const scope = reportScope(result);
  return {
    findings: scope.inspected?.findings ?? [], summary: scope.inspected?.summary ?? null,
    readiness: scope.readiness, coverage: scope.coverage, ...(scope.sourceTls ? {sourceTls:scope.sourceTls} : {}), coverageStatus: scope.status, coverageMessage: scope.message,
  };
}

export function buildWebCsv(result: unknown): string {
  const scope = reportScope(result);
  const coverage = scope.coverage;
  const cols = [
    "Record Type", "Coverage Schema", "Coverage Status", "Analysis Modes", "Coverage Reasons",
    "Inputs Attempted", "Inputs Scanned", "Inputs Unscanned", "Omitted Lines",
    "Coverage Note", "File", "Line", "Detected Algorithm", "Category", "Severity",
    "Matched Text", "Recommendation", "Real-World Attack", "Migration Deadline",
    "Common Location", "Business Risk", "Detection Confidence", "Bound AES Evidence", "Static TLS Evidence",
  ];
  const coverageCells = [
    coverage?.schemaVersion ?? "", scope.status, scope.entryModes.join(";"),
    scope.reasonCodes.join(";"), coverage?.inputsAttempted ?? "", coverage?.inputsScanned ?? "",
    coverage?.inputsUnscanned ?? "", coverage?.omittedLines ?? "", scope.message,
  ];
  const rows = [
    cols,
    ["coverage", ...coverageCells, ...Array<string>(14).fill("")],
    ...(scope.inspected?.findings ?? []).map(f => [
      "finding", ...coverageCells, f.file, f.line, f.rule.name, f.rule.category, f.rule.severity,
      f.matchedText, f.rule.recommendation, f.rule.realWorldAttack, f.rule.migrationDeadline,
      f.rule.commonLocation, f.rule.businessRisk, f.rule.detectionConfidence,
      f.dataFlow?.aes ? JSON.stringify(f.dataFlow.aes) : "", "",
    ]),
    ...(scope.sourceTls ? [
      ["static-tls-coverage", ...coverageCells, ...Array<string>(13).fill(""), JSON.stringify({
        coverage:scope.sourceTls.coverage,boundaries:scope.sourceTls.boundaries,
      })],
      ...scope.sourceTls.observations.map(row=>[
        "static-tls", ...coverageCells, "Input " + row.input, row.line, ...Array<string>(11).fill(""),
        JSON.stringify({...row,review:tlsSourceGuidance(row)}),
      ]),
    ] : []),
  ];
  return rows.map(row => row.map(v => '"' + String(v).replace(/"/g, '""') + '"').join(",")).join("\n");
}

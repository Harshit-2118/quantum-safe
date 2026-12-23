/** Local static inventory comparison. No output carries source, paths, IDs or reviews. */
import { DETECTION_RULES, AES_API_RULE, type Finding } from "./crypto-rules";
import { projectPrivateFlow } from "./private-flow";

import { comparisonReasons, tallyKeys, type Comparison, type Reason, type Tally, type Side } from "./comparison-types";
export { modes, comparisonReasons, tallyKeys, type Comparison } from "./comparison-types";


type Row = Pick<Finding, "line" | "column" | "dataFlow" | "assessment" | "sourceContext"> & {
  id: string; path: string; evidenceScope?: "metadata-only" | "source-bound"; algorithm: string;
};
type Common = { summary: { totalFindings: number; totalFilesScanned: number; incomplete: boolean } };
type Inventory = Common & { schemaVersion: "1.13"; inventory: { algorithm: string; occurrences: number;
    locations: Omit<Row, "algorithm">[] }[];
  provenance: { ruleSetVersion: string; toolVersion: string; findingIdVersion: string; projectIdentity: string;
    options: unknown; sourceFiles: { path: string }[] };
  syntaxAnalysis: { analyzerVersion: string; pythonAnalyzerVersion: string | null;
    files: { path: string; status: string }[] };
  coverage: { skipped: { path: string }[]; longLines: { path: string }[]; errors: { path: string }[] };
  sourceTls?: { scope: string; projectGraph?: unknown };
  python?: {runtime?: unknown; runtimeError?: unknown};
  tlsProbes?: unknown[];
};
type Restricted = Common & { schemaVersion: "1.0"; format: "quantumsafe-redacted"; toolVersion: string;
  inventory: { algorithm: string; occurrences: number; findings: { ordinal: number }[] }[] };
export type ComparisonInput = Inventory | Restricted;

const ruleCatalog = new Map([...DETECTION_RULES, AES_API_RULE].map(rule => [rule.name, rule]));
function checkedSide(report: ComparisonInput): Side {
  const names = new Set<string>(), ordinals = new Set<number>();
  let observations = 0;
  for (const bucket of report.inventory) {
    if (!ruleCatalog.has(bucket.algorithm) || names.has(bucket.algorithm)) throw new Error("unsupported inventory bucket");
    names.add(bucket.algorithm);
    const count = "locations" in bucket ? bucket.locations.length : bucket.findings.length;
    if (count !== bucket.occurrences || !count) throw new Error("inconsistent occurrences");
    if ("findings" in bucket) for (const site of bucket.findings) {
      if (ordinals.has(site.ordinal)) throw new Error("duplicate restricted ordinal");
      ordinals.add(site.ordinal);
    }
    observations += count;
  }
  if (observations !== report.summary.totalFindings || (ordinals.size > 0 &&
      [...ordinals].some(n => n < 1 || n > observations))) throw new Error("inconsistent inventory totals");
  return { observations, algorithms: names.size, filesScanned: report.summary.totalFilesScanned, incomplete: report.summary.incomplete };
}
const canonical = (v: unknown): string => {
  if (Array.isArray(v)) return "[" + v.map(canonical).join(",") + "]";
  if (v !== null && typeof v === "object") return "{" + Object.entries(v)
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([k, value]) => JSON.stringify(k) + ":" + canonical(value)).join(",") + "}";
  return JSON.stringify(v) ?? "null";
};
const setOptions = (v: unknown) => Object.fromEntries(Object.entries(v as Record<string, unknown>)
  .map(([k, value]) => [k, Array.isArray(value) ? [...new Set(value)].sort() : value]));
const profile = (report: Inventory): string => {
  const scopes = new Set(report.inventory.flatMap(item => item.locations.map(row => row.evidenceScope ?? "unknown")));
  if (scopes.size === 1 && !scopes.has("unknown")) return [...scopes][0];
  if (scopes.size === 0) {
    if (report.sourceTls) return "metadata-only";
    if (report.provenance.sourceFiles.length) return "source-bound";
  }
  return "unknown";
};
function lines(report: Inventory): Row[] {
  return report.inventory.flatMap(({ algorithm, locations }) => locations.map(location => ({ ...location, algorithm })));
}
function key(row: Row): string {
  // No report ID (including source-bound IDs derived from source text) is
  // used. This key says only that a catalog observation occupies a site.
  return JSON.stringify([row.path, row.line, row.column ?? null, row.algorithm]);
}
function evidence(row: Row): string | undefined {
  let projected;
  if (row.dataFlow) {
    const rule = ruleCatalog.get(row.algorithm);
    if (!rule) return undefined;
    projected = projectPrivateFlow({rule, assessment: row.assessment, dataFlow:row.dataFlow} as Finding);
    if (!projected) return undefined;
  }
  const rawKind = row.sourceContext?.kind;
  const context = rawKind && ["comment","docstring","import","call","resolved-call","identifier","string","code"].includes(rawKind) ? rawKind : null;
  if (!projected) return canonical([row.assessment, context, null]);
  const { evidence: _trace, ...facts } = projected;
  // Closed scanner fields only. Warning text, source traces and source-derived
  // hashes are never examined for continuity or exported in the comparison.
  return canonical([row.assessment, context, facts]);
}
function indexRows(rows: Row[]) {
  const indexed = new Map<string, Row[]>();
  for (const row of rows) {
    const k = key(row);
    const bucket = indexed.get(k);
    if (bucket) bucket.push(row); else indexed.set(k, [row]);
  }
  return indexed;
}
function coverage(report: Inventory) {
  const files = new Set(report.provenance.sourceFiles.map(x => x.path));
  if (files.size !== report.provenance.sourceFiles.length) throw new Error("ambiguous source manifest");
  const syntax = new Map(report.syntaxAnalysis.files.map(x => [x.path, x.status]));
  if (syntax.size !== report.syntaxAnalysis.files.length) throw new Error("ambiguous syntax manifest");
  const omitted = new Set([...report.coverage.skipped, ...report.coverage.errors, ...report.coverage.longLines].map(x => x.path));
  return { files, syntax, omitted };
}

/** Inputs must first pass the existing Ajv/schema and cross-record validators. */
export function compareReports(previous: ComparisonInput, next: ComparisonInput): Comparison {
  if (previous.schemaVersion !== next.schemaVersion) throw new Error("incompatible report formats");
  const before = checkedSide(previous), after = checkedSide(next);
  const counts: Tally = { appeared:0, persisted:0, changedEvidence:0, metadataMatch:0, metadataChanged:0,
    noLongerObserved:0, unmatchedBefore:before.observations, unmatchedAfter:after.observations };
  const reasons = new Set<Reason>();
  const result = (mode: Comparison["mode"]): Comparison => ({
    schemaVersion:"1.0", format:"quantumsafe-comparison", mode, reasons:comparisonReasons.filter(reason => reasons.has(reason)),
    before, after, counts, observationDelta:after.observations - before.observations,
  });
  if (before.incomplete) reasons.add("partial-before");
  if (after.incomplete) reasons.add("partial-after");
  if (!before.incomplete && after.incomplete) reasons.add("coverage-lost");
  if (previous.schemaVersion === "1.0" && next.schemaVersion === "1.0") {
    reasons.add("restricted-input");
    if (previous.toolVersion !== next.toolVersion) reasons.add("different-rules-or-tool");
    return result("aggregate");
  }
  if (previous.schemaVersion !== "1.13" || next.schemaVersion !== "1.13") throw new Error("unsupported format");
  const a = previous.provenance, b = next.provenance, aProfile = profile(previous), bProfile = profile(next);
  if (a.projectIdentity !== b.projectIdentity) reasons.add("different-project");
  if (a.ruleSetVersion !== b.ruleSetVersion || a.toolVersion !== b.toolVersion || a.findingIdVersion !== b.findingIdVersion)
    reasons.add("different-rules-or-tool");
  if (canonical(setOptions(a.options)) !== canonical(setOptions(b.options)) ||
      previous.syntaxAnalysis.analyzerVersion !== next.syntaxAnalysis.analyzerVersion ||
      previous.syntaxAnalysis.pythonAnalyzerVersion !== next.syntaxAnalysis.pythonAnalyzerVersion ||
      !!previous.sourceTls !== !!next.sourceTls || !!previous.sourceTls?.projectGraph !== !!next.sourceTls?.projectGraph)
    reasons.add("different-scan-configuration");
  if (aProfile !== bProfile) reasons.add("different-evidence-profile");
  if (aProfile === "unknown" || bProfile === "unknown") reasons.add("unknown-evidence-profile");
  if (aProfile === "metadata-only" || bProfile === "metadata-only") reasons.add("opaque-metadata-identity");
  if ([previous,next].some(report => report.python?.runtime || report.python?.runtimeError || report.tlsProbes?.length))
    reasons.add("runtime-evidence-uncompared");
  if (reasons.size) return result("aggregate");

  const prior = indexRows(lines(previous)), later = indexRows(lines(next));
  const ca = coverage(previous), cb = coverage(next);
  const soloA: Row[] = [], soloB: Row[] = [];
  const shared = (row: Row) => {
    const status = ca.syntax.get(row.path);
    const lexical = status === "unsupported-language" && !/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(row.path) &&
      (!/\.py$/i.test(row.path) || previous.syntaxAnalysis.pythonAnalyzerVersion === null);
    return ca.files.has(row.path) && cb.files.has(row.path) && !ca.omitted.has(row.path) &&
      !cb.omitted.has(row.path) && status === cb.syntax.get(row.path) && (status === "parsed" || lexical);
  };
  const pathsDifferent = (ca.files.size !== cb.files.size || [...ca.files].some(file => !cb.files.has(file)));
  if (pathsDifferent) reasons.add("unmatched-source-scope");
  for (const k of new Set([...prior.keys(), ...later.keys()])) {
    const first = prior.get(k) ?? [], second = later.get(k) ?? [];
    if (first.length > 1 || second.length > 1) {
      reasons.add("ambiguous-sites");
      continue;
    }
    if (!first.length) { soloB.push(second[0]); continue; }
    if (!second.length) { soloA.push(first[0]); continue; }
    if (!shared(first[0])) { reasons.add("unmatched-source-scope"); continue; }
    const ae = evidence(first[0]), be = evidence(second[0]);
    if (ae === undefined || be === undefined) { reasons.add("unknown-evidence"); continue; }
    const category = ae === be ? "persisted" : "changedEvidence";
    counts[category]++;
    counts.unmatchedBefore--;
    counts.unmatchedAfter--;
  }
  const family = (row: Row) => JSON.stringify([row.path,row.algorithm]);
  const beforeSolo = new Set(soloA.map(family)), afterSolo = new Set(soloB.map(family));
  // A different-coordinate observation is not a match, even if its rule agrees.
  // Opposite unmatched observations on a path could reflect moved lines.
  for (const [rows, opposite, category, remainder] of [
    [soloA, afterSolo, "noLongerObserved", "unmatchedBefore"],
    [soloB, beforeSolo, "appeared", "unmatchedAfter"],
  ] as const) {
    for (const row of rows) {
      if (opposite.has(family(row))) { reasons.add("possible-movement"); continue; }
      if (!shared(row)) { reasons.add("unmatched-source-scope"); continue; }
      counts[category]++;
      counts[remainder]--;
    }
  }
  return result("sites");
}

export function comparisonText(result: Comparison): string {
  const out = ["QuantumSafe report comparison (" + result.mode + ")",
    "Observations: " + result.before.observations + " before, " + result.after.observations + " after.",
    "Algorithm buckets: " + result.before.algorithms + " before, " + result.after.algorithms + " after."];
  for (const name of tallyKeys) out.push(name + ": " + result.counts[name]);
  if (result.reasons.length) out.push("Limitations: " + result.reasons.join(", ") + ".");
  out.push("Static observations only. Not observed does not mean fixed. No decision is transferred.");
  return out.join("\n") + "\n";
}

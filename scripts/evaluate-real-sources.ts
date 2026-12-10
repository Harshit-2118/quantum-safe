import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import manifest from "../tests/real-sources/manifest.json";
import { scanText } from "../src/lib/scanner";
import { annotateSource } from "../src/lib/source-context";
import { annotatePython } from "../src/lib/python-source-context";
import type { JavaScriptFlowSummary } from "../src/lib/javascript-flow";
import { DETECTION_RULES, type Finding } from "../src/lib/crypto-rules";

type Site = { line: number; algorithm: string; assessment: string | undefined;
  context: string | undefined; staticFlow: boolean; rules: string[];
  callChains?: NonNullable<Finding["dataFlow"]>["callChains"] };
type EvaluatedCase = { id: string; sourceUrl: string; language: string; sha256: string;
  lines: number; operations: { line: number; algorithm: string; purpose: string; discovered: boolean }[];
  findingSites: Site[]; nonOperationSites: Site[]; parserVersion: string | undefined;
  analyzerVersion: string | undefined; pythonFlow: { resolvedCalls: number; unresolvedCalls: number;
    skippedCalls: Record<string, number>; limitReached: boolean } | null; javascriptFlow: JavaScriptFlowSummary | null };

async function main() {
  const cases: EvaluatedCase[] = [];
  for (const entry of manifest.cases) {
    const bytes = readFileSync(path.join("tests/real-sources", entry.file));
    const blob = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
    assert.equal(blob, entry.gitBlobSha, entry.id + ": upstream source bytes changed");
    const content = bytes.toString("utf8");
    const raw = scanText(content, entry.file);
    const analyzed: { status: string; findings: Finding[]; flowSummary?: JavaScriptFlowSummary } = entry.file.endsWith(".py")
      ? await annotatePython(content, process.env.QS_TEST_PYTHON || "python", raw, entry.file)
      : annotateSource(content, entry.file, raw);
    assert.equal(analyzed.status, "parsed", entry.id + ": analyzer incomplete");
    const grouped = new Map<string, Site>();
    for (const f of analyzed.findings) {
      const algorithm = f.rule.name.replace(/^(?:Python hashlib |Node crypto )/, "")
        .replace(/^md5$/, "MD5").replace(/^sha1$/, "SHA-1");
      const key = `${f.line}:${algorithm}`;
      const previous = grouped.get(key);
      grouped.set(key, { line: f.line, algorithm, assessment: previous?.assessment === "needs-review" ? previous.assessment : f.assessment,
        context: previous?.staticFlow ? previous.context : f.sourceContext?.kind,
        staticFlow: Boolean(f.dataFlow) || Boolean(previous?.staticFlow),
        callChains: f.dataFlow?.callChains || previous?.callChains,
        rules: [...new Set([...(previous?.rules || []), f.rule.name])] });
    }
    const sites = [...grouped.values()];
    const operations = entry.operations.map(o => ({ ...o,
      discovered: sites.some(s => s.line === o.line && s.algorithm === o.algorithm) }));
    const flow = analyzed.flowSummary;
    cases.push({ id: entry.id, sourceUrl: entry.sourceUrl, language: entry.file.endsWith(".py") ? "Python" : "JavaScript/TypeScript",
      sha256: createHash("sha256").update(bytes).digest("hex"), lines: content.trimEnd().split("\n").length,
      parserVersion: analyzed.findings[0]?.sourceContext?.parserVersion,
      analyzerVersion: analyzed.findings[0]?.sourceContext?.analyzerVersion,
      pythonFlow: entry.file.endsWith(".py") && flow ? { resolvedCalls: flow.resolvedCalls, unresolvedCalls: flow.unresolvedCalls,
        skippedCalls: flow.skippedCalls, limitReached: flow.limitReached } : null,
      javascriptFlow: !entry.file.endsWith(".py") && flow ? flow : null,
      operations, findingSites: sites,
      nonOperationSites: sites.filter(s => !operations.some(o => o.line === s.line && o.algorithm === s.algorithm)) });
  }
  const operations = cases.flatMap(c => c.operations);
  const discovered = operations.filter(o => o.discovered).length;
  if (process.argv.includes("--check")) {
    assert.equal(discovered, operations.length, "Regression in selected real-source operation discovery");
    for (const entry of cases.filter(c => c.language === "JavaScript/TypeScript"))
      assert(entry.operations.every(o => entry.findingSites.some(s => s.line === o.line && s.algorithm === o.algorithm && s.staticFlow)),
        entry.id + ": regression in real-source JS/TS binding resolution");
    for (const entry of manifest.cases) for (const operation of entry.operations)
      if ("expectedCallerLine" in operation) assert(cases.find(c => c.id === entry.id)?.findingSites.some(site =>
        site.line === operation.line && site.algorithm === operation.algorithm &&
        site.callChains?.some(chain => chain.some(edge => edge.line === operation.expectedCallerLine))),
        entry.id + ": missing expected cross-function caller evidence");
  }
  const report = { schemaVersion: 1, labelStatus: manifest.labelStatus, scope: manifest.scope,
    rulesSha256: createHash("sha256").update(JSON.stringify(DETECTION_RULES)).digest("hex"),
    metrics: { files: cases.length, repositories: manifest.cases.length,
      labeledOperations: operations.length, discoveredOperations: discovered,
      missedOperations: operations.length - discovered, selectedOperationRecall: discovered / operations.length,
      precision: null, falseMigrationRecommendations: null, independentAccuracy: null },
    perLanguage: [...new Set(cases.map(c => c.language))].map(language => {
      const labeled = cases.filter(c => c.language === language).flatMap(c => c.operations);
      return { language, labeledOperations: labeled.length, discoveredOperations: labeled.filter(o => o.discovered).length };
    }),
    limitations: ["Labels were proposed by the implementing agent, not an independent reviewer.",
      "Selected digest/HMAC algorithm-site labels in five source files are not representative of repository or language accuracy.",
      "Non-operation sites include legitimate references; they are not automatically false positives.",
      "Python flow counters expose reported skips/limits; zero unresolved calls does not establish complete traversal or resolution.",
      "Review routing, recommendations and runtime protection are not scored by this benchmark."], cases };
  const output = process.argv.indexOf("--output");
  if (output >= 0) {
    assert(process.argv[output + 1], "--output needs a file path");
    writeFileSync(process.argv[output + 1], JSON.stringify(report, null, 2) + "\n");
  }
  console.log(JSON.stringify({ metrics: report.metrics, perLanguage: report.perLanguage,
    labelStatus: report.labelStatus, scope: report.scope, output: output >= 0 ? process.argv[output + 1] : null }, null, 2));
}
main().catch(error => { console.error(error); process.exitCode = 1; });

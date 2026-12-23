import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import type { WebScanResult } from "../src/lib/web-scan-coverage";
import { aggregateResults, scanText } from "../src/lib/scanner";
import { buildQuantumScore, detectPqcSignals, type QuantumScoreReport } from "../src/lib/quantum-score";

const source = "key = RSA.generate(2048)";
const referenceCases = [
  ["Python TODO", "# TODO: try ML-KEM-768 later"],
  ["Python comment", "# PQC and post-quantum migration planned"],
  ["JS TODO", "// TODO: try ML-KEM-768 later"],
  ["Block comment", "/* ML-KEM-768 and ML-DSA-65 are planned */"],
  ["Multiline comment", "/*\nTODO: Kyber and Dilithium\n*/"],
  ["Docstring", '"""Example: ML-KEM-768, not implemented."""'],
  ["Documentation", "# Roadmap\nUse ML-KEM-768 in a future release."],
  ["String literal", 'message = "TODO: support ML-KEM-768"'],
  ["Configuration text", 'planned_algorithm = "ML-KEM-768"'],
  ["Executable-looking text", 'configure("ML-KEM-768")'],
  ["Mixed case", "// todo: ml-kem-768 and POST-QUANTUM"],
  ["Repeated mentions", "# TODO: ML-KEM-768 ML-DSA-65\n".repeat(100)],
] as const;

function scoreValues(report: QuantumScoreReport) {
  return { score: report.score, grade: report.grade, level: report.level,
    tone: report.tone, advice: report.advice,
    factors: report.factors.map(({ key, score, weight }) => ({ key, score, weight })) };
}

function assertUncredited(report: QuantumScoreReport, baseline: QuantumScoreReport, name: string) {
  assert.deepEqual(scoreValues(report), scoreValues(baseline), name);
  const detail = report.factors.find(factor => factor.key === "agility")!.detail;
  assert.match(detail, /unverified/i, name);
  assert.match(detail, /no readiness credit|no PQC readiness credit/i, name);
  assert.doesNotMatch(detail, /escape hatch exists|maximally agile|usage detected/i, name);
}

async function webScan(text?: string, files: { name: string; content: string }[] = []) {
  const form = new FormData();
  if (text !== undefined) form.set("text", text);
  for (const file of files) form.append("files", new File([file.content], file.name));
  const response = await POST(new NextRequest("http://localhost/api", { method: "POST", body: form }));
  assert.equal(response.status, 200);
  return await response.json() as WebScanResult;
}

function scored(report: WebScanResult): QuantumScoreReport {
  assert.equal(report.coverage.status, "complete");
  assert(report.readiness, "complete scope should preserve the scoring calculation");
  return report.readiness;
}

async function main() {
  const findings = scanText(source, "app.py");
  assert.equal(findings.length, 1, "Regression fixture must contain a scored RSA finding");
  const baseline = buildQuantumScore(findings, 1);
  const emptyBaseline = buildQuantumScore([], 1);
  for (const [name, text] of referenceCases) {
    const signals = detectPqcSignals(text);
    assert(signals.length > 0, name + ": reference metadata must remain visible");
    const references = { filesWithPqc: 1, signals };
    const report = buildQuantumScore(findings, 1, references);
    assertUncredited(report, baseline, name);
    assert.deepEqual(report.pqcSignals, signals, name);
    assertUncredited(buildQuantumScore([], 1, references), emptyBaseline, name + ": no findings");
    assertUncredited(aggregateResults(scanText(source + "\n" + text, "app.py"), 1, references).readiness,
      aggregateResults(findings, 1).readiness, name + ": scanner pipeline");
  }
  assertUncredited(buildQuantumScore(findings, 1, {
    filesWithPqc: Number.MAX_SAFE_INTEGER, signals: Array(100).fill("ML-KEM-768"),
  }), baseline, "Untrusted reference counts cannot grant credit");

  const pastedBaseline = await webScan(source);
  for (const [name, text] of referenceCases) {
    const report = await webScan(source + "\n" + text);
    assertUncredited(scored(report), scored(pastedBaseline), name + ": pasted web input");
    assert.deepEqual(scored(report).pqcSignals, detectPqcSignals(text), name);
  }
  // Syntax-supported uploads still test that unverified references confer no credit.
  // A fallback now intentionally has no score and must state what was not analyzed.
  const jsSource = "const key = RSA.generate(2048);";
  const uploadBaseline = await webScan(undefined, [{ name: "app.js", content: jsSource }]);
  for (const name of ["notes.js", "roadmap.mjs", "future.ts", "future.tsx", "settings.cjs"]) {
    const report = await webScan(undefined, [{ name: "app.js", content: jsSource },
      { name, content: "// TODO: try ML-KEM-768 later" }]);
    assertUncredited(scored(report), scored(uploadBaseline), name + ": separate uploaded reference");
    assert.equal(report.summary.totalFilesScanned, 2);
    assert(scored(report).pqcSignals.includes("ML-KEM-768"));
  }
  const mixed = await webScan("/* TODO: ML-DSA-65 */", [{ name: "app.js", content: jsSource }]);
  assertUncredited(scored(mixed), scored(uploadBaseline), "Mixed pasted and uploaded input");
  const unsupported = await webScan(undefined, [{ name: "source.py", content: source }]);
  assert.equal(unsupported.coverage.status, "partial");
  assert.equal(unsupported.coverage.entries[0].mode, "syntax-fallback");
  assert.equal(unsupported.readiness, null, "unsupported syntax cannot receive a score");
  const noFindings = await webScan("value = 1");
  const commentOnly = await webScan("# TODO: try ML-KEM-768 later");
  assertUncredited(scored(commentOnly), scored(noFindings), "Comment-only web input");
  assert.doesNotMatch(scored(commentOnly).advice, /already replaced|stays quantum-safe/i);

  // CLI exposes inventory references, not a readiness score. Keep its schema and
  // findings intact while making the lack of protection credit explicit.
  const fixture = mkdtempSync(path.join(tmpdir(), "qs-pqc-scoring-"));
  assert(path.resolve(fixture).startsWith(path.resolve(tmpdir()) + path.sep));
  try {
    writeFileSync(path.join(fixture, "app.py"), source + "\n# TODO: try ML-KEM-768 later\n");
    const result = spawnSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"),
      "scripts/cli.ts", fixture, "--format", "json"], { encoding: "utf8", timeout: 30000 });
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.schemaVersion, "1.13");
    assert.equal(report.summary.totalFindings, 1);
    assert(report.pqcSignals.some((item: { signals: string[] }) => item.signals.includes("ML-KEM-768")));
    assert(report.limitations.some((text: string) => /PQC.*unverified.*no readiness credit/i.test(text)));
    assert(!("readiness" in report), "Do not silently add a score to CLI inventory reports");
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
  console.log("PQC scoring regressions passed: 12 reference cases, direct/scanner/web paths, uploads, mixed input and CLI inventory.");
}

main().catch(error => { console.error(error); process.exitCode = 1; });

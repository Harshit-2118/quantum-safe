import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "../src/lib/source-context";
import { identifyFindings } from "../src/lib/cli-evidence";
import { scanText } from "../src/lib/scanner";

const prefix = 'import * as c from "node:crypto";\n';
const positives: [string, string, string][] = [
  ["import alias and constant chain", 'import {createHash as hash} from "node:crypto";\nconst a="m";\nconst b=a+"d5";\nconst make=hash;\nmake(b);', "MD5"],
  ["default import", 'import c from "crypto"; c.createHash("sha1");', "SHA-1"],
  ["call before reassignment", prefix + 'let f=c.createHash; f("md5"); f=custom;', "MD5"],
  ["namespace import", prefix + 'c.createHash("md5");', "MD5"],
  ["require namespace", 'const c=require("node:crypto"); c.createHash("md5");', "MD5"],
  ["require destructuring", 'const {createHash: hash}=require("crypto"); hash("md5");', "MD5"],
  ["namespace destructuring", prefix + 'const {createHash: hash}=c; hash("sha1");', "SHA-1"],
  ["member alias", prefix + 'const make=c.createHash; const name="m"+"d5"; make(name);', "MD5"],
  ["computed member", prefix + 'const member="create"+"Hash"; c[member]("md5");', "MD5"],
  ["one-shot hash", 'import {hash as digest} from "node:crypto"; digest("sha512", payload);', "SHA-512"],
  ["HMAC MD5", prefix + 'c.createHmac("md5", key);', "HMAC-MD5"],
  ["HMAC SHA1", prefix + 'c.createHmac("sha1", key);', "HMAC-SHA1"],
  ["HMAC SHA256 inventory", prefix + 'c.createHmac("sha256", key);', "HMAC-SHA256"],
  ["TS wrappers", prefix + 'const name=("sha512" as const) satisfies string; (c.createHash!)(name);', "SHA-512"],
  ["stable let binding", prefix + 'let name="md5"; c.createHash(name);', "MD5"],
  ["stable var capture", 'var c=require("crypto"); exports.run=function(){return c.createHash("md5")};', "MD5"],
  ["local require", 'function run(){const c=require("crypto");return c.createHash("md5")}', "MD5"],
  ["literal template", prefix + 'c.createHash(`md5`);', "MD5"],
  ["conditional call", prefix + 'if(flag) c.createHash("md5");', "MD5"],
  ["unicode CRLF", prefix.replace(/\n/g,"\r\n") + 'const marker="ðŸ™‚"; c.createHash("md5");', "MD5"],
];
const negatives: [string, string][] = [
  ["shadowed namespace", prefix + 'function run(c){return c.createHash("md5") }'],
  ["shadowed callable", 'import {createHash as f} from "crypto"; function run(f){f("md5")}'],
  ["hoisted local", prefix + 'function run(){c.createHash("md5"); var c=fake;}'],
  ["block TDZ", prefix + '{c.createHash("md5"); const c=fake;}'],
  ["catch binding", prefix + 'try {} catch(c){c.createHash("md5")}'],
  ["foreign module", 'import {createHash} from "./crypto"; createHash("md5");'],
  ["unbound lookalike", 'createHash("md5");'],
  ["shadowed require", 'function run(require){const c=require("crypto"); c.createHash("md5")}'],
  ["written require", 'require=custom; const c=require("crypto"); c.createHash("md5");'],
  ["type import", 'import type {createHash} from "crypto"; createHash("md5");'],
  ["type specifier", 'import {type createHash as f} from "crypto"; f("md5");'],
  ["type namespace", 'import type * as c from "crypto"; c.createHash("md5");'],
  ["call after reassignment", prefix + 'let f=c.createHash; f=custom; f("md5");'],
  ["reassigned algorithm", prefix + 'let name="md5"; name="sha1"; c.createHash(name);'],
  ["conditional assignment", prefix + 'let name="md5"; if(flag) name="sha1"; c.createHash(name);'],
  ["dynamic algorithm", prefix + 'c.createHash(chooseAlgorithm());'],
  ["computed non-string key", prefix + 'const member=c.createHash; c[member]("md5");'],
  ["invented digest spelling", prefix + 'c.createHash("m_d5");'],
  ["unsupported digest spelling", prefix + 'c.createHash("sha_1");'],
  ["conditional provider", 'const c=flag?require("crypto"):fake; c.createHash("md5");'],
  ["conditional var declaration", 'if(flag){var c=require("crypto")} c.createHash("md5");'],
  ["duplicate declarations", 'var c=require("crypto"); var c=fake; c.createHash("md5");'],
  ["default parameter", prefix + 'function run(f=c.createHash){f("md5")}'],
  ["direct mutation", prefix + 'c.createHash=custom; c.createHash("md5");'],
  ["aliased mutation", prefix + 'const other=c; other.createHash=custom; c.createHash("md5");'],
  ["parenthesized mutation", prefix + '(c.createHash)=custom; c.createHash("md5");'],
  ["destructured mutation", prefix + '({f:c.createHash}=custom); c.createHash("md5");'],
  ["computed mutation", prefix + 'c["createHash"]=custom; c.createHash("md5");'],
  ["delete member", prefix + 'delete c.createHash; c.createHash("md5");'],
  ["mutated assigned alias", prefix + 'let other; other=c; other.createHash=custom; c.createHash("md5");'],
  ["mutated reassigned provider", prefix + 'let other=""; other=c; other.createHash=custom; c.createHash("md5");'],
  ["mutated duplicate provider", prefix + 'var other=""; var other=c; other.createHash=custom; c.createHash("md5");'],
  ["mutated conditional provider", prefix + 'const other=flag?c:fake; other.createHash=custom; c.createHash("md5");'],
  ["escape to call", prefix + 'configure(c); c.createHash("md5");'],
  ["escape to object", prefix + 'const holder={c}; holder.c.createHash=custom; c.createHash("md5");'],
  ["escape to array", prefix + 'const holder=[c]; holder[0].createHash=custom; c.createHash("md5");'],
  ["escape to export", prefix + 'export const provider=c; c.createHash("md5");'],
  ["escape through export specifier", prefix + 'export {c as provider}; c.createHash("md5");'],
  ["escape through default export", prefix + 'export default c; c.createHash("md5");'],
  ["escape to return", prefix + 'function provider(){return c}; c.createHash("md5");'],
  ["eval uncertainty", prefix + 'eval(code); c.createHash("md5");'],
  ["dynamic with scope", 'var c=require("crypto"); with(other){c.createHash("md5")}'],
];

async function main() {
  const analyze = (source: string, file = "flow.ts") => {
    const result = annotateSource(source, file, scanText(source, file));
    assert.equal(result.status, "parsed", source);
    return result;
  };
  for (const [name, source, algorithm] of positives) {
    const result = analyze(source);
    const found = result.findings.filter(f => f.dataFlow);
    assert.equal(found.length, 1, name);
    assert.equal(found[0].rule.name, algorithm, name);
    assert.equal(found[0].dataFlow?.method, "bounded-javascript-static-bindings", name);
    assert(found[0].dataFlow?.evidence.some(e => e.kind === "import" || e.kind === "require"), name);
    assert.equal(result.flowSummary?.resolvedCalls, 1, name);
    assert.equal(result.flowSummary?.limitReached, false, name);
    if (["SHA-256", "SHA-512", "HMAC-SHA256"].includes(algorithm)) assert.equal(found[0].assessment, "inventory-only", name);
  }
  for (const [name, source] of negatives) {
    const raw = scanText(source, "flow.ts");
    const result = analyze(source);
    assert.equal(result.findings.filter(f => f.dataFlow).length, 0, name);
    assert.equal(result.findings.length, raw.length, name + ": preserve pattern fallback");
  }
  for (const extension of ["js", "jsx", "mjs", "cjs", "ts", "tsx", "mts", "cts"])
    assert.equal(analyze(prefix + 'c.createHash("md5");', "flow." + extension).flowSummary?.resolvedCalls, 1, extension);
  for (const extension of ["mjs", "mts"])
    assert.equal(analyze('const c=require("crypto"); c.createHash("md5");', "flow." + extension).flowSummary?.resolvedCalls, 0,
      "Do not assume CommonJS require in explicit ESM files");
  assert(analyze(prefix + 'if(flag)c.createHash("md5")').findings.some(f => f.dataFlow?.conditional));
  assert(analyze(prefix + 'c?.createHash?.("md5")').findings.some(f => f.dataFlow?.conditional));
  const hidden = positives[0][1];
  const enriched = analyze(hidden).findings;
  assert(enriched.some(f => f.line === 5 && f.dataFlow && f.rule.name === "MD5"));
  assert(!scanText(hidden, "flow.ts").some(f => f.line === 5));
  assert.deepEqual(identifyFindings(enriched, hidden), identifyFindings(analyze(hidden).findings, hidden));
  const literal = prefix + 'c.createHash("md5");';
  assert.deepEqual(identifyFindings(scanText(literal, "flow.ts"), literal).map(f => f.id),
    identifyFindings(analyze(literal).findings, literal).map(f => f.id), "Retained pattern IDs stay stable");
  const two = analyze(prefix + 'c.createHash("md5"); c.createHash("sha1");');
  assert.equal(two.flowSummary?.resolvedCalls, 2);
  const unknown = analyze(prefix + 'c.createHash(runtimeName); c.createHash("unsupported");');
  assert.equal(unknown.flowSummary?.skippedCalls["unknown-algorithm"], 1);
  assert.equal(unknown.flowSummary?.skippedCalls["unsupported-algorithm"], 1);
  // Never execute scanned source. Only the parser's AST and binding graph are used.
  analyze(prefix + 'throw new Error("DO NOT EXECUTE"); c.createHash("md5");');
  const limited = analyze(prefix + 'c.createHash("md5");\n' + 'unknown();\n'.repeat(2001));
  assert(limited.flowSummary?.limitReached);
  assert(limited.findings.every(f => !f.dataFlow), "Do not retain partial resolved evidence after a limit");
  assert.equal(limited.findings.length, scanText(prefix + 'c.createHash("md5");\n' + 'unknown();\n'.repeat(2001), "flow.ts").length);
  const manyNodes = analyze(prefix + 'void 0;\n'.repeat(18000));
  assert(manyNodes.flowSummary?.limitReached);
  assert.equal(manyNodes.flowSummary?.skippedCalls["node-limit"], 1);
  const form = new FormData();
  form.append("files", new File([hidden], "flow.ts"));
  const response = await POST(new NextRequest("http://localhost/api", { method: "POST", body: form }));
  assert.equal(response.status, 200);
  assert.deepEqual((await response.json()).findings, enriched, "Web uses the same source analysis");
  const fixture = mkdtempSync(path.join(tmpdir(), "qs-js-flow-"));
  assert(path.resolve(fixture).startsWith(path.resolve(tmpdir()) + path.sep));
  try {
    writeFileSync(path.join(fixture, "flow.ts"), hidden);
    const run = (...args: string[]) => spawnSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"),
      "scripts/cli.ts", fixture, "--format", "json", ...args], { encoding: "utf8", timeout: 30000 });
    const child = run();
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.schemaVersion, "1.13");
    assert.equal(report.syntaxAnalysis.analyzerVersion, SOURCE_CONTEXT_VERSION);
    assert.equal(report.syntaxAnalysis.files[0].flow.resolvedCalls, 1);
    assert(report.inventory.some((i: any) => i.locations.some((l: any) => l.line === 5 && l.dataFlow)));
    writeFileSync(path.join(fixture, "flow.ts"), prefix + 'c.createHash("md5");\n' + 'unknown();\n'.repeat(2001));
    const bounded = run();
    assert.equal(bounded.status, 2, bounded.stderr);
    assert(JSON.parse(bounded.stdout).summary.incomplete);
    writeFileSync(path.join(fixture, "flow.ts"), 'const broken=(; // MD5');
    const broken = run();
    assert.equal(broken.status, 2, broken.stderr);
    assert(JSON.parse(broken.stdout).summary.incomplete);
  } finally { rmSync(fixture, { recursive: true, force: true }); }
  console.log(`JS/TS binding regressions passed: ${positives.length} positive and ${negatives.length} negative cases, limits, stable evidence, web and CLI.`);
}
main().catch(error => { console.error(error); process.exitCode = 1; });

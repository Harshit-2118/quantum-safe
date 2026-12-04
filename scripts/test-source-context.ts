import assert from "node:assert/strict";
import { scanText } from "../src/lib/scanner";
import { annotateSource } from "../src/lib/source-context";
import { identifyFindings } from "../src/lib/cli-evidence";

const source = [
  "// MD5 is a historical algorithm",
  'import { createHash } from "node:crypto";',
  'const description = "MD5";',
  'const result = createHash("md5");',
  'const address = "http://example.com";',
  "/*",
  "MD5 example in a block comment",
  "*/",
  'const slashText = "literal // MD5";',
  'const pattern = /MD5\\/\\/example/;',
].join("\n");
const result = annotateSource(source, "app.ts", scanText(source, "app.ts"));
assert.equal(result.status, "parsed");
const md5 = result.findings.filter(finding => finding.rule.name === "MD5");
assert.equal(md5.find(item => item.line === 1)?.sourceContext?.kind, "comment");
assert.equal(md5.find(item => item.line === 1)?.assessment, "inventory-only");
assert.equal(md5.find(item => item.line === 7)?.assessment, "inventory-only");
assert.equal(md5.find(item => item.line === 3)?.sourceContext?.kind, "string");
assert.equal(md5.find(item => item.line === 3)?.assessment, "needs-review");
assert.equal(md5.find(item => item.line === 4)?.sourceContext?.kind, "call-argument");
assert.equal(md5.find(item => item.line === 4)?.assessment, "needs-review");
assert.equal(md5.find(item => item.line === 9)?.sourceContext?.kind, "string");
assert.equal(md5.find(item => item.line === 10)?.sourceContext?.kind, "code");
assert(md5.every(finding => finding.column && finding.column > 0));

const imported = 'import "crypto/md5";';
const importResult = annotateSource(imported, "app.ts", scanText(imported, "app.ts"));
assert(importResult.findings.length > 0);
assert(importResult.findings.every(item => item.sourceContext?.kind === "import" && item.assessment === "inventory-only"));
const broken = 'const value = (;\n// MD5';
const brokenResult = annotateSource(broken, "broken.ts", scanText(broken, "broken.ts"));
assert.equal(brokenResult.status, "parse-error");
assert(brokenResult.findings.every(item => item.assessment === "needs-review"));
const deep = "// MD5\nconst value = " + "(".repeat(20000) + "0" + ")".repeat(20000) + ";";
const deepResult = annotateSource(deep, "deep.ts", scanText(deep, "deep.ts"));
assert.equal(deepResult.status, "parse-error");
assert(deepResult.findings.length > 0);
assert(deepResult.findings.every(item => item.assessment === "needs-review"));
const huge = "// MD5\n" + " ".repeat(1024 * 1024);
assert.equal(annotateSource(huge, "large.js", scanText(huge, "large.js")).status, "size-limit");
const python = "# MD5";
assert.equal(annotateSource(python, "app.py", scanText(python, "app.py")).status, "unsupported-language");
assert.deepEqual(identifyFindings(scanText(python, "app.py"), python),
  identifyFindings(annotateSource(python, "app.py", scanText(python, "app.py")).findings, python));
const jsx = 'const view = <div title="MD5">MD5</div>;';
assert.equal(annotateSource(jsx, "view.tsx", scanText(jsx, "view.tsx")).status, "parsed");
const old = identifyFindings(scanText(source, "app.ts"), source);
const current = identifyFindings(result.findings, source);
assert.deepEqual(old.map(item => item.id), current.map(item => item.id));
assert.notEqual(old[0].evidenceHash, current[0].evidenceHash);
console.log("Syntax context checks passed");

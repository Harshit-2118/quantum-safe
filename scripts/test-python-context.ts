import assert from "node:assert/strict";
import { annotatePython } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";
import { identifyFindings } from "../src/lib/cli-evidence";

async function main() {
  const executable = process.env.QS_TEST_PYTHON || "python";
  const source = [
    '"""MD5 module documentation."""',
    "# MD5 comment",
    "from hashlib import md5",
    "from hashlib import md5 as digest",
    "result = md5(payload)",
    'named = hashlib.new("md5")',
    'label = "MD5"',
    "def example():",
    '    """MD5 function documentation."""',
    '    return "MD5"',
    'marker = "🙂"; result = hashlib.md5(payload)',
    'rendered = f"MD5 {md5(payload)}"',
    'comment_text = "# MD5"',
    "raise SystemExit('Scanned code must never execute')",
  ].join("\r\n");
  const raw = scanText(source, "app.py");
  const annotated = await annotatePython(source, executable, raw);
  assert.equal(annotated.status, "parsed");
  const findings = annotated.findings.filter(item => item.rule.name === "MD5");
  const on = (line: number) => findings.find(item => item.line === line)!;
  for (const line of [1, 2, 3, 9]) assert.equal(on(line).assessment, "inventory-only", String(line));
  assert.equal(on(1).sourceContext?.kind, "docstring");
  assert.equal(on(2).sourceContext?.kind, "comment");
  assert.equal(on(3).sourceContext?.kind, "import");
  assert.equal(on(4).sourceContext?.kind, "import-alias");
  for (const line of [4, 5, 6, 7, 10, 11, 12, 13]) assert.equal(on(line).assessment, "needs-review", String(line));
  assert.equal(on(5).sourceContext?.kind, "call");
  assert.equal(on(6).sourceContext?.kind, "call-argument");
  assert.equal(on(11).sourceContext?.kind, "call");
  assert.equal(on(13).sourceContext?.kind, "string");
  assert.deepEqual(identifyFindings(raw, source).map(item => item.id).sort(),
    identifyFindings(annotated.findings, source).map(item => item.id).sort());
  assert.notEqual(identifyFindings(raw, source)[0].evidenceHash, identifyFindings(annotated.findings, source)[0].evidenceHash);

  const broken = "# MD5\nvalue = (";
  const fallback = await annotatePython(broken, executable, scanText(broken, "broken.py"));
  assert.equal(fallback.status, "parse-error");
  assert(fallback.findings.every(item => item.assessment === "needs-review"));
  const unavailable = await annotatePython(source, "missing-qs-python", raw);
  assert.equal(unavailable.status, "parser-unavailable");
  assert.deepEqual(unavailable.findings, raw);
  const huge = "# MD5\n" + " ".repeat(1024 * 1024);
  assert.equal((await annotatePython(huge, executable, scanText(huge, "huge.py"))).status, "size-limit");
  const depth = "# MD5\nvalue = " + "(".repeat(2000) + "0" + ")".repeat(2000);
  assert.equal((await annotatePython(depth, executable, scanText(depth, "deep.py"))).status, "parse-error");
  console.log("Python syntax context checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

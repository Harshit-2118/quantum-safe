import assert from "node:assert/strict";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { scanText, aggregateResults } from "../src/lib/scanner";
import { annotateSource } from "../src/lib/source-context";
import { annotatePython } from "../src/lib/python-source-context";

async function upload(source: string, name: string) {
  const form = new FormData();
  form.append("files", new File([source], name));
  const response = await POST(new NextRequest("http://localhost/api", { method: "POST", body: form }));
  assert.equal(response.status, 200);
  return response.json();
}
async function main() {
  for (const name of ["test.js", "test.ts", "test.tsx", "test.cjs", "test.mjs"]) {
    const source = '// MD5 is documentation\nimport "crypto/md5";\nconst value = createHash("md5");';
    const expected = annotateSource(source, name, scanText(source, name));
    const result = await upload(source, name);
    assert.deepEqual(result.findings, expected.findings, name + ": web/CLI syntax parity");
    assert(result.findings.filter((f: { line: number }) => f.line < 3)
      .every((f: { assessment: string }) => f.assessment === "inventory-only"));
    assert(result.findings.some((f: { line: number; assessment: string }) => f.line === 3 && f.assessment === "needs-review"));
  }
  const broken = await upload('// MD5\nconst x = (;', "broken.ts");
  assert(broken.findings.length > 0);
  assert(broken.findings.every((f: { assessment: string }) => f.assessment === "needs-review"));
  for (const source of ['hashlib.sha512(data)', 'createHash("sha512")', 'createHmac("sha-512", key)']) {
    const findings = scanText(source, "sample.txt");
    assert.equal(findings.length, 1);
    assert.equal(findings[0].rule.name, "SHA-512");
    assert.equal(findings[0].assessment, "inventory-only");
    assert.equal(aggregateResults(findings, 1).readiness.score, aggregateResults([], 1).readiness.score);
  }
  const executable = process.env.QS_TEST_PYTHON || "python";
  for (const source of [
    'from hashlib import sha512 as digest\nresult = digest(payload)',
    'import hashlib as h\nalgorithm = "sha" + "512"\nresult = h.new(algorithm, payload)',
  ]) {
    const result = await annotatePython(source, executable, scanText(source, "sample.py"), "sample.py");
    assert.equal(result.status, "parsed");
    const resolved = result.findings.find(f => f.line === 2 || f.line === 3);
    assert(resolved?.dataFlow);
    assert.equal(resolved.rule.name, "SHA-512");
    assert.equal(resolved.assessment, "inventory-only");
  }
  // A library flag is not proof of application purpose: Digest authentication
  // uses it too. Never blanket-dismiss MD5/SHA-1 from this flag alone.
  const auth = 'import hashlib\nauth = hashlib.md5(credentials, usedforsecurity=False)';
  const result = await annotatePython(auth, executable, scanText(auth, "auth.py"), "auth.py");
  assert.equal(result.status, "parsed");
  assert(result.findings.some(f => f.line === 2 && f.assessment === "needs-review"));
  console.log("Scanner quality regressions passed: web syntax parity, parser fallback, SHA-512 inventory/aliases, no flag-based dismissal.");
}
main().catch(error => { console.error(error); process.exitCode = 1; });

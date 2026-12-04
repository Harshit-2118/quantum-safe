import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import path from "node:path";
import { tmpdir } from "node:os";
import { pythonDeclarations, validateSnapshot, collectPython } from "../src/lib/python-inventory";

async function main() {
  if (process.env.QS_TEST_EMPTY_VENV) {
    const runtime = await collectPython(process.env.QS_TEST_EMPTY_VENV, "empty-venv-regression", "local", null);
    assert.equal(runtime.packages.length, 0);
    assert.equal(runtime.errors.length, 0);
  }
  const root = await mkdtemp(path.join(tmpdir(), "qs-python-"));
  try {
    await writeFile(path.join(root, "requirements.txt"), "Flask>=3.0\n-r dev.txt\n-c constraints.txt\nrequests[security]>=2.0; python_version >= '3.10'\n");
    await writeFile(path.join(root, "dev.txt"), "PyYAML>=6.0\n-r requirements.txt\n-e git+https://example.invalid/repo\n");
    await writeFile(path.join(root, "constraints.txt"), "Flask<4\n");
    const report = await pythonDeclarations(root, ["requirements.txt"], 10000, () => false);
    assert.equal(report.declarations.length, 4);
    assert(report.declarations.some(item => item.kind === "constraint" && item.constraint === "<4"));
    assert(report.declarations.some(item => item.extras === "[security]" && item.marker));
    assert(report.issues.some(item => item.reason.includes("cycle")));
    assert(report.issues.some(item => item.reason.includes("Unsupported")));
    assert.equal(report.files.length, 3);
    await writeFile(path.join(root, "requirements.txt"), "-r ../outside.txt\n");
    const outside = await pythonDeclarations(root, ["requirements.txt"], 10000, () => false);
    assert(outside.issues.length > 0);
    const snapshot = {
      schemaVersion: "1.0", collectedAt: new Date().toISOString(), environmentId: "test-image",
      origin: "image-build", imageDigest: "sha256:" + "a".repeat(64), pythonVersion: "3.12",
      opensslVersion: "OpenSSL fixture", packages: [{ name: "Flask", version: "3.1.0" }, { name: "Werkzeug", version: "3.1.0" }], errors: [],
    };
    assert.equal(validateSnapshot(snapshot).packages.length, 2);
    assert.throws(() => validateSnapshot({ ...snapshot, environmentId: "" }));
    assert.throws(() => validateSnapshot({ ...snapshot, packages: [{ name: "Flask" }] }));
    assert.throws(() => validateSnapshot({ ...snapshot, imageDigest: "latest" }));
    console.log("Python inventory checks passed");
  } finally { await rm(root, { recursive: true, force: true }); }
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

import assert from "node:assert/strict";
import { annotatePythonProject } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";
import { identifyFindings } from "../src/lib/cli-evidence";

async function main() {
  async function analyze(sources: Record<string, string>) {
    const result = await annotatePythonProject(Object.entries(sources).map(([path, source]) =>
      ({ path, source, findings: scanText(source, path) })), process.env.QS_TEST_PYTHON || "python");
    assert.equal(result.summary.status, "parsed");
    assert(result.files.every(file => file.status === "parsed"));
    return { ...result, findings: result.files.flatMap(file => identifyFindings(file.findings.filter(item => item.dataFlow), file.source)) };
  }
  const helper = 'import hashlib as h\ndef digest(kind, data):\n return h.new(kind, data)\n';
  const sources = { "helper.py": helper, "app.py": 'from helper import digest as make\nmake("m" + "d5", payload)\nmake("sha1", payload)' };
  const result = await analyze(sources);
  assert.deepEqual(result.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  assert(result.findings.every(item => item.file === "helper.py" && item.line === 3));
  assert(result.findings[0].dataFlow?.evidence.some(step => step.path === "app.py" && step.kind === "argument"));
  assert(result.findings[0].dataFlow?.callChains?.some(chain => chain[0].path === "app.py" && chain[0].functionPath === "helper.py"));
  const repeated = await analyze(sources);
  assert.deepEqual(result.findings, repeated.findings);
  const changed = await analyze({ ...sources, "app.py": sources["app.py"] + "\n# changed caller" });
  assert.equal(changed.findings[0].id, result.findings[0].id);
  assert.notEqual(changed.findings[0].evidenceHash, result.findings[0].evidenceHash);
  for (const statement of ['import helper as h\nh.digest("md5", data)', 'import helper\nhelper.digest("md5", data)']) {
    assert.equal((await analyze({ "helper.py": helper, "app.py": statement })).findings[0].rule.name, "MD5");
  }
  const packages = await analyze({
    "pkg/__init__.py": 'from .helper import digest', "pkg/helper.py": helper,
    "pkg/consumer.py": 'from . import digest\ndigest("md5", data)',
    "app.py": 'import pkg.helper\npkg.helper.digest("sha1", data)',
  });
  assert.deepEqual(packages.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  const nestedRelative = await analyze({ "pkg/helper.py": helper, "pkg/sub/consumer.py": 'from ..helper import digest\ndigest("md5", data)' });
  assert.equal(nestedRelative.findings[0].rule.name, "MD5");
  const returned = await analyze({
    "choices.py": 'import hashlib as h\nKIND="m"+"d5"\ndef choose():\n return KIND\ndef factory():\n return h.new',
    "bridge.py": 'from choices import choose as select\ndef forward():\n return select()',
    "app.py": 'from bridge import forward\nfrom choices import factory\nfactory()(forward())',
  });
  assert.equal(returned.findings[0].rule.name, "MD5");
  assert.equal(returned.findings[0].file, "app.py");
  const constants = await analyze({ "choices.py": 'KIND="m"+"d5"', "app.py": 'import hashlib as h\nfrom choices import KIND\nh.new(KIND)' });
  assert.equal(constants.findings[0].rule.name, "MD5");
  const globals = await analyze({ "choices.py": 'KIND="md5"\ndef choose():\n return KIND',
    "app.py": 'import hashlib as h\nfrom choices import choose\nKIND="sha1"\nh.new(choose())' });
  assert.equal(globals.findings[0].rule.name, "MD5");
  const collision = await analyze({ "a.py": 'def choose():\n return "md5"', "b.py": 'def choose():\n return "sha1"',
    "app.py": 'import hashlib as h\nimport a\nimport b\nh.new(a.choose())\nh.new(b.choose())' });
  assert.deepEqual(collision.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  const exportedCallable = await analyze({ "providers.py": 'from hashlib import md5 as digest', "app.py": 'from providers import digest\ndigest(data)' });
  assert.equal(exportedCallable.findings[0].rule.name, "MD5");
  for (const source of [
    'from helper import digest\ndigest=custom\ndigest("md5", data)',
    'from helper import *\ndigest("md5", data)',
    'from absent import digest\ndigest("md5", data)',
    'import helper\nhelper.digest=custom\nhelper.digest("md5", data)',
  ]) assert.equal((await analyze({ "helper.py": helper, "app.py": source })).findings.length, 0, source);
  const shadowed = await analyze({ "hashlib.py": 'def md5(data):\n return data', "app.py": 'import hashlib as h\nh.md5(data)' });
  assert.equal(shadowed.findings.length, 0);
  const ambiguous = await analyze({ "helper.py": helper, "helper/__init__.py": helper, "app.py": 'from helper import digest\ndigest("md5", data)' });
  assert(ambiguous.summary.issues.some(issue => issue.reason === "ambiguous-module"));
  const initializer = await analyze({ "pkg/__init__.py": 'from . import helper\nhelper.digest=custom', "pkg/helper.py": helper,
    "app.py": 'import pkg.helper as h\nh.digest("md5", data)' });
  assert.equal(initializer.findings.length, 0);
  assert(initializer.summary.issues.some(issue => issue.reason === "module-mutation"));
  const cycle = await analyze({ "a.py": 'from b import forward\ndef choose():\n return forward()', "b.py": 'from a import choose\ndef forward():\n return choose()' });
  assert(cycle.summary.issues.some(issue => issue.reason === "import-cycle"));
  const escaped = await analyze({ "app.py": 'from ..helper import digest\ndigest("md5", data)' });
  assert(escaped.summary.issues.some(issue => issue.reason === "relative-import-outside-root"));
  const mutation = await analyze({ "helper.py": helper, "mutator.py": 'def replace(module):\n module.digest = custom',
    "app.py": 'import helper\nfrom mutator import replace\nreplace(helper)\nhelper.digest("md5", data)' });
  assert.equal(mutation.findings.length, 0);
  assert(mutation.summary.issues.some(issue => issue.reason === "module-mutation"));
  const badPaths = await annotatePythonProject([{ path: "../escape.py", source: helper, findings: [] }], process.env.QS_TEST_PYTHON || "python");
  assert.equal(badPaths.summary.status, "invalid-module-path");
  const oversized = await annotatePythonProject([{ path: "large.py", source: " ".repeat(1024 * 1024 + 1), findings: [] }], "missing-qs-python");
  assert.equal(oversized.summary.status, "project-size-limit");
  const inert = await analyze({ "helper.py": 'raise RuntimeError("must never execute")\n' + helper, "app.py": sources["app.py"] });
  assert(inert.findings.length > 0);
  console.log("Python local-module imports, provenance, shadowing, and cycle checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

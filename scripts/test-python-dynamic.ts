import assert from "node:assert/strict";
import { annotatePython, annotatePythonProject } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";
import { identifyFindings } from "../src/lib/cli-evidence";

async function main() {
  const python = process.env.QS_TEST_PYTHON || "python";
  async function analyze(sources: Record<string, string>) {
    const result = await annotatePythonProject(Object.entries(sources).map(([path, source]) =>
      ({ path, source, findings: scanText(source, path) })), python);
    assert.equal(result.summary.status, "parsed");
    assert(result.files.every(file => file.status === "parsed"));
    return { ...result, findings: result.files.flatMap(file => identifyFindings(file.findings.filter(item => item.dataFlow), file.source)) };
  }
  for (const source of [
    'import importlib as il\nm = il.import_module("hash" + "lib")\nm.new("m"+"d5")',
    'from importlib import import_module as load\nname="hashlib"\nfactory=load\nfactory(name).new("m"+"d5")',
    'm=__import__("hashlib")\nm.new("m"+"d5")',
    'import builtins as b\nb.__import__(name="hashlib").new("m"+"d5")',
    'from builtins import __import__ as load\nload("hashlib", None, None, ["new"], 0).new("m"+"d5")',
    'from importlib import import_module\ndef load(name):\n return import_module(name)\nload("hashlib").new("m"+"d5")',
    'from importlib import import_module\nm=import_module(name="hashlib", package=unknown)\nm.new("m"+"d5")',
    'marker="🙂"; __import__("hashlib").new("m"+"d5")',
  ]) {
    const result = await analyze({ "app.py": source });
    assert.equal(result.findings.length, 1, source);
    assert.equal(result.findings[0].rule.name, "MD5");
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "dynamic-import"));
    assert(result.summary.dynamicImports.some(item => item.status === "resolved" && item.module === "hashlib"));
  }
  const helper = 'import hashlib as h\ndef digest(kind):\n return h.new(kind)';
  for (const invocation of [
    'import importlib as i\ni.import_module("helper").digest("m"+"d5")',
    '__import__("helper", fromlist=["digest"]).digest("m"+"d5")',
  ]) {
    const result = await analyze({ "helper.py": helper, "app.py": invocation });
    assert.equal(result.findings[0].file, "helper.py");
    assert.equal(result.findings[0].rule.name, "MD5");
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "dynamic-import"));
    assert(result.findings[0].dataFlow?.callChains?.some(chain => chain[0].path === "app.py" && chain[0].functionPath === "helper.py"));
  }
  const relative = await analyze({ "pkg/helper.py": helper, "pkg/consumer.py":
    'import importlib\nimportlib.import_module(".helper", package=__package__).digest("m"+"d5")' });
  assert.equal(relative.findings[0].rule.name, "MD5");
  const parentRelative = await analyze({ "pkg/helper.py": helper, "pkg/sub/consumer.py":
    'from importlib import import_module as load\nload("..helper", __package__).digest("m"+"d5")' });
  assert.equal(parentRelative.findings[0].rule.name, "MD5");
  const hmac = await analyze({ "app.py": 'from importlib import import_module\nimport_module("hmac").new(key, data, digestmod="m"+"d5")' });
  assert.equal(hmac.findings[0].rule.name, "HMAC-MD5");
  const builtinTop = await analyze({ "pkg/helper.py": helper, "app.py": '__import__("pkg.helper").helper.digest("m"+"d5")' });
  assert.equal(builtinTop.findings[0].rule.name, "MD5");
  const builtinFull = await analyze({ "pkg/helper.py": helper, "app.py": '__import__("pkg.helper", fromlist=["digest"]).digest("m"+"d5")' });
  assert.equal(builtinFull.findings[0].rule.name, "MD5");
  const wrongTop = await analyze({ "pkg/helper.py": helper, "app.py": '__import__("pkg.helper").digest("m"+"d5")' });
  assert.equal(wrongTop.findings.length, 0);
  const crossLoader = { "loader.py": 'from importlib import import_module as load\ndef forward(name):\n return load(name)',
    "helper.py": helper, "app.py": 'from loader import forward\nforward("helper").digest("m"+"d5")' };
  const first = await analyze(crossLoader);
  assert.equal(first.findings[0].rule.name, "MD5");
  assert.deepEqual(first.findings, (await analyze(crossLoader)).findings);
  const changed = await analyze({ ...crossLoader, "loader.py": crossLoader["loader.py"] + "\n# dependency change" });
  assert.equal(first.findings[0].id, changed.findings[0].id);
  assert.notEqual(first.findings[0].evidenceHash, changed.findings[0].evidenceHash);
  for (const source of [
    'import importlib\nimportlib=custom\nimportlib.import_module("hashlib").md5(data)',
    'from importlib import import_module as load\nload=custom\nload("hashlib").md5(data)',
    '__import__=custom\n__import__("hashlib").md5(data)',
    'def run(__import__):\n return __import__("hashlib").md5(data)',
    'def run():\n __import__("hashlib").md5(data)\n __import__=custom',
    'import importlib\nimportlib.import_module=custom\nimportlib.import_module("hashlib").md5(data)',
    'import builtins\nbuiltins.__import__=custom\n__import__("hashlib").md5(data)',
    'import importlib\nname=input()\nimportlib.import_module(name).md5(data)',
    'import importlib\nname="hashlib"\nif flag:\n name="custom"\nimportlib.import_module(name).md5(data)',
    'import importlib\nimportlib.import_module(".helper", unknown).md5(data)',
    '__import__("hashlib", fromlist=unknown).md5(data)',
    '__import__("hashlib", fromlist=["*"]).md5(data)',
    '__import__("hashlib", level=1).md5(data)',
    '__import__("hashlib", globals=custom).md5(data)',
    'import importlib\nimportlib.import_module("hashlib", name="custom").md5(data)',
    'import importlib\nimportlib.import_module(*names).md5(data)',
    'import importlib\nimportlib.import_module("../hashlib").md5(data)',
    'import importlib\nimportlib.import_module("external_crypto").md5(data)',
  ]) assert.equal((await analyze({ "app.py": source })).findings.length, 0, source);
  const shadowed = await analyze({ "importlib.py": 'def import_module(name):\n return unknown',
    "app.py": 'import importlib\nimportlib.import_module("hashlib").md5(data)' });
  assert.equal(shadowed.findings.length, 0);
  const providerShadow = await analyze({ "hashlib.py": 'def md5(data):\n return data',
    "app.py": '__import__("hashlib").md5(data)' });
  assert.equal(providerShadow.findings.length, 0);
  const implicitExport = await analyze({ "helper.py": 'value="ordinary"',
    "app.py": 'from helper import __import__ as load\nload("hashlib").md5(data)' });
  assert.equal(implicitExport.findings.length, 0);
  const explicitExport = await analyze({ "helper.py": 'from builtins import __import__',
    "app.py": 'from helper import __import__ as load\nload("hashlib").new("m"+"d5")' });
  assert.equal(explicitExport.findings[0].rule.name, "MD5");
  const unknown = await analyze({ "app.py": 'from importlib import import_module\nimport_module(input())' });
  assert(unknown.summary.dynamicImports.some(item => item.reason === "unknown-module-name"));
  const reachableImport = await analyze({ "helper.py": helper,
    "app.py": '__import__("helper").digest("m"+"d5")' });
  assert.equal(reachableImport.findings.length, 1);
  assert.equal(reachableImport.findings[0].file, "helper.py");
  assert.equal(reachableImport.findings[0].rule.name, "MD5");
  assert(reachableImport.findings[0].dataFlow?.evidence.some(step => step.kind === "dynamic-import"));
  // Visiting in-memory module source does not make its dead suffix reachable.
  // Separate import-time and invocation-time non-execution canaries live in
  // test-python-modules.ts; neither test executes these synthetic strings.
  const deadImport = await analyze({ "helper.py": 'raise RuntimeError("never execute source")\n' + helper,
    "app.py": '__import__("helper").digest("m"+"d5")' });
  assert.equal(deadImport.findings.length, 0, "A helper defined only after unconditional raise is unreachable");
  assert(deadImport.summary.dynamicImports.some(item =>
    item.path === "app.py" && item.module === "helper" && item.status === "resolved"));
  const cap = await analyze({ "app.py": 'import importlib\n' + 'importlib.import_module(input())\n'.repeat(260) });
  assert.equal(cap.summary.limitReached, true);
  assert.equal(cap.summary.dynamicImports.length, 256);
  const standaloneSource = '__import__("hashlib").new("m"+"d5")';
  const standalone = await annotatePython(standaloneSource, python, scanText(standaloneSource, "app.py"));
  assert.equal(standalone.findings.filter(item => item.dataFlow).length, 1);
  console.log("Python dynamic import names, aliases, packages, shadowing, provenance, and limits passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

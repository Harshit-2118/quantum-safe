import assert from "node:assert/strict";
import { annotatePython, annotatePythonProject } from "../src/lib/python-source-context";
import { identifyFindings } from "../src/lib/cli-evidence";
import { scanText } from "../src/lib/scanner";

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
    'import hashlib as h\ngetattr(h, "m"+"d5")(data)',
    'import hashlib as h\nname="m"+"d5"\nlookup=getattr\nmake=lookup(h,name)\nmake(data)',
    'import hashlib as h\nfrom builtins import getattr as lookup\nlookup(h,"m"+"d5")(data)',
    'import builtins as b\nimport hashlib as h\nb.getattr(h,"m"+"d5")(data)',
    'import hashlib as h\ndef choose():\n return "m"+"d5"\ngetattr(h,choose())(data)',
    'import hashlib as h\ndef dispatch(module,name):\n return getattr(module,name)\ndispatch(h,"m"+"d5")(data)',
    'getattr(__import__("hashlib"),"m"+"d5")(data)',
    'import importlib as il\ngetattr(getattr(il,"import_module")("hashlib"),"m"+"d5")(data)',
    'import builtins as b\nimport hashlib as h\ngetattr(b,"getattr")(h,"m"+"d5")(data)',
    'import hashlib as h\ngetattr(h,"m"+"d5", unknown_default)(data)',
    'import hashlib as h\nmarker="🙂"; getattr(h,"m"+"d5")(data)',
    'import hashlib as h\nif flag:\n name="m"+"d5"\nelse:\n name="m"+"d5"\ngetattr(h,name)(data)',
  ]) {
    const result = await analyze({ "app.py": source });
    assert.equal(result.findings.length, 1, source);
    assert.equal(result.findings[0].rule.name, "MD5");
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "getattr-dispatch"), source);
    assert(result.summary.dynamicDispatch.some(item => item.status === "resolved"));
  }
  const mac = await analyze({ "app.py": 'import hashlib as h\nimport hmac as m\ngetattr(m,"new")(key,data,digestmod=getattr(h,"m"+"d5"))' });
  assert(mac.findings.some(item => item.rule.name === "HMAC-MD5"));
  const helper = 'import hashlib as h\ndef digest(kind):\n return h.new(kind)';
  const sources = { "helper.py": helper, "app.py": 'import helper\ngetattr(helper,"digest")("m"+"d5")' };
  const first = await analyze(sources);
  assert.equal(first.findings[0].file, "helper.py");
  assert.equal(first.findings[0].line, 3);
  assert(first.findings[0].dataFlow?.callChains?.some(chain => chain[0].path === "app.py"));
  assert(first.findings[0].dataFlow?.evidence.some(step => step.kind === "getattr-dispatch"));
  assert.deepEqual(first.findings, (await analyze(sources)).findings);
  const changed = await analyze({ ...sources, "app.py": sources["app.py"] + "\n# caller changes" });
  assert.equal(first.findings[0].id, changed.findings[0].id);
  assert.notEqual(first.findings[0].evidenceHash, changed.findings[0].evidenceHash);
  const exportedValue = await analyze({ "choices.py": 'KIND="m"+"d5"', "app.py": 'import hashlib as h\nimport choices\nh.new(getattr(choices,"KIND"))' });
  assert.equal(exportedValue.findings[0].rule.name, "MD5");
  const packageExport = await analyze({ "pkg/__init__.py": 'from . import helper', "pkg/helper.py": helper,
    "app.py": 'import pkg\ngetattr(getattr(pkg,"helper"),"digest")("m"+"d5")' });
  assert.equal(packageExport.findings[0].rule.name, "MD5");
  for (const source of [
    'import hashlib as h\ngetattr(h,input())(data)',
    'getattr(obj,"md5")(data)',
    'import hashlib as h\ngetattr=custom\ngetattr(h,"md5")(data)',
    'import hashlib as h\ndef run(getattr):\n return getattr(h,"md5")(data)',
    'import hashlib as h\ndef run():\n getattr(h,"md5")(data)\n getattr=custom',
    'import hashlib as h\nname="md5"\nif flag:\n name="sha1"\ngetattr(h,name)(data)',
    'import hashlib as h\ngetattr(h,"missing",h.md5)(data)',
    'import hashlib as h\ngetattr(h,"SHA256")(data)',
    'import hashlib as h\ngetattr(h,"md5.more")(data)',
    'import hashlib as h\ngetattr(h,name="md5")(data)',
    'import hashlib as h\ngetattr(*args)(data)',
    'import hashlib as h\nh.md5=custom\ngetattr(h,"md5")(data)',
    'import hashlib as h\nsetattr(h,"md5",custom)\ngetattr(h,"md5")(data)',
    'import hashlib as h\ndelattr(h,"md5")\ngetattr(h,"md5")(data)',
    'import hashlib as h\nfrom builtins import setattr as change\nchange(h,"md5",custom)\ngetattr(h,"md5")(data)',
    'import hashlib as h\nimport builtins as b\nb.getattr=custom\ngetattr(h,"md5")(data)',
    'import hashlib as h\ngetattr(h,"md5",setattr(h,"md5",custom))(data)',
    'import hashlib as h\nimport builtins as b\ngetattr(b,"setattr")(h,"md5",custom)\ngetattr(h,"md5")(data)',
    'import hashlib as h\ndef change(provider):\n setattr(provider,"md5",custom)\nchange(h)\ngetattr(h,"md5")(data)',
    'import hashlib as h\ndef change(provider):\n provider.md5=custom\nchange(h)\ngetattr(h,"md5")(data)',
  ]) assert.equal((await analyze({ "app.py": source })).findings.length, 0, source);
  const unimportedChild = await analyze({ "pkg/__init__.py": '', "pkg/helper.py": helper,
    "app.py": 'import pkg\ngetattr(pkg,"helper").digest("m"+"d5")' });
  assert.equal(unimportedChild.findings.length, 0);
  const implicit = await analyze({ "helper.py": 'value="ordinary"',
    "app.py": 'import hashlib as h\nfrom helper import getattr as lookup\nlookup(h,"md5")(data)' });
  assert.equal(implicit.findings.length, 0);
  const moduleHook = await analyze({ "helper.py": 'import hashlib as h\ndef __getattr__(name):\n return h.md5',
    "app.py": 'import helper\ngetattr(helper,"hidden")(data)' });
  assert.equal(moduleHook.findings.length, 0);
  const lookupOnly = await analyze({ "app.py": 'import hashlib as h\ngetattr(h,"m"+"d5")' });
  assert.equal(lookupOnly.findings.length, 0);
  assert(lookupOnly.summary.dynamicDispatch.some(item => item.status === "resolved"));
  const explicit = await analyze({ "helper.py": 'from builtins import getattr as lookup',
    "app.py": 'import hashlib as h\nfrom helper import lookup\nlookup(h,"m"+"d5")(data)' });
  assert.equal(explicit.findings[0].rule.name, "MD5");
  const unknown = await analyze({ "app.py": 'getattr(obj,input())' });
  assert(unknown.summary.dynamicDispatch.some(item => item.reason === "unknown-attribute-name"));
  const cap = await analyze({ "app.py": 'getattr(obj,input())\n'.repeat(260) });
  assert.equal(cap.summary.limitReached, true);
  assert.equal(cap.summary.dynamicDispatch.length, 256);
  const standaloneSource = 'import hashlib as h\ngetattr(h,"m"+"d5")(data)';
  const standalone = await annotatePython(standaloneSource, python, scanText(standaloneSource, "app.py"));
  assert(standalone.findings.some(item => item.dataFlow?.algorithm === "MD5"));
  const mutationSource = 'import hashlib as h\ndef change(provider):\n setattr(provider,"md5",custom)\nchange(h)\ngetattr(h,"md5")(data)';
  const standaloneMutation = await annotatePython(mutationSource, python, scanText(mutationSource, "app.py"));
  assert.equal(standaloneMutation.findings.filter(item => item.dataFlow).length, 0);
  console.log("Python getattr dispatch, defaults, shadowing, mutation, provenance, and limits passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

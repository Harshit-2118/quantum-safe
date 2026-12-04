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
    assert(result.files.every(file => file.status === "parsed"), JSON.stringify(result.summary));
    return { ...result, findings: result.files.flatMap(file => identifyFindings(file.findings.filter(item => item.dataFlow), file.source)) };
  }
  const plain = 'import hashlib as h\nclass Hasher:\n def digest(self,kind):\n  return h.new(kind)\n';
  for (const call of [
    'Hasher().digest("m"+"d5")',
    'obj=Hasher()\nalias=obj\nalias.digest("m"+"d5")',
    'obj=Hasher()\nmethod=obj.digest\nmethod("m"+"d5")',
    'obj=Hasher()\nHasher.digest(obj,"m"+"d5")',
    'getattr(Hasher(),"digest")("m"+"d5")',
    'def factory():\n return Hasher()\nfactory().digest("m"+"d5")',
  ]) {
    const result = await analyze({ "app.py": plain + call });
    assert.equal(result.findings.length, 1, call);
    assert.equal(result.findings[0].rule.name, "MD5", call);
    assert.equal(result.findings[0].line, 4);
    assert(result.summary.methodResolution.some(item => item.status === "resolved"));
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "method-binding"));
  }
  const initialized = 'import hashlib as h\nclass Hasher:\n def __init__(self,kind="m"+"d5"):\n  self.kind=kind\n def digest(self):\n  return h.new(self.kind)\n';
  for (const call of ['Hasher().digest()', 'Hasher(kind="m"+"d5").digest()', 'obj=Hasher("m"+"d5")\nobj.digest()']) {
    const result = await analyze({ "app.py": initialized + call });
    assert.equal(result.findings[0].rule.name, "MD5", call);
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "field-initialization"));
  }
  const separated = await analyze({ "app.py": initialized + 'a=Hasher("m"+"d5")\nb=Hasher("sha1")\na.digest()\nb.digest()' });
  assert.deepEqual(separated.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  const classAttrs = await analyze({ "app.py": 'import hashlib as h\nclass Hasher:\n KIND="m"+"d5"\n def digest(self):\n  return h.new(self.KIND)\nHasher().digest()' });
  assert.equal(classAttrs.findings[0].rule.name, "MD5");
  const annotated = await analyze({ "app.py": initialized.replace('class Hasher:', 'class Hasher:\n kind: str') + 'Hasher().digest()' });
  assert.equal(annotated.findings[0].rule.name, "MD5");
  const sentinel = await analyze({ "app.py": initialized.replace('class Hasher:', 'class Hasher:\n kind=None') + 'Hasher().digest()' });
  assert.equal(sentinel.findings[0].rule.name, "MD5");
  const factory = await analyze({ "app.py": initialized.replace(' def digest(self):', ' @classmethod\n def make(cls,kind):\n  return cls(kind)\n def digest(self):') + 'Hasher.make("m"+"d5").digest()' });
  assert.equal(factory.findings[0].rule.name, "MD5");
  const staticSource = 'import hashlib as h\nclass Hasher:\n @staticmethod\n def digest(kind):\n  return h.new(kind)\n';
  for (const call of ['Hasher.digest("m"+"d5")', 'Hasher().digest("m"+"d5")']) {
    assert.equal((await analyze({ "app.py": staticSource + call })).findings[0].rule.name, "MD5");
  }
  const staticAlias = await analyze({ "app.py": 'from builtins import staticmethod as static\n' + staticSource.replace('@staticmethod', '@static') + 'Hasher.digest("m"+"d5")' });
  assert.equal(staticAlias.findings[0].rule.name, "MD5");
  const classSource = 'import hashlib as h\nclass Hasher:\n KIND="m"+"d5"\n @classmethod\n def digest(cls):\n  return h.new(cls.KIND)\n';
  for (const call of ['Hasher.digest()', 'Hasher().digest()']) {
    assert.equal((await analyze({ "app.py": classSource + call })).findings[0].rule.name, "MD5");
  }
  const callableField = await analyze({ "app.py": 'import hashlib as h\nclass Hasher:\n def __init__(self):\n  self.make=h.md5\nHasher().make(data)' });
  assert.equal(callableField.findings[0].rule.name, "MD5");
  const lexical = await analyze({ "app.py": 'import hashlib as h\nKIND="sha1"\nclass Hasher:\n KIND="md5"\n def choose(self):\n  return KIND\nh.new(Hasher().choose())' });
  assert.equal(lexical.findings[0].rule.name, "SHA-1");
  const cell = await analyze({ "app.py": 'import hashlib as h\n__class__=h\nclass Hasher:\n KIND="m"+"d5"\n @classmethod\n def choose(cls):\n  return __class__.KIND\nh.new(Hasher.choose())' });
  assert.equal(cell.findings[0].rule.name, "MD5");
  const cross = { "helper.py": initialized, "app.py": 'from helper import Hasher as H\nH("m"+"d5").digest()' };
  const first = await analyze(cross);
  assert.equal(first.findings[0].file, "helper.py");
  assert(first.findings[0].dataFlow?.callChains?.some(chain => chain[0].path === "app.py" && chain[0].functionPath === "helper.py"));
  assert.deepEqual(first.findings, (await analyze(cross)).findings);
  const changed = await analyze({ ...cross, "app.py": cross["app.py"] + "\n# changed caller" });
  assert.equal(first.findings[0].id, changed.findings[0].id);
  assert.notEqual(first.findings[0].evidenceHash, changed.findings[0].evidenceHash);
  const dynamic = await analyze({ "helper.py": initialized, "app.py": 'import importlib\ngetattr(importlib.import_module("helper"),"Hasher")("m"+"d5").digest()' });
  assert.equal(dynamic.findings[0].rule.name, "MD5");
  for (const call of [
    'Hasher=custom\nHasher().digest("m"+"d5")',
    'obj=Hasher()\nobj=custom\nobj.digest("m"+"d5")',
    'obj=Hasher()\nobj.digest=custom\nobj.digest("m"+"d5")',
    'Hasher.digest=custom\nHasher().digest("m"+"d5")',
    'obj=Hasher()\nsetattr(obj,"digest",custom)\nobj.digest("m"+"d5")',
    'obj=Hasher()\nmethod=obj.digest\ndelattr(obj,"digest")\nmethod("m"+"d5")',
    'Hasher().digest()',
    'Hasher().digest("m"+"d5", self=other)',
    'Hasher(unknown).digest("m"+"d5")',
    'def run(obj):\n return obj.digest("m"+"d5")',
  ]) assert.equal((await analyze({ "app.py": plain + call })).findings.length, 0, call);
  for (const source of [
    'import hashlib as h\nclass Base: pass\nclass H(Base):\n def digest(self,kind):\n  return h.new(kind)\nH().digest("m"+"d5")',
    'import hashlib as h\n@decorate\nclass H:\n def digest(self,kind):\n  return h.new(kind)\nH().digest("m"+"d5")',
    'import hashlib as h\nclass H:\n def __getattr__(self,name):\n  return h.new\nH().make("m"+"d5")',
    'import hashlib as h\nclass H:\n def __init__(self):\n  self.digest=custom\n def digest(self,kind):\n  return h.new(kind)\nH().digest("m"+"d5")',
    'import hashlib as h\nclass H:\n def __init__(self,kind):\n  if flag:\n   self.kind=kind\n def digest(self):\n  return h.new(self.kind)\nH("m"+"d5").digest()',
    'import hashlib as h\nclass H:\n def __init__(self,kind):\n  escape(self)\n  self.kind=kind\n def digest(self):\n  return h.new(self.kind)\nH("m"+"d5").digest()',
    'import hashlib as h\nstaticmethod=custom\nclass H:\n @staticmethod\n def digest(kind):\n  return h.new(kind)\nH.digest("m"+"d5")',
    'import hashlib as h\nclass H:\n kind=None\n @property\n def kind(self):\n  return "sha1"\n def __init__(self,kind):\n  self.kind=kind\n def digest(self):\n  return h.new(self.kind)\nH("m"+"d5").digest()',
  ]) assert.equal((await analyze({ "app.py": source })).findings.length, 0, source);
  const mutation = await analyze({ "app.py": initialized + 'obj=Hasher("m"+"d5")\nobj.kind="sha1"\nobj.digest()' });
  assert.equal(mutation.findings.length, 0);
  const escaped = await analyze({ "app.py": initialized + 'obj=Hasher("m"+"d5")\nopaque(obj)\nobj.digest()' });
  assert.equal(escaped.findings.length, 0);
  const escapedMethod = await analyze({ "app.py": initialized + 'obj=Hasher("m"+"d5")\nopaque(obj.digest)\nobj.digest()' });
  assert.equal(escapedMethod.findings.length, 0);
  const unsupportedCallee = await analyze({ "app.py": initialized + '@decorate\ndef opaque(value):\n pass\nobj=Hasher("m"+"d5")\nopaque(obj)\nobj.digest()' });
  assert.equal(unsupportedCallee.findings.length, 0);
  const guard = await analyze({ "app.py": initialized + 'obj=Hasher("m"+"d5")\nisinstance(obj,Hasher)\nobj.digest()' });
  assert.equal(guard.findings[0].rule.name, "MD5");
  const descriptorSource = initialized.replace(' def digest(self):', ' @property\n def opaque(self):\n  self.kind="sha1"\n  return None\n def digest(self):');
  for (const access of ['obj.opaque', 'getattr(obj,"opaque")', 'getattr(obj,input(),None)']) {
    const descriptor = await analyze({ "app.py": descriptorSource + 'obj=Hasher("m"+"d5")\n' + access + '\nobj.digest()' });
    assert.equal(descriptor.findings.length, 0, access);
  }
  const lookup = await analyze({ "app.py": plain + 'method=Hasher().digest' });
  assert.equal(lookup.findings.length, 0);
  const standaloneSource = initialized + 'Hasher().digest()';
  const standalone = await annotatePython(standaloneSource, python, scanText(standaloneSource, "app.py"));
  assert(standalone.findings.some(item => item.dataFlow?.algorithm === "MD5"));
  const allocations = await analyze({ "app.py": 'class Empty: pass\n' + 'Empty()\n'.repeat(260) });
  assert.equal(allocations.summary.limitReached, true);
  const definitions = await analyze({ "app.py": Array.from({ length: 260 }, (_, i) => `class C${i}: pass\n`).join("") });
  assert.equal(definitions.summary.limitReached, true);
  assert.equal(definitions.summary.classDefinitions.length, 256);
  const accesses = await analyze({ "app.py": 'class Empty: pass\nobj=Empty()\n' + Array.from({ length: 260 }, (_, i) => `obj.missing${i}\n`).join("") });
  assert.equal(accesses.summary.limitReached, true);
  assert.equal(accesses.summary.methodResolution.length, 256);
  console.log("Python class, instance, static/class methods, constructor fields, and mutation checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

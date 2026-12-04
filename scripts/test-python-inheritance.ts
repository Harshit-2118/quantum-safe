import assert from "node:assert/strict";
import { annotatePythonProject } from "../src/lib/python-source-context";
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
  const base = 'import hashlib as h\nclass Base:\n def digest(self,kind):\n  return h.new(kind)\n';
  for (const suffix of [
    'class Child(Base): pass\nChild().digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  return super().digest(kind)\nChild().digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  return super(Child,self).digest(kind)\nChild().digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  proxy=super()\n  return getattr(proxy,"digest")(kind)\nChild().digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  parent=super\n  return parent().digest(kind)\nChild().digest("m"+"d5")',
    'class Child(Base): pass\nsuper(Child,Child()).digest("m"+"d5")',
    'from builtins import super as parent\nclass Child(Base):\n def digest(self,kind):\n  return parent(Child,self).digest(kind)\nChild().digest("m"+"d5")',
  ]) {
    const result = await analyze({ "app.py": base + suffix });
    assert.equal(result.findings.length, 1, suffix);
    assert.equal(result.findings[0].rule.name, "MD5", suffix);
    assert(result.summary.methodResolution.some(item => item.definingClass.name === "Base" && item.status === "resolved"));
    assert(result.findings[0].dataFlow?.evidence.some(step => step.kind === "inherited-member" || step.kind === "super-binding"), suffix);
  }
  const override = await analyze({ "app.py": base + 'class Child(Base):\n def digest(self,kind):\n  return h.new("sha1")\nChild().digest("m"+"d5")' });
  assert(override.findings.every(item => item.rule.name === "SHA-1"));
  const diamondSource = 'import hashlib as h\nclass A:\n def choose(self):\n  return "md5"\nclass B(A):\n def choose(self):\n  return super().choose()\nclass C(A):\n def choose(self):\n  return "sha1"\nclass D(B,C): pass\nh.new(D().choose())';
  const diamond = await analyze({ "app.py": diamondSource });
  assert.equal(diamond.findings[0].rule.name, "SHA-1");
  assert.deepEqual(diamond.summary.classDefinitions.find(item => item.name === "D")?.mro.map(item => item.name), ["D", "B", "C", "A", "builtins.object"]);
  assert(diamond.summary.superResolution.some(item => item.status === "resolved" && item.anchor?.name === "B" && item.receiver?.name === "D"));
  const initialized = 'import hashlib as h\nclass Base:\n def __init__(self,kind):\n  self.kind=kind\n  super().__init__()\n def digest(self):\n  return h.new(self.kind)\n';
  for (const suffix of [
    'class Child(Base): pass\nChild("m"+"d5").digest()',
    'class Child(Base):\n def __init__(self,kind):\n  super().__init__(kind)\nChild("m"+"d5").digest()',
    'class Child(Base):\n def __init__(self,kind):\n  super(Child,self).__init__(kind)\nChild("m"+"d5").digest()',
    'class B(Base):\n def __init__(self,kind):\n  super().__init__(kind)\nclass C(Base):\n def __init__(self,kind):\n  super().__init__(kind)\nclass D(B,C):\n def __init__(self,kind):\n  super().__init__(kind)\nD("m"+"d5").digest()',
  ]) assert.equal((await analyze({ "app.py": initialized + suffix })).findings[0].rule.name, "MD5", suffix);
  const classMethods = await analyze({ "app.py": 'import hashlib as h\nclass A:\n KIND="sha1"\n @classmethod\n def choose(cls):\n  return cls.KIND\nclass B(A):\n @classmethod\n def choose(cls):\n  return super().choose()\nclass C(B):\n KIND="md5"\nh.new(C.choose())' });
  assert.equal(classMethods.findings[0].rule.name, "MD5");
  const staticMethods = await analyze({ "app.py": 'import hashlib as h\nclass A:\n @staticmethod\n def choose():\n  return "md5"\nclass B(A): pass\nh.new(B().choose())' });
  assert.equal(staticMethods.findings[0].rule.name, "MD5");
  const classReceiver = await analyze({ "app.py": 'import hashlib as h\nclass A:\n def choose(self):\n  return self.KIND\nclass B(A):\n KIND="md5"\n @classmethod\n def pick(cls):\n  return super().choose(cls)\nh.new(B.pick())' });
  assert.equal(classReceiver.findings[0].rule.name, "MD5");
  const shadowedField = await analyze({ "app.py": 'import hashlib as h\nclass A:\n def choose(self):\n  return "md5"\nclass B(A):\n def __init__(self):\n  self.choose=unknown\n def pick(self):\n  return super().choose()\nh.new(B().pick())' });
  assert.equal(shadowedField.findings[0].rule.name, "MD5");
  const rebound = await analyze({ "app.py": 'import hashlib as h\nclass A:\n def choose(self):\n  return self.KIND\nclass B(A):\n KIND="md5"\n def pick(self,other):\n  self=other\n  return super().choose()\nclass C(B):\n KIND="sha1"\nh.new(B().pick(C()))' });
  assert.equal(rebound.findings[0].rule.name, "SHA-1");
  const cross = { "base.py": initialized, "child.py": 'from base import Base\nclass Child(Base):\n def __init__(self,kind):\n  super().__init__(kind)',
    "app.py": 'from child import Child\nChild("m"+"d5").digest()' };
  const first = await analyze(cross);
  assert.equal(first.findings[0].file, "base.py");
  assert(first.summary.methodResolution.some(item => item.attribute === "__init__" && item.className === "Child" && item.definingClass.name === "Base" && item.status === "resolved"));
  assert(first.findings[0].dataFlow?.callChains?.some(chain => chain[0].path === "app.py" && chain[0].functionPath === "base.py"));
  assert.deepEqual(first.findings, (await analyze(cross)).findings);
  const changed = await analyze({ ...cross, "child.py": cross["child.py"] + "\n# changed dependency" });
  assert.equal(first.findings[0].id, changed.findings[0].id);
  assert.notEqual(first.findings[0].evidenceHash, changed.findings[0].evidenceHash);
  for (const suffix of [
    'class Child(Base): pass\nobj=Child()\nBase.digest=custom\nobj.digest("m"+"d5")',
    'class Child(Base): pass\nobj=Child()\nsetattr(Base,"digest",custom)\nobj.digest("m"+"d5")',
    'class Other: pass\nsuper(Other,Base()).digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  super=custom\n  return super().digest(kind)\nChild().digest("m"+"d5")',
    'from builtins import super as parent\nclass Child(Base):\n def digest(self,kind):\n  return parent().digest(kind)\nChild().digest("m"+"d5")',
    'class Child(Base):\n def digest(self,kind):\n  self=unknown\n  return super().digest(kind)\nChild().digest("m"+"d5")',
    'class Child(Base): pass\nsuper(Child).digest("m"+"d5")',
  ]) assert.equal((await analyze({ "app.py": base + suffix })).findings.length, 0, suffix);
  const shadow = await analyze({ "app.py": base + 'class Child(Base):\n digest=unknown\nChild().digest("m"+"d5")' });
  assert.equal(shadow.findings.length, 0);
  const inconsistent = await analyze({ "app.py": 'class A: pass\nclass B: pass\nclass X(A,B): pass\nclass Y(B,A): pass\nclass Z(X,Y): pass' });
  assert(inconsistent.summary.classDefinitions.some(item => item.name === "Z" && item.reason === "inconsistent-mro"));
  const duplicate = await analyze({ "app.py": 'class A: pass\nclass B(A,A): pass' });
  assert(duplicate.summary.classDefinitions.some(item => item.reason === "duplicate-bases"));
  const unknown = await analyze({ "app.py": 'class A(external): pass' });
  assert(unknown.summary.classDefinitions.some(item => item.reason === "unknown-or-unsupported-base"));
  const baseCount = await analyze({ "app.py": Array.from({ length: 17 }, (_, i) => `class B${i}: pass\n`).join("") +
    'class Child(' + Array.from({ length: 17 }, (_, i) => `B${i}`).join(",") + '): pass' });
  assert.equal(baseCount.summary.limitReached, true);
  const descriptor = await analyze({ "app.py": 'import hashlib as h\nclass A:\n @property\n def kind(self):\n  return "sha1"\nclass B(A):\n def __init__(self,kind):\n  self.kind=kind\n def digest(self):\n  return h.new(self.kind)\nB("m"+"d5").digest()' });
  assert.equal(descriptor.findings.length, 0);
  const branchingInit = await analyze({ "app.py": initialized + 'class Child(Base):\n def __init__(self,kind):\n  super().__init__("sha1") if flag else super().__init__(kind)\nChild("m"+"d5").digest()' });
  assert.equal(branchingInit.findings.length, 0);
  const indirectInit = await analyze({ "app.py": initialized + 'def initialize(callback,kind):\n callback(kind)\nclass Child(Base):\n def __init__(self,kind):\n  initialize(super().__init__,kind)\nChild("m"+"d5").digest()' });
  assert.equal(indirectInit.findings.length, 0);
  const reflected = await analyze({ "app.py": initialized + 'class Child(Base): pass\nobj=Child("m"+"d5")\nproxy=super(Child,obj)\nsetattr(proxy.__self__,"kind","sha1")\nobj.digest()' });
  assert.equal(reflected.findings.length, 0);
  const invalidClassInit = await analyze({ "app.py": initialized + 'class Child(Base):\n @classmethod\n def make(cls,kind):\n  super(Base,cls).__init__()\n  return cls(kind)\nChild.make("m"+"d5").digest()' });
  assert.equal(invalidClassInit.findings.length, 0);
  const depth = await analyze({ "app.py": 'class A0: pass\n' + Array.from({ length: 34 }, (_, i) => `class A${i + 1}(A${i}): pass\n`).join("") });
  assert.equal(depth.summary.limitReached, true);
  const cap = await analyze({ "app.py": 'super()\n'.repeat(260) });
  assert.equal(cap.summary.limitReached, true);
  assert.equal(cap.summary.superResolution.length, 256);
  console.log("Python C3 inheritance, super binding, cooperative initializers, provenance, and limits passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

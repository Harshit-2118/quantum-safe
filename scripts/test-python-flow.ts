import assert from "node:assert/strict";
import { annotatePython } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";

async function main() {
  const executable = process.env.QS_TEST_PYTHON || "python";
  async function analyze(source: string) {
    const result = await annotatePython(source, executable, scanText(source, "flow.py"), "flow.py");
    assert.equal(result.status, "parsed", source);
    return result.findings.filter(finding => finding.dataFlow);
  }
  const alias = await analyze("from hashlib import md5 as digest\nresult = digest(data)\n");
  assert.equal(alias.length, 1);
  assert.equal(alias[0].line, 2);
  assert.equal(alias[0].rule.name, "MD5");
  assert.equal(alias[0].dataFlow?.resolvedCallee, "hashlib.md5");
  assert.equal(alias[0].file, "flow.py");
  assert(alias[0].dataFlow?.evidence.some(item => item.kind === "import"));

  const factory = await analyze('import hashlib as h\nfirst = "m" + "d5"\nsecond = first\nmake = h.new\nout = make(second, data)\n');
  assert.equal(factory.length, 1);
  assert.equal(factory[0].line, 5);
  assert.equal(factory[0].rule.name, "MD5");
  assert(factory[0].dataFlow?.evidence.some(item => item.kind === "assignment"));
  const keyword = await analyze('import hashlib as h\nkind = "sha1"\nh.new(name=kind)\n');
  assert.equal(keyword[0].rule.name, "SHA-1");

  const mac = await analyze('import hmac as m\nfrom hashlib import md5 as digest\nm.new(key, data, digestmod=digest)\n');
  assert.equal(mac[0].rule.name, "HMAC-MD5");
  assert.equal(mac[0].dataFlow?.resolvedCallee, "hmac.new");

  for (const source of [
    'import hashlib as h\nh.SHA256(data)',
    'import hashlib as h\nh.sha_256(data)',
    'from hashlib import md5 as f\nf = custom\nf(data)',
    'import hashlib as h\ndef run(h):\n return h.md5(data)',
    'from hashlib import md5 as f\ndef run():\n f(data)\n f = custom',
    'import hashlib as h\nh.md5 = custom\nh.md5(data)',
    'import hashlib as h\nfor item in items:\n h.md5 = custom\nh.md5(data)',
    'from .hashlib import md5 as f\nf(data)',
    'import hashlib as h\nkind = "md5"\nif condition:\n kind = "sha1"\nh.new(kind)',
    'import hashlib as h\nfor h in items:\n h.md5(data)\nh.md5(data)',
    'import hashlib as h\nwith resource() as h:\n h.md5(data)',
    'import hashlib as h\nfunc = lambda h: h.md5(data)',
    'import hashlib as h\nvalues = [h.md5(data) for h in items]',
    'import hashlib as h\nkind = choose()\nh.new(kind)',
    'from hashlib import md5 as f\ndef f(data):\n return data\nf(data)',
  ]) assert.equal((await analyze(source)).length, 0, source);

  const sameBranch = await analyze('import hashlib as h\nif flag:\n kind = "md5"\nelse:\n kind = "md5"\nh.new(kind)');
  assert.equal(sameBranch.length, 1);
  const conditional = await analyze('import hashlib as h\nif flag:\n h.md5(data)');
  assert.equal(conditional[0].dataFlow?.conditional, true);
  const local = await analyze('def run():\n import hashlib as h\n kind = "md5"\n return h.new(kind)');
  assert.equal(local.length, 1);
  const global = await analyze('import hashlib as h\ndef run():\n return h.md5(data)');
  assert.equal(global.length, 1);
  const changedGlobal = await analyze('import hashlib as h\ndef run():\n return h.md5(data)\nh = custom');
  assert.equal(changedGlobal.length, 0);
  const unicode = await analyze('import hashlib as h\nmarker = "🙂"; value = h.md5(data)');
  assert.equal(unicode[0].line, 2);
  console.log("Python alias and bounded data-flow checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

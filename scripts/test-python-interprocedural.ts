import assert from "node:assert/strict";
import { annotatePython } from "../src/lib/python-source-context";
import { scanText } from "../src/lib/scanner";
import { identifyFindings } from "../src/lib/cli-evidence";

async function main() {
  async function analyze(source: string) {
    const result = await annotatePython(source, process.env.QS_TEST_PYTHON || "python", scanText(source, "flow.py"), "flow.py");
    assert.equal(result.status, "parsed", source);
    return { findings: result.findings.filter(item => item.dataFlow), summary: result.flowSummary };
  }
  const wrapper = 'import hashlib as h\ndef digest(kind, payload):\n return h.new(kind, payload)\ndigest("m" + "d5", data)\ndigest("sha1", data)\n';
  const first = await analyze(wrapper);
  assert.deepEqual(first.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  for (const item of first.findings) {
    assert.equal(item.line, 3);
    assert(item.dataFlow?.callChains?.some(chain => chain[0].functionLine === 2));
    assert(item.dataFlow?.evidence.some(step => step.kind === "argument"));
  }
  const again = await analyze(wrapper);
  assert.deepEqual(identifyFindings(first.findings, wrapper), identifyFindings(again.findings, wrapper));
  const returned = await analyze('import hashlib as h\ndef choose():\n return "m" + "d5"\ndef identity(value):\n return value\nh.new(identity(choose()))');
  assert.equal(returned.findings.at(-1)?.rule.name, "MD5");
  assert(returned.findings.at(-1)?.dataFlow?.evidence.some(step => step.kind === "return"));
  const callable = await analyze('import hashlib as h\ndef pick():\n return h.md5\ndef use(make, data):\n return make(data)\nuse(pick(), payload)');
  assert.equal(callable.findings[0].rule.name, "MD5");
  const nested = await analyze('import hashlib as h\ndef inner(kind):\n return h.new(kind)\ndef outer(kind):\n return inner(kind)\nouter("md5")');
  assert(nested.findings[0].dataFlow?.callChains?.some(chain => chain.length === 2));
  const defaults = await analyze('import hashlib as h\ndef digest(kind="md5", *, provider=h):\n return provider.new(kind)\nalias = digest\nalias()\nalias(kind="sha1", provider=h)');
  assert.deepEqual(defaults.findings.map(item => item.rule.name).sort(), ["MD5", "SHA-1"]);
  const captured = await analyze('import hashlib as h\nkind="md5"\ndef choose(value=kind):\n return value\nkind="sha1"\nh.new(choose())');
  assert.equal(captured.findings[0].rule.name, "MD5");
  const equalReturns = await analyze('import hashlib as h\ndef choose(flag):\n if flag:\n  return "md5"\n else:\n  return "md5"\nh.new(choose(flag))');
  assert.equal(equalReturns.findings[0].rule.name, "MD5");
  const multi = await analyze('import hashlib as h\ndef digest(kind):\n return h.new(kind)\ndigest("md5")\ndigest("md5")');
  assert.equal(multi.findings.length, 1);
  assert.equal(multi.findings[0].dataFlow?.callChains?.length, 2);
  for (const source of [
    'import hashlib as h\ndef choose(flag):\n if flag:\n  return "md5"\n return "sha1"\nh.new(choose(flag))',
    'import hashlib as h\ndef choose():\n return unknown()\nh.new(choose())',
    'import hashlib as h\ndef choose():\n return "md5"\nchoose=custom\nh.new(choose())',
    'import hashlib as h\n@decorate\ndef choose():\n return "md5"\nh.new(choose())',
    'import hashlib as h\nasync def choose():\n return "md5"\nh.new(choose())',
    'import hashlib as h\ndef choose():\n yield "md5"\nh.new(choose())',
    'import hashlib as h\ndef choose():\n global state\n return "md5"\nh.new(choose())',
    'import hashlib as h\ndef choose(value):\n return value\nh.new(choose(*values))',
    'import hashlib as h\ndef choose(value, /):\n return value\nh.new(choose(value="md5"))',
    'import hashlib as h\ndef choose(value):\n return value\nh.new(choose("md5", value="sha1"))',
    'import hashlib as h\ndef choose(value):\n return value\nh.new(choose())',
    'import hashlib as h\ndef mutate(provider):\n provider.md5 = custom\nmutate(h)\nh.md5(data)',
    'import hashlib as h\ndef digest(provider=h):\n return provider.md5(data)\nh.md5=custom\ndigest()',
    'import hashlib as h\ndef digest(provider=h):\n return provider.md5(data)\ndef mutate(provider):\n provider.md5=custom\nmutate(h)\ndigest()',
    'import hashlib as h\ndef choose(flag):\n while flag:\n  return "md5"\n return "sha1"\nh.new(choose(flag))',
    'import hashlib as h\ndef choose():\n return choose()\nh.new(choose())',
  ]) assert.equal((await analyze(source)).findings.length, 0, source);
  const depth = await analyze('import hashlib as h\n' + Array.from({ length: 6 }, (_, i) => `def f${i}():\n return ${i === 5 ? '"md5"' : `f${i + 1}()`}\n`).join("") + 'h.new(f0())');
  assert.equal(depth.summary?.limitReached, true);
  const budget = await analyze('def choose(value):\n return value\n' + 'choose("md5")\n'.repeat(140));
  assert.equal(budget.summary?.limitReached, true);
  console.log("Python cross-function argument, return, provenance, and limit checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

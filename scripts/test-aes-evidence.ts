import assert from "node:assert/strict";
import { aesReviewReason, hasPotentialPythonAes, readAesEvidence, type AesEvidence } from "../src/lib/aes-evidence";
import { annotatePython, annotatePythonProject, type PythonFlowSummary } from "../src/lib/python-source-context";
import { buildQuantumScore } from "../src/lib/quantum-score";

const prefix = "cryptography.hazmat.primitives.ciphers.aead.AESGCM";
const common: AesEvidence = { version: "aes-static-1", provider: "cryptography", mode: "GCM",
  role: "encrypt", direction: "encrypt", keySource: "literal", ivSource: "unknown",
  nonceSource: "caller-supplied", counterSource: "unknown", authentication: "appended-tag",
  tagFormat: "appended", keyBytes: 16, nonceArgument: "supplied", reasons: ["literal-key"] };
assert.deepEqual(readAesEvidence(common, prefix + ".encrypt", "AES-GCM", "encryption"), common);
for (const broken of [
  {...common, key: "MUST_NOT_LEAK"}, {...common, reasons: ["literal-key", "literal-key"]},
  {...common, keySource: "unknown"}, {...common, role: "decrypt", direction: "decrypt"},
  {...common, reasons: ["possible-reuse"], direction: "decrypt"},
  {...common, authentication: "same-context-verify-observed"}, {...common, tagFormat: "separate"},
  {...common, authentication: "tag-supplied"}, {...common, authentication: "separate-tag-output"},
  {...common, ivBytes: 16, ivSource: "not-applicable"}, {...common, keyBytes: 257},
  {...common, nonceArgument: "maybe"}, {...common, tagFormat: "detached"}, {...common, aadSupplied: 1},
]) assert.equal(readAesEvidence(broken, prefix + ".encrypt", "AES-GCM", "encryption"), undefined, JSON.stringify(broken));
assert.equal(readAesEvidence(common, prefix + ".encrypt", "AES-GCM", "decryption"), undefined);
assert.equal(readAesEvidence(common, prefix + ".encrypt", "AES API", "encryption"), undefined);
assert.equal(readAesEvidence({ ...common, provider: "pycryptodome" }, prefix + ".encrypt", "AES-GCM", "encryption"), undefined);
const unknown = {...common,provider:"pycryptodome",mode:"unsupported",role:"configuration",direction:"unknown",
  authentication:"unknown",tagFormat:"unknown",keySource:"unknown",reasons:[]};
assert.ok(readAesEvidence(unknown, "Crypto.Cipher.AES.new", "AES API", "aead-configuration"));
assert.equal(readAesEvidence({...unknown,tagFormat:"separate",tagBytes:16}, "Crypto.Cipher.AES.new", "AES API", "aead-configuration"), undefined);
assert.match(aesReviewReason(common), /test-only/);
assert.ok(hasPotentialPythonAes("from Cryptodome.Cipher import AES as AE"));
assert.equal(hasPotentialPythonAes("from cryptography.hazmat.primitives.asymmetric import rsa"), false);

async function main() {
  const python = process.env.QS_TEST_PYTHON || "python";
  const source = [
    "from cryptography.hazmat.primitives.ciphers.aead import AESGCM as AE",
    'def run(nonce, data):',
    '    privateAlias = AE(b"SENSITIVE_SOURCE")',
    '    return privateAlias.encrypt(nonce, data, None)',
    "",
  ].join("\n");
  const single = await annotatePython(source, python, [], "aes.py");
  assert.equal(single.status, "parsed");
  assert.equal(single.flowSummary?.skippedCalls["aes-evidence-invalid"], undefined);
  const semantic = single.findings.filter(f => f.dataFlow?.aes);
  assert.deepEqual(semantic.map(f => [f.line, f.dataFlow?.operation, f.dataFlow?.aes?.role]), [
    [3, "aead-configuration", "configuration"], [4, "encryption", "encrypt"],
  ]);
  assert.equal(semantic[1].matchedText, prefix + ".encrypt");
  assert.ok(semantic[0].dataFlow?.evidence.some(step => step.kind === "aes-key-argument" &&
    step.path === "aes.py" && step.line === 3 && step.column === 23));
  assert.ok(semantic[1].dataFlow?.evidence.some(step => step.kind === "aes-nonce-argument" &&
    step.path === "aes.py" && step.line === 4 && step.column === 33));
  assert.ok(!JSON.stringify(semantic).includes("SENSITIVE_SOURCE"));
  assert.ok(!JSON.stringify(semantic).includes("privateAlias"));
  assert.deepEqual(buildQuantumScore(semantic, 1), buildQuantumScore([], 1));

  const project = await annotatePythonProject([
    { path: "helpers.py", source: "from cryptography.hazmat.primitives.ciphers.aead import AESGCM as AE\ndef get(k):\n    return AE(k)\n", findings: [] },
    { path: "main.py", source: 'from helpers import get\nbox = get(b"TOP_PRIVATE_TEXT")\nbox.encrypt(n, p, None)\n', findings: [] },
  ], python);
  assert.equal(project.summary.status, "parsed");
  assert.equal(project.summary.projectHash, null);
  const evidence = project.files.flatMap(file => file.findings.filter(f => f.dataFlow?.aes));
  assert.ok(evidence.some(f => f.file === "main.py" && f.dataFlow?.aes?.role === "encrypt"));
  assert.ok(evidence.every(f => f.dataFlow?.projectHash === undefined));
  assert.ok(!JSON.stringify(evidence).includes("TOP_PRIVATE_TEXT"));
  const split = await annotatePython([
    "from Crypto.Cipher import AES", "box = AES.new(key, AES.MODE_GCM, nonce=n)",
    "out = box.decrypt(payload)", "deliver(out)", "box.verify(tag)", "",
  ].join("\n"), python, [], "split.py");
  const payload = split.findings.find(f => f.dataFlow?.aes?.role === "decrypt");
  assert.equal(payload?.dataFlow?.aes?.authenticationOrder, "before-check");
  assert.equal(payload?.assessment, "needs-review");
  assert(payload?.dataFlow?.evidence.some(step => step.kind === "aes-output-use" && step.line === 4 && step.column));
  assert(payload?.dataFlow?.evidence.some(step => step.kind === "aes-tag-check" && step.line === 5 && step.column));
  assert.match(payload?.assessmentReason ?? "", /matching authentication attempt/);
  const clean = await annotatePythonProject([{path:"plain.py", source:"x=1\n", findings:[]}], python);
  assert.match(clean.summary.projectHash ?? "", /^[0-9a-f]{64}$/);

  const summary: Omit<PythonFlowSummary, "resolvedCalls"> = {
    unresolvedCalls: 0, interproceduralCalls: 0, skippedCalls: {}, limitReached: false,
    dynamicImports: [], dynamicDispatch: [], classDefinitions: [], methodResolution: [], superResolution: [],
  };
  const malformed = await annotatePython("f()\n", python, [], "malformed.py", { hash: null, flow: {
    ...summary, calls: [{ aes: { ...common, injected: "MUST_NOT_LEAK" }, algorithm: "AES-GCM",
      resolvedCallee: prefix + ".encrypt", operation: "encryption", matchedText: "MUST_NOT_LEAK",
      start: {line:1,column:1}, end: {line:1,column:4}, evidence:[], conditional:false, callChains:[] }],
  } });
  assert.equal(malformed.status, "parsed");
  assert.equal(malformed.findings.length, 0);
  assert.equal(malformed.flowSummary?.resolvedCalls, 0);
  assert.equal(malformed.flowSummary?.skippedCalls["aes-evidence-invalid"], 1);
  assert.ok(!JSON.stringify(malformed).includes("MUST_NOT_LEAK"));
  console.log("AES strict projection, project privacy, static review and scoring checks passed");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

import assert from "node:assert/strict";
import { annotateSource } from "../src/lib/source-context";
import { scanText } from "../src/lib/scanner";
import { readAesEvidence } from "../src/lib/aes-evidence";
const key = 'Buffer.alloc(16)', iv = 'Buffer.alloc(16)';
const std = 'import {createCipheriv as make, createDecipheriv as open, randomBytes as draw} from "node:crypto";';
const run = (code: string, file = "fixture.js") => {
  const output = annotateSource(code, file, scanText(code, file));
  assert.equal(output.status, "parsed");
  const rows = output.findings.flatMap(finding => {
    const data = finding.dataFlow;
    if (data?.aes?.provider !== "node-crypto") return [];
    assert(readAesEvidence(data.aes, data.resolvedCallee, data.algorithm, data.operation), finding.matchedText);
    assert.equal(finding.assessment, data.aes.reasons.length ? "needs-review" : "inventory-only");
    assert.equal(finding.matchedText, data.resolvedCallee);
    return [{ ...data.aes, line: finding.line, column: finding.column, operation: data.operation,
      callee: data.resolvedCallee, conditional: data.conditional }];
  });
  return { rows, report: output };
};
const cfg = (code: string, file?: string) => {
  const rows = run(code, file).rows.filter(row => row.role === "configuration");
  assert.equal(rows.length, 1);
  return rows[0];
};
const cases: [string, () => void][] = [
  ["JS-N01 named alias / GCM and explicit bytes", () => {
    const row = cfg(std + `make("aes-128-gcm", ${key}, draw(12), {authTagLength:16});`);
    assert.deepEqual([row.mode, row.direction, row.configuredKeyBits, row.keyBytes, row.nonceSource, row.nonceBytes, row.tagBytes],
      ["GCM", "encrypt", 128, 16, "random", 12, 16]);
  }],
  ["JS-N02 CJS destructuring CBC", () => {
    const row = cfg(`const {createCipheriv: enc}=require("crypto"); enc("aes-128-cbc", ${key}, ${iv});`, "fixture.cjs");
    assert.deepEqual([row.mode, row.ivSource, row.ivBytes, row.authentication], ["CBC", "literal", 16, "not-applicable"]);
  }],
  ["JS-N03 namespace / CTR full block", () => {
    const row = cfg('import * as c from "node:crypto"; const make = c.createCipheriv; make("aes-192-ctr", new Uint8Array(24), new Uint8Array(16));');
    assert.deepEqual([row.mode, row.counterKind, row.counterSource, row.configuredKeyBits, row.keyBytes],
      ["CTR", "full-block", "literal", 192, 24]);
    assert.equal(row.nonceBytes, undefined);
  }],
  ["JS-N04 ECB config versus actual key bytes", () => {
    const row = cfg(std + 'make("aes-256-ecb", Buffer.alloc(16), null);');
    assert.deepEqual([row.mode, row.configuredKeyBits, row.keyBytes, row.ivSource], ["ECB", 256, 16, "not-applicable"]);
    assert(row.reasons.includes("mode-review"));
  }],
  ["JS-N05 tag, AAD and final not payload operations", () => {
    const rows = run(std + `const c=make("aes-128-gcm", ${key}, draw(12)); const alias=c; alias.setAAD(aad); alias.update(first); alias.update(second); alias.final(); alias.getAuthTag();`).rows;
    assert.equal(rows.filter(row => row.role === "configuration").length, 1);
    assert.equal(rows.filter(row => row.operation === "encryption").length, 2);
    assert.equal(rows.find(row => row.role === "aad")?.aadSupplied, true);
    assert.equal(rows.find(row => row.role === "tag-generate")?.authentication, "separate-tag-output");
    assert(!rows.some(row => row.reasons.includes("possible-reuse")));
  }],
  ["JS-N06 same receiver tag before final only", () => {
    const base = std + '\nconst a=open("aes-128-gcm", key, iv); const b=open("aes-128-gcm", key, iv);\n';
    for (const [tag, expected] of [["a.setAuthTag(tag);", "verify-attempt"], ["b.setAuthTag(tag);", "unknown"],
      ["if (flag) a.setAuthTag(tag);", "unknown"]]) {
      const rows = run(base + tag + '\na.update(input); a.final();').rows;
      assert.equal(rows.find(row => row.role === "finalize")?.authentication, expected);
      assert.equal(rows.find(row => row.role === "tag-supply")?.operation, "aead-configuration");
    }
  }],
  ["JS-N07 captured vs separate random draws", () => {
    const base = std + 'const k=Buffer.alloc(16); const c=draw(12);';
    const same = run(base + 'const a=make("aes-128-gcm", k, c); const b=make("aes-128-gcm", k, c); a.update(data); b.update(data);');
    assert.equal(same.rows.filter(row => row.reasons.includes("possible-reuse")).length, 2);
    const different = run(base + 'const a=make("aes-128-gcm", k, c); const b=make("aes-128-gcm", k, draw(12)); a.update(data); b.update(data);');
    assert(!different.rows.some(row => row.reasons.includes("possible-reuse")));
  }],
  ["JS-N08 variable/deferred material and unsupported modes", () => {
    const unknown = cfg(std + 'make("aes-128-cbc", external(), unknownIv);');
    assert.equal(unknown.keySource, "unknown");
    assert.equal(unknown.ivSource, "unknown");
    const unsupported = cfg(std + 'make("aes-128-ofb", key, iv);');
    assert.equal(unsupported.mode, "unsupported");
    assert.equal(unsupported.authentication, "unknown");
  }],
  ["JS-N09 shadow / fake module / fake member", () => {
    for (const source of ['import {createCipheriv} from "./crypto"; createCipheriv("aes-128-gcm", key, iv);',
      std + 'function f(make) { return make("aes-128-gcm", key, iv); }',
      std + 'const fake = {update() {}}; fake.update("aes-128-gcm");']) assert.equal(run(source).rows.length, 0);
  }],
  ["JS-N10 mutated alias and captured bytes", () => {
    const src = std + 'const k=Buffer.alloc(16); const iv=draw(12); iv[0]=1; const c=make("aes-128-gcm",k,iv); const alias=c; alias.update=f; c.update(data);';
    const rows = run(src).rows;
    assert.equal(rows.find(row => row.role === "configuration")?.nonceSource, "unknown");
    assert(!rows.some(row => row.role === "update"));
  }],
  ["JS-N11 source-free match and stable positions under CRLF / Unicode", () => {
    const canary = "SecretSourceMarkerAes";
    const source = std + '\r\nconst label="😀"; const c=make("aes-128-gcm", "' + canary + '", iv); c.update(data);';
    const found = run(source);
    assert.equal(found.rows.find(row => row.role === "configuration")?.line, 2);
    assert(!JSON.stringify(found.report.findings).includes(canary));
    assert.deepEqual(found.rows, run(source).rows);
  }],
  ["JS-N13 counter argument ambiguity", () => {
    for (const [input, status] of [["null", "omitted"], ["undefined", "omitted"], ["counter", "unknown"],
      ["Buffer.alloc(8)", "unknown"]]) {
      const row = cfg(std + 'make("aes-128-ctr", key, ' + input + ');');
      assert.equal(row.counterArgument, status);
      assert.equal(row.counterKind, "unknown");
    }
  }],
  ["JS-N12 no duplicate nested/same-line initializer sites", () => {
    const rows = run(std + 'make("aes-128-gcm",key,iv).update(a); make("aes-128-gcm",key,iv).update(b);').rows;
    assert.equal(rows.filter(row => row.role === "configuration").length, 2);
    assert.equal(new Set(rows.map(row => row.line + ":" + row.column)).size, 4);
  }],
];
for (const [id, test] of cases) {
  try { test(); }
  catch (error) { throw new Error(id, { cause: error }); }
}
console.log(`Node AES syntax and binding controls: ${cases.length}/${cases.length}`);

import assert from "node:assert/strict";
import rows from "./fixtures/cross-js-aes.json";

export const aesFixtures = rows;
export type AesFixture = typeof rows[number];
type EvidenceStep = { kind: string; line: number; column?: number; path?: string };
type AesFields = {
  role: string; mode: string; direction: string; provider: string;
  nonceSource?: string; nonceBytes?: number; tagLengthBits?: number; aadSupplied?: boolean;
  counterKind?: string; counterLengthBits?: number; keySource?: string;
};
export type GateRow = { id?: string; line: number; column?: number; dataFlow?: { aes?: AesFields; evidence: EvidenceStep[] }};
const payloadRoles = new Set(["encrypt", "decrypt", "update"]);
export const sourceCanary = "QUANTUMSAFE_JS_CROSS_CANARY";
export const fixtureFilename = (item: AesFixture) => item.id + "-private-fixture.ts";
export const aesRows = (findings: readonly GateRow[]) => findings.filter(row => row.dataFlow?.aes);

export function readFixtures(only?: string) {
  assert.equal(aesFixtures.length, 20);
  assert.equal(new Set(aesFixtures.map(item => item.id)).size, 20);
  const active = only ? aesFixtures.filter(item => item.id === only) : aesFixtures;
  assert(active.length > 0, "Unknown AES fixture ID");
  return active;
}

/** Check closed evidence term-by-term; an exact role ledger catches lost or duplicate semantics. */
export function assertAesFixture(item: AesFixture, findings: readonly GateRow[], stage: "parser" | "cli" | "web"): number {
  let assertions = 0;
  function check(run: () => void) { assertions++; run(); }
  const label = item.id + "/" + stage;
  const semantic = aesRows(findings);
  const payload = semantic.filter(row => payloadRoles.has(row.dataFlow!.aes!.role));
  check(() => assert.equal(payload.length, item.payloadCount, label + " payload count"));
  check(() => assert.deepEqual(semantic.map(row => row.dataFlow!.aes!.role).sort(), [...item.roles].sort(), label + " exact roles"));
  check(() => assert(semantic.every(row => {
    const aes = row.dataFlow!.aes!;
    return aes.mode === item.mode && aes.provider === item.provider && aes.direction === item.direction;
  }), label + " provider, mode and direction"));
  check(() => assert(!JSON.stringify(findings).includes(sourceCanary), label + " source material disclosure"));
  check(() => assert.equal(new Set(payload.map(row => `${row.line}:${row.column}`)).size, payload.length, label + " unique payload positions"));
  for (const row of semantic) {
    check(() => assert(Number.isSafeInteger(row.line) && row.line > 0 && Number.isSafeInteger(row.column) && row.column! > 0, label + " finding coordinate survives"));
    for (const step of row.dataFlow!.evidence) {
      if (/^aes-.+-argument$/.test(step.kind)) {
        check(() => assert(step.line >= 1 && Number.isSafeInteger(step.column) && step.column! >= 1, label + " argument coordinate survives"));
      }
      if (stage !== "parser" && ["aes-configuration", "aes-operation"].includes(step.kind)) {
        check(() => assert.equal(step.column, undefined, label + " non-argument trace must omit its redundant column"));
      }
    }
    if (row.dataFlow!.aes!.provider === "node-crypto") {
      const kinds = new Set(row.dataFlow!.evidence.map(step => step.kind));
      check(() => assert(kinds.has("aes-key-argument"), label + " key argument still present"));
      const mode = row.dataFlow!.aes!.mode;
      const modeKind = mode === "CBC" ? "aes-iv-argument" : mode === "CTR" ? "aes-counter-argument" :
        mode === "GCM" ? "aes-nonce-argument" : undefined;
      if (modeKind) check(() => assert(kinds.has(modeKind), label + " mode-specific argument location"));
      else check(() => assert(!["aes-iv-argument", "aes-counter-argument", "aes-nonce-argument"].some(kind => kinds.has(kind)),
        label + " ECB does not acquire an IV/nonce/counter location"));
      if (row.dataFlow!.aes!.role === "tag-supply") {
        check(() => assert(kinds.has("aes-tag-argument"), label + " tag argument location"));
      }
    }
  }
  if (item.id === "D10") {
    const configuration = semantic.find(row => row.dataFlow!.aes!.role === "configuration");
    const key = configuration?.dataFlow?.evidence.find(step => step.kind === "aes-key-argument");
    const iv = configuration?.dataFlow?.evidence.find(step => step.kind === "aes-iv-argument");
    const line = item.source.split("\r\n")[1];
    check(() => assert.deepEqual([key?.line, key?.column], [2, line.indexOf(", k,") + 3], label + " CRLF/UTF-16 key position"));
    check(() => assert.deepEqual([iv?.line, iv?.column], [2, line.indexOf(", i)") + 3], label + " CRLF/UTF-16 IV position"));
  }
  if (item.id === "D18") {
    const aes = payload[0].dataFlow!.aes!;
    check(() => assert.equal(aes.nonceSource, "random"));
    check(() => assert.equal(aes.nonceBytes, 12));
    check(() => assert.equal(aes.tagLengthBits, 96));
    check(() => assert.equal(aes.aadSupplied, true));
  }
  if (item.id === "D19") {
    const aes = payload[0].dataFlow!.aes!;
    check(() => assert.equal(aes.counterKind, "full-block"));
    check(() => assert.equal(aes.counterLengthBits, 64));
  }
  if (item.id === "D20") {
    check(() => assert.equal(payload[0].dataFlow!.aes!.keySource, "unknown"));
  }
  return assertions;
}

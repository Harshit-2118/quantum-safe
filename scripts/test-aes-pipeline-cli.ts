/** Scan temporary inert sources with the actual CLI. Never import or execute them. */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { assertContract } from "../src/lib/report-contracts";
import { redactReport } from "../src/lib/redacted-report";
import { aesRows, assertAesFixture, fixtureFilename, readFixtures, sourceCanary, type GateRow } from "./aes-regression-fixtures";

const tmp = mkdtempSync(path.join(tmpdir(), "quantumsafe-aes-pipeline-"));
const runner = path.resolve("node_modules/tsx/dist/cli.mjs");
const python = process.env.QS_TEST_PYTHON || (process.platform === "win32" ? "python" : "python3");
const only = process.argv.find(arg => /^--case=D[0-9]+$/.test(arg))?.slice(7);
const fixtures = readFixtures(only);
const helperCanary = "QSAesFixtureHelperPrivatePath";
const needle = [sourceCanary, helperCanary];
const localLookalike = "export const createCipheriv = (_x: unknown, _y: unknown, _z: unknown) => ({update(value: unknown) { return value; }});";
const privateNames = new Set(fixtures.map(fixtureFilename));
let assertions = 0;
function check(run: () => void) { assertions++; run(); }

type Report = {
  summary: {incomplete: boolean};
  inventory: { locations: (GateRow & { id: string; review: {status: string; decisionApplied?: boolean}; path: string })[] }[];
} & Parameters<typeof redactReport>[0];

function createRoot(name: string) {
  const dir = path.join(tmp, name);
  mkdirSync(dir, { recursive: true });
  return dir;
}
function spawn(script: string, args: string[]) {
  const result = spawnSync(process.execPath, [runner, script, ...args], { encoding: "utf8", maxBuffer: 8 * 1024 * 1024 });
  check(() => assert.equal(result.error, undefined));
  check(() => assert.equal(result.signal, null));
  return result;
}
function cli(root: string, expected: 0 | 2, ...args: string[]) {
  const result = spawn("scripts/cli.ts", [root, "--format", "json", ...args]);
  check(() => assert.equal(result.status, expected, "unexpected CLI exit code"));
  check(() => assert(result.stdout.trim().startsWith("{"), "expected JSON report, not a validation failure without a report"));
  check(() => assert(!needle.some(value => (result.stdout + result.stderr).includes(value)), "source or source path disclosed"));
  return JSON.parse(result.stdout) as unknown;
}
function inventory(value: unknown): Report {
  check(() => assertContract("inventory", value));
  return value as Report;
}
const allLocations = (report: Report) => report.inventory.flatMap(item => item.locations);
function validateDisclosure(report: Report, stem: string, restricted: unknown) {
  check(() => assertContract("redacted", restricted));
  const normalText = JSON.stringify(report);
  check(() => assert(!normalText.includes(stem), "source filename disclosed in protected scope"));
  const restrictedText = JSON.stringify(restricted);
  check(() => assert(!normalText.includes(helperCanary)));
  check(() => assert(![stem, ...needle].some(value => restrictedText.includes(value))));
  check(() => assert(!/"(?:resolvedCallee|matchedText|keySource|evidenceHash|column|path)":/.test(restrictedText), "restricted scope exposed a technical field"));
}
function validateOnDisk(report: Report, filename: string, expected: 0 | 2) {
  const file = path.join(tmp, filename);
  writeFileSync(file, JSON.stringify(report), "utf8");
  const result = spawn("scripts/validate-report.ts", ["inventory", file]);
  check(() => assert.equal(result.status, expected, "saved report validation exit"));
  check(() => assert(!needle.some(value => (result.stderr + result.stdout).includes(value))));
}

try {
  let sites = 0;
  for (const fixture of fixtures) {
    const dir = createRoot(fixture.id);
    const stem = fixtureFilename(fixture);
    writeFileSync(path.join(dir, stem), fixture.source, "utf8");
    const report = inventory(cli(dir, fixture.cliIncomplete ? 2 : 0));
    check(() => assert.equal(report.summary.incomplete, fixture.cliIncomplete, fixture.id));
    const locations = allLocations(report);
    sites += aesRows(locations).length;
    assertions += assertAesFixture(fixture, locations, "cli");
    const restricted = redactReport(report);
    check(() => assert.equal(restricted.summary.totalFindings, report.summary.totalFindings));
    check(() => assertContract("redacted", restricted));
    if (fixture.roles.length || fixture.cliIncomplete) validateDisclosure(report, stem, restricted);
    if (fixture.id === "D07") {
      check(() => assert.equal(report.summary.incomplete, true, "unresolved module exits 2 with a usable report"));
      writeFileSync(path.join(dir, "crypto.ts"), localLookalike, "utf8");
      const local = inventory(cli(dir, 0));
      check(() => assert.equal(local.summary.incomplete, false, "same relative import resolves on disk"));
      assertions += assertAesFixture(fixture, allLocations(local), "cli");
    }
    if (fixture.id === "D03") {
      const updates = aesRows(locations).filter(row => row.dataFlow?.aes?.role === "update");
      check(() => assert.equal(updates[0].line, updates[1].line, "same physical line"));
      check(() => assert.notEqual(updates[0].id, updates[1].id, "distinct same-line semantic identities"));
      validateOnDisk(report, "valid-inventory.json", 0);
      const malformed = structuredClone(report);
      const config = aesRows(allLocations(malformed)).find(row => row.dataFlow?.aes?.role === "configuration");
      const step = config?.dataFlow?.evidence.find(item => item.kind === "aes-configuration");
      check(() => assert(step));
      step!.column = config!.column;  // the previously escaped CLI regression
      check(() => assert.throws(() => assertContract("inventory", malformed)));
      validateOnDisk(malformed, "malformed-inventory.json", 2);
    }
    if (fixture.id === "D10") {
      const rerun = inventory(cli(dir, 0));
      check(() => assert.deepEqual(allLocations(rerun).map(row => row.id).sort(), locations.map(row => row.id).sort(),
        "same tree yields stable identities despite time of scan"));
      const cliRestricted = cli(dir, 0, "--redact");
      validateDisclosure(report, stem, cliRestricted);
      check(() => assert.deepEqual(cliRestricted, restricted, "actual CLI --redact equals its restricted projection"));
    }
  }
  if (!only) {
    const mixed = createRoot("mix");
    const left = path.join(mixed, "left"); const right = path.join(mixed, "right");
    mkdirSync(left); mkdirSync(right);
    const fixture = fixtures.find(row => row.id === "D10")!;
    const stem = fixtureFilename(fixture);
    writeFileSync(path.join(left, stem), fixture.source);
    writeFileSync(path.join(right, stem), fixture.source);
    writeFileSync(path.join(mixed, helperCanary + ".py"),
      "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nAESGCM(b'QUANTUMSAFE_JS_CROSS_CANARY').encrypt(nonce, body, None)\n");
    const report = inventory(cli(mixed, 0, "--python-syntax", python));
    check(() => assert.equal(report.summary.incomplete, false));
    const rows = allLocations(report);
    const js = rows.filter(row => row.dataFlow?.aes?.provider === "node-crypto");
    check(() => assert.equal(new Set(js.map(row => row.path)).size, 2, "duplicate basenames remain different inputs"));
    check(() => assert.equal(new Set(js.map(row => row.id)).size, js.length, "identical sources cannot share project site IDs"));
    check(() => assert(js.every(row => /^file-[0-9]+$/.test(row.path)), "mixed scope discloses only file ordinals"));
    for (const file of new Set(js.map(row => row.path))) assertions += assertAesFixture(fixture, js.filter(row => row.path === file), "cli");
    check(() => assert(rows.some(row => row.dataFlow?.aes?.provider === "cryptography" && row.dataFlow.aes.role === "encrypt")));
    validateDisclosure(report, stem, cli(mixed, 0, "--python-syntax", python, "--redact"));
  }
  console.log(`AES CLI pipeline: ${fixtures.length} matrix cases, ${sites} semantic sites, ${assertions} assertions${only ? "" : ", plus mixed/duplicate/contract controls"}.`);
} finally {
  rmSync(tmp, { recursive: true, force: true });
}

/** Native Next.js handler test. All requests are constructed locally; no listener or external fetch. */
import assert from "node:assert/strict";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { buildWebCsv, buildWebJson, readWebReport, reportScope } from "../src/lib/web-scan-report";
import type { WebScanResult } from "../src/lib/web-scan-coverage";
import { aesRows, assertAesFixture, fixtureFilename, readFixtures, sourceCanary } from "./aes-regression-fixtures";

const only = process.argv.find(arg => /^--case=D[0-9]+$/.test(arg))?.slice(7);
const fixtures = readFixtures(only);
let assertions = 0;
function check(run: () => void) { assertions++; run(); }
async function submit(input: FormData): Promise<WebScanResult> {
  const response = await POST(new NextRequest("http://localhost/api", { method: "POST", body: input }));
  check(() => assert.equal(response.status, 200, "native handler must return a usable report"));
  const raw = await response.text();
  check(() => assert(!raw.includes(sourceCanary), "web response contains a private source canary"));
  return JSON.parse(raw) as WebScanResult;
}
const upload = (form: FormData, source: string | Uint8Array<ArrayBuffer>, filename: string) => {
  form.append("files", new File([source], filename));
};

async function main() {
  const form = new FormData();
  for (const row of fixtures) upload(form, row.source, fixtureFilename(row));
  const report = await submit(form);
  check(() => assert.equal(report.coverage.inputsAttempted, fixtures.length));
  check(() => assert.equal(report.coverage.inputsScanned, fixtures.length));
  check(() => assert.equal(report.coverage.status, "complete", "uploads declare actual per-input parser mode; local imports are not CLI project analysis"));
  const scoped = aesRows(report.findings).length > 0;
  for (const [offset, item] of fixtures.entries()) {
    const entry = report.coverage.entries[offset];
    check(() => assert.equal(entry.status, "complete", item.id));
    check(() => assert.equal(entry.mode, "syntax", item.id));
    const rows = report.findings.filter(row => row.file === (scoped ? "Input " + (offset + 1) : fixtureFilename(item)));
    assertions += assertAesFixture(item, rows, "web");
    if (scoped) check(() => assert(!JSON.stringify(report).includes(fixtureFilename(item)), "protected web input discloses an uploaded filename"));
  }
  const json = buildWebJson(report);
  const loaded = readWebReport(JSON.parse(JSON.stringify(json)));
  check(() => assert(loaded));
  check(() => assert.equal(reportScope(loaded).status, "complete"));
  check(() => assert.equal(aesRows(loaded!.findings).length, aesRows(report.findings).length, "saved JSON preserves safe semantic sites"));
  check(() => assert(!buildWebCsv(report).includes(sourceCanary)));
  if (!only) {
    const malformed = structuredClone(json);
    const semantic = malformed.findings.find(row => row.dataFlow?.aes)!;
    Object.assign(semantic.dataFlow!.aes!, { capture: sourceCanary });
    check(() => assert.equal(readWebReport(malformed), null, "browser loader rejects malformed typed evidence"));
    check(() => assert(!JSON.stringify(buildWebJson(malformed)).includes(sourceCanary)));
    const legacy = { ...json, coverage: undefined };
    check(() => assert.equal(reportScope(legacy).status, "unknown", "legacy inventory is readable but ungradeable"));
    check(() => assert.equal(reportScope(legacy).readiness, null));

    const selected = fixtures.find(row => row.id === "D10")!;
    const mixed = new FormData();
    upload(mixed, selected.source, "same-private-name.ts");
    upload(mixed, selected.source, "same-private-name.ts");
    upload(mixed, `message = "${sourceCanary}"\n`, "private-helper.py");
    upload(mixed, new Uint8Array([0xc3, 0x28]), "bad-bytes.js");
    upload(mixed, "const longLine = '" + "A".repeat(2100) + sourceCanary + "';", "omitted-line.ts");
    mixed.append("text", selected.source);
    const partial = await submit(mixed);
    check(() => assert.equal(partial.coverage.status, "partial"));
    check(() => assert.equal(partial.readiness, null));
    check(() => assert(!JSON.stringify(partial).includes("same-private-name.ts")));
    check(() => assert(!JSON.stringify(partial).includes("private-helper.py")));
    const coverage = partial.coverage.entries;
    check(() => assert.equal(coverage.length, 6));
    check(() => assert.deepEqual(coverage.map(entry => entry.mode), ["syntax", "syntax", "syntax-fallback", "unscanned", "unscanned", "regex-only"]));
    check(() => assert(coverage[2].reasons.includes("unsupported-syntax")));
    check(() => assert(coverage[3].reasons.includes("invalid-utf8")));
    check(() => assert(coverage[4].reasons.includes("line-length-limit")));
    for (const ordinal of [1, 2]) {
      const rows = partial.findings.filter(row => row.file === "Input " + ordinal);
      assertions += assertAesFixture(selected, rows, "web");
    }
    check(() => assert.equal(aesRows(partial.findings).length, selected.roles.length * 2, "pasted and unsupported Python inputs must not gain semantic AES"));
    check(() => assert.equal(new Set(partial.findings.map(row => row.id)).size, partial.findings.length));
  }
  console.log(`AES web pipeline: ${fixtures.length} matrix inputs, ${aesRows(report.findings).length} semantic sites, ${assertions} assertions${only ? "" : ", plus partial, mixed, duplicate and malformed-report controls"}.`);
}
void main().catch(error => { console.error(error instanceof Error ? error.message : "AES web pipeline failed"); process.exitCode = 1; });

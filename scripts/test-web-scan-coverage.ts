import assert from "node:assert/strict";
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { createUploadHandler } from "../src/lib/web-upload-admission";
import { scanAdmittedUpload } from "../src/lib/web-upload-scan";
import { catalogAnalystFinding } from "../src/app/analyst-catalog";
import type { WebScanResult } from "../src/lib/web-scan-coverage";
import { countOmittedScanLines, hasNonScanLineBreak, logicalScanLines } from "../src/lib/scan-lines";
import { buildWebJson, buildWebCsv } from "../src/lib/web-scan-report";
import { buildSarif, buildCbom } from "../src/lib/export-formats";
import { scanTextWithCoverage } from "../src/lib/scanner";

const URL = "https://scanner.invalid/api";
function request(form: FormData): NextRequest {
  return new NextRequest(URL, { method: "POST", body: form });
}
function paste(text: string): NextRequest {
  const form = new FormData();
  form.set("text", text);
  return request(form);
}
function upload(text: BlobPart, name: string): NextRequest {
  const form = new FormData();
  form.append("files", new File([text], name));
  return request(form);
}
type ScanPart = { field: string; value: string; filename?: string };
type Carrier = "form-data" | "wire";
const carriers: Carrier[] = ["form-data", "wire"];
function multipart(parts: ScanPart[], carrier: Carrier): NextRequest {
  if (carrier === "form-data") {
    const form = new FormData();
    for (const { field, value, filename } of parts) {
      if (filename !== undefined) form.append(field, new File([value], filename));
      else form.append(field, value);
    }
    return request(form);
  }
  // Construct the wire body explicitly so the encoder cannot normalize text
  // values through FormData when checking the LF and bare-CR inputs.
  const boundary = "QuantumSafeWebScanCoverageFixture";
  const body = parts.map(({ field, value, filename }) => [
    "--" + boundary,
    'Content-Disposition: form-data; name="' + field + '"' + (filename !== undefined ? '; filename="' + filename + '"' : ""),
    ...(filename !== undefined ? ["Content-Type: application/octet-stream"] : []),
    "",
    value,
    "",
  ].join("\r\n")).join("") + "--" + boundary + "--\r\n";
  return new NextRequest(URL, {
    method: "POST",
    headers: { "content-type": "multipart/form-data; boundary=" + boundary },
    body,
  });
}
async function report(req: NextRequest): Promise<WebScanResult> {
  const response = await POST(req);
  assert.equal(response.status, 200);
  return await response.json() as WebScanResult;
}
function row(data: WebScanResult) {
  return { findings: data.summary.totalFindings, score: data.readiness?.score ?? null,
    grade: data.readiness?.grade ?? null, coverage: data.coverage ?? null };
}

const tests: [string, () => Promise<void>][] = [
  ["analyst detail uses catalog metadata rather than any source excerpt", async () => {
    const scan = await report(paste("MD5;"));
    const finding = scan.findings[0];
    assert(finding);
    const canary = "AnalystOpaqueLiteralCanary";
    const tainted = { ...finding, id: canary, file: canary, matchedText: canary, explanation: canary,
      rule: { ...finding.rule, explanation: canary, recommendation: canary }, contextText: canary };
    const sanitized = catalogAnalystFinding(tainted);
    assert(sanitized);
    assert.equal(sanitized.file, "Scanned input");
    assert.equal(sanitized.line, finding.line);
    assert.equal(sanitized.matchedText, finding.rule.name);
    assert(!JSON.stringify(sanitized).includes(canary));
    assert.equal(catalogAnalystFinding({ ...tainted, rule: { ...tainted.rule, name: canary } }), null);
  }],
  ["Python AES stays lexical in browser paste and upload", async () => {
    const markers = ["WebAesKeyCanary", "WebAesNonceCanary", "WebAesTagCanary", "WebAesPayloadCanary"];
    const source = [
      "# AES-128",
      "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
      // An unrelated compound regex would capture the opaque AES key marker,
      // even though neither browser mode recognizes Python AES operations.
      "cipher = AESGCM(b'RSA.generate(" + markers[0] + ", 2048)')",
      "cipher.decrypt(b'" + markers[1] + "', b'ML-KEM-" + markers[2] + markers[3] + "', None)",
    ].join("\r\n");
    const pasted = await report(paste(source));
    assert.equal(pasted.coverage.entries[0].mode, "regex-only");
    assert.deepEqual(pasted.readiness?.pqcSignals, []);
    const uploaded = await report(upload(source, "aes-example.py"));
    assert.equal(uploaded.coverage.entries[0].mode, "syntax-fallback");
    assert.equal(uploaded.coverage.status, "partial");
    assert(uploaded.coverage.entries[0].reasons.includes("unsupported-syntax"));
    assert.equal(uploaded.readiness, null);
    for (const result of [pasted, uploaded]) {
      assert(result.findings.some(finding => finding.rule.name === "AES-128"));
      assert(result.findings.some(finding => finding.rule.name === "RSA-2048" && finding.matchedText === "RSA-2048"));
      assert(result.findings.every(finding => finding.dataFlow === undefined));
      const disclosures = [JSON.stringify(buildWebJson(result)), buildWebCsv(result),
        JSON.stringify(buildSarif(result)), JSON.stringify(buildCbom(result))];
      for (const marker of markers) for (const disclosure of disclosures) assert(!disclosure.includes(marker));
    }
    const supportedUpload = await report(upload([
      "// from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
      'const example = "RSA.generate(' + markers[0] + ', 2048)";',
    ].join("\n"), "mixed.js"));
    assert.equal(supportedUpload.coverage.entries[0].mode, "syntax");
    assert(supportedUpload.findings.some(finding => finding.rule.name === "RSA-2048" && finding.matchedText === "RSA-2048"));
    assert(!JSON.stringify(supportedUpload).includes(markers[0]));
    const split = new FormData();
    split.set("text", "from cryptography.hazmat.primitives.ciphers.aead import AESGCM");
    split.append("files", new File(["RSA.generate(IndirectKeyCanary, 2048)"], "helper.py"));
    const splitReport = await report(request(split));
    assert(splitReport.findings.some(finding => finding.rule.name === "RSA-2048"));
    assert(!JSON.stringify(splitReport).includes("IndirectKeyCanary"));
    const noAes = await report(paste("RSA.generate(UnrelatedSourceMarker, 2048)"));
    assert.equal(noAes.coverage.entries[0].mode, "regex-only");
    assert(noAes.findings.some(finding => finding.matchedText.includes("UnrelatedSourceMarker")));
  }],
  ["partial and escaped inputs with private filename and source canaries", async () => {
    const escaped = await report(paste(String.raw`const \u0063 = unknown; RSA.generate(EscapedSourceCanary, 2048)`));
    assert(!JSON.stringify(escaped).includes("EscapedSourceCanary"));
    assert(escaped.findings.some(finding => finding.rule.name === "RSA-2048"));
    const batch = new FormData();
    batch.append("files", new File(["RSA.generate(PartialSourceCanary, 2048)"], "FilenamePrivacyCanary.py"));
    batch.append("files", new File([new Uint8Array([0xff, 0xfe])], "InvalidNameCanary.txt"));
    const scanned = await report(request(batch));
    assert.equal(scanned.coverage.status, "partial");
    assert.equal(scanned.readiness, null);
    for (const marker of ["PartialSourceCanary", "FilenamePrivacyCanary", "InvalidNameCanary"]) {
      assert(!JSON.stringify(scanned).includes(marker));
    }
  }],
  ["exact 2,000/2,001-character threshold", async () => {
    const at = await report(paste(" ".repeat(1996) + "MD5;"));
    const over = await report(paste(" ".repeat(1997) + "MD5;"));
    console.log("boundary", JSON.stringify({ at: row(at), over: row(over) }));
    assert.equal(at.findings.length, 1);
    assert(at.readiness !== null && at.readiness.score < 100);
    assert.equal(at.coverage?.status, "complete");
    assert.equal(at.coverage.entries[0].mode, "regex-only");
    assert.equal(at.coverage.omittedLines, 0);
    assert.equal(over.findings.length, 0);
    assert.equal(over.readiness, null);
    assert.equal(over.coverage.status, "partial");
    assert.equal(over.coverage.inputsAttempted, 1);
    assert.equal(over.coverage.inputsScanned, 0);
    assert.equal(over.coverage.inputsUnscanned, 1);
    assert.equal(over.summary.totalFilesScanned, 0);
    assert.equal(over.coverage.omittedLines, 1);
    assert.equal(over.coverage.entries[0].mode, "regex-only");
    assert.equal(over.coverage.entries[0].status, "unscanned");
  }],
  ["mixed inspected and skipped pasted lines", async () => {
    const marker = "SkippedSourceCanary";
    const data = await report(paste("MD5;\n" + " ".repeat(2000) + marker));
    console.log("mixed", JSON.stringify(row(data)));
    assert.equal(data.findings.length, 1);
    assert.equal(data.findings[0].line, 1);
    assert.equal(data.readiness, null);
    assert.equal(data.coverage.status, "partial");
    assert.equal(data.coverage.inputsScanned, 1);
    assert.equal(data.coverage.omittedLines, 1);
    assert.deepEqual(data.coverage.entries[0].reasons, ["line-length-limit"]);
    assert(!JSON.stringify(data).includes(marker));
  }],
  ["omitted upload content cannot enter syntax evidence or results", async () => {
    const marker = "OmittedUploadCanary";
    const content = "import { createHash } from 'node:crypto';\n"
      + " ".repeat(2000) + 'const algorithm = "md5", omitted = "' + marker + '";\n'
      + "createHash(algorithm);\nconst shown = MD5;";
    const data = await report(upload(content, "mixed.ts"));
    assert.equal(data.coverage.status, "partial");
    assert.equal(data.coverage.entries[0].mode, "syntax-fallback");
    assert.deepEqual(data.coverage.entries[0].reasons, ["line-length-limit"]);
    assert.equal(data.coverage.omittedLines, 1);
    assert.equal(data.readiness, null);
    assert(data.findings.some(finding => finding.line === 4 && finding.matchedText === "MD5"));
    assert(data.findings.every(finding => finding.line !== 2 && finding.dataFlow === undefined));
    assert(!JSON.stringify(data).includes(marker));
  }],
  ["mixed successful paste and failed upload", async () => {
    const marker = "ReadErrorCanary";
    class BrokenFile extends File {
      override async arrayBuffer(): Promise<ArrayBuffer> { throw new Error(marker); }
    }
    const form = new FormData();
    form.set("text", "MD5;");
    form.append("files", new BrokenFile(["unavailable"], marker + ".ts"));
    const req = request(form);
    // Injection occurs only after the real bounded wire reader and preflight.
    // Preserve the existing broken-file failure coverage assertion.
    const handler = createUploadHandler(scanAdmittedUpload, {
      parseForm: async bounded => { await bounded.formData(); return form; },
    });
    const response = await handler(req);
    assert.equal(response.status, 200);
    const data = await response.json() as WebScanResult;
    console.log("read-failure", JSON.stringify(row(data)));
    assert.equal(data.readiness, null);
    assert.equal(data.coverage.inputsAttempted, 2);
    assert.equal(data.coverage.inputsScanned, 1);
    assert.equal(data.coverage.inputsUnscanned, 1);
    assert.equal(data.summary.totalFilesScanned, 1);
    assert.deepEqual(data.coverage.entries[0], {
      input: "upload", index: 1, mode: "unscanned", status: "unscanned",
      omittedLines: null, reasons: ["upload-read-error"],
    });
    assert(!JSON.stringify(data).includes(marker));
  }],
  ["unsupported upload and malformed supported syntax are explicit fallbacks", async () => {
    const unsupported = await report(upload("MD5;", "source.py"));
    const malformed = await report(upload("const = MD5;", "malformed.ts"));
    console.log("fallback", JSON.stringify({ unsupported: row(unsupported), malformed: row(malformed) }));
    assert.equal(unsupported.findings.length, 1);
    assert.equal(malformed.findings.length, 1);
    assert.equal(unsupported.readiness, null);
    assert.equal(malformed.readiness, null);
    for (const result of [unsupported, malformed]) {
      assert.equal(result.coverage.status, "partial");
      assert.equal(result.coverage.entries[0].mode, "syntax-fallback");
      assert.equal(result.coverage.inputsScanned, 1);
    }
    assert.deepEqual(unsupported.coverage.entries[0].reasons, ["unsupported-syntax"]);
    assert.deepEqual(malformed.coverage.entries[0].reasons, ["syntax-error"]);
  }],
  ["empty, malformed and invalid-encoding inputs", async () => {
    assert.equal((await POST(request(new FormData()))).status, 400);
    assert.equal((await POST(paste("  \t\n"))).status, 400);
    const nonFile = new FormData();
    nonFile.append("files", "NotAnUploadCanary");
    const badFile = await POST(request(nonFile));
    assert.equal(badFile.status, 400);
    assert(!(await badFile.text()).includes("NotAnUploadCanary"));
    const badBody = new NextRequest(URL, { method: "POST", body: "UnparsedFormCanary" });
    const rejectedBody = await POST(badBody);
    assert.equal(rejectedBody.status, 400);
    assert(!(await rejectedBody.text()).includes("UnparsedFormCanary"));
    const badEncoding = await report(upload(new Uint8Array([0xc0, 0xaf]), "opaque.ts"));
    const empty = await report(upload("", "empty.ts"));
    assert.equal(badEncoding.readiness, null);
    assert.equal(empty.readiness, null);
    assert.deepEqual(badEncoding.coverage.entries[0].reasons, ["invalid-utf8"]);
    assert.deepEqual(empty.coverage.entries[0].reasons, ["empty-file"]);
  }],
  ["syntax size and flow budgets keep scores unavailable", async () => {
    // Bytes exceed the analysis cap, while each regex input line fits.
    const sized = await report(upload(("//" + "x".repeat(1022) + "\n").repeat(1024), "oversize.ts"));
    // The pinned per-file flow budget stops before evaluating all 2,001 calls.
    const budget = await report(upload("noop();\n".repeat(2001), "flow-budget.ts"));
    console.log("syntax-limits", JSON.stringify({ size: row(sized), flow: row(budget) }));
    for (const part of [sized, budget]) {
      assert.equal(part.coverage.status, "partial");
      assert.equal(part.readiness, null);
      assert.equal(part.coverage.omittedLines, 0);
      assert.equal(part.coverage.inputsScanned, 1);
    }
    assert.equal(sized.coverage.entries[0].mode, "syntax-fallback");
    assert.deepEqual(sized.coverage.entries[0].reasons, ["syntax-size-limit"]);
    assert.equal(budget.coverage.entries[0].mode, "syntax");
    assert.deepEqual(budget.coverage.entries[0].reasons, ["syntax-budget"]);
  }],
  ["multipart duplicate, misplaced, unknown and blank text parts are not accepted silently", async () => {
    const text = (value: string): ScanPart => ({ field: "text", value });
    const file: ScanPart = { field: "files", value: "const analysed = 7;", filename: "valid.js" };
    for (const carrier of carriers) {
      for (const parts of [
        [text("ok"), text("MD5;")],
        [text("MD5;"), text("ok")],
        [text(""), text("MD5;"), file],
        [file, text("MD5;"), text("")],
        [text(""), text("")],
      ]) {
        const result = await POST(multipart(parts, carrier));
        assert.equal(result.status, 400, carrier);
        assert.deepEqual(await result.json(), { error: "The scan input is malformed or could not be read.", code: "malformed-input" });
      }
      for (const parts of [
        [{ ...file, field: "text" }],
        [file, { field: "files", value: "NotAnUploadCanary" }],
        [file, { field: "UnexpectedFieldCanary", value: "MD5;" }],
        [file, text("")],
        [text("  \r\n"), file],
      ]) {
        const result = await POST(multipart(parts, carrier));
        assert.equal(result.status, 400, carrier);
        const response = await result.text();
        assert(!response.includes("Canary") && !response.includes("readiness"));
      }
    }
  }],
  ["mixed and all-unscanned multipart accounts for every accepted part", async () => {
    const text = (value: string): ScanPart => ({ field: "text", value });
    const file = (value: string, filename: string): ScanPart => ({ field: "files", value, filename });
    for (const carrier of carriers) {
      const mixed = await report(multipart([file("const x = MD5;", "one.js"),
        text("MD5;"), file("", "empty.js"), file("const y = 2;", "two.js")], carrier));
      assert.equal(mixed.findings.length, 2);
      assert.equal(mixed.readiness, null);
      const { inputsAttempted, inputsScanned, inputsUnscanned } = mixed.coverage;
      assert.deepEqual([inputsAttempted, inputsScanned, inputsUnscanned], [4, 3, 1]);
      assert.equal(mixed.summary.totalFilesScanned, 3);
      assert.deepEqual(mixed.coverage.entries.map(({ input, index, status }) => [input, index, status]),
        [["upload", 1, "complete"], ["upload", 2, "unscanned"], ["upload", 3, "complete"], ["paste", 1, "complete"]]);
      const tooLong = " ".repeat(1997) + "MD5;";
      const allSkipped = await report(multipart([
        text(tooLong), file("", "empty.js"), file(tooLong + "\r\n", "large-line.js"),
      ], carrier));
      assert.equal(allSkipped.coverage.status, "partial");
      assert.equal(allSkipped.coverage.inputsAttempted, 3);
      assert.equal(allSkipped.coverage.inputsScanned, 0);
      assert.equal(allSkipped.coverage.inputsUnscanned, 3);
      assert.equal(allSkipped.coverage.omittedLines, 2);
      assert.equal(allSkipped.summary.totalFilesScanned, 0);
      assert.equal(allSkipped.readiness, null);
      assert(allSkipped.coverage.entries.every(entry => entry.status === "unscanned"));
    }
  }],
  ["multipart and explicit wire agree on UTF-16 line limits and positions", async () => {
    let checked = 0;
    let normalized = 0;
    for (const carrier of carriers) for (const input of ["upload", "paste"] as const) {
      for (const width of [1999, 2000, 2001]) for (const end of ["", "\n", "\r\n", "\r"]) {
        const line = "const x = /* 😀 */".padEnd(width - 4) + "MD5;";
        assert.equal(line.length, width);
        assert.equal(Array.from(line).length, width - 1);
        const value = line + end;
        const part = input === "upload" ? { field: "files", value, filename: "foo.js" } : { field: "text", value };
        const req = multipart([part], carrier);
        const parsed = (await req.clone().formData()).get(part.field);
        assert(parsed !== null);
        const received = typeof parsed === "string" ? parsed : await parsed.text();
        if (received !== value) {
          assert(input === "paste" && carrier === "form-data" && (end === "\n" || end === "\r"), "unexpected wire transformation");
          assert.equal(received, line + "\r\n");
          normalized++;
        }
        const data = await report(req);
        const label = [carrier, input, width, JSON.stringify(end)].join(" ");
        checked++;
        const logicalWidth = width + Number(received.endsWith("\r"));
        if (logicalWidth <= 2000) {
          assert.equal(data.coverage.status, "complete", label);
          assert.equal(data.coverage.inputsScanned, 1, label);
          assert.equal(data.coverage.omittedLines, 0, label);
          assert.equal(data.coverage.entries[0].mode, input === "upload" ? "syntax" : "regex-only", label);
          assert.equal(data.readiness?.score, 71, label);
          assert.equal(data.findings.length, 1, label);
          assert.equal(data.findings[0].line, 1, label);
          assert.equal(data.findings[0].column, width - 3, label);
        } else {
          assert.equal(data.coverage.status, "partial", label);
          assert.equal(data.coverage.inputsUnscanned, 1, label);
          assert.equal(data.coverage.omittedLines, 1, label);
          assert.equal(data.readiness, null, label);
          assert.equal(data.findings.length, 0, label);
        }
      }
    }
    assert.equal(checked, 48);
    console.log("line-boundary matrix", { checked, normalizedFormDataTextParts: normalized });
  }],
  ["only CR immediately before LF is excluded from logical length", async () => {
    assert.deepEqual(logicalScanLines("a\r\nb\r"), ["a", "b\r"]);
    assert.deepEqual(logicalScanLines("a\r\r\nb\r\nc"), ["a\r", "b", "c"]);
    const line = "const x = ".padEnd(1996) + "MD5;";
    assert.equal(countOmittedScanLines(line + "\r"), 1);
    assert.equal(countOmittedScanLines(line + "\r\n"), 0);
    assert.equal(countOmittedScanLines(line + "\r\r\n"), 1);
    const core = scanTextWithCoverage("const n = 0;\r\n" + line + "\r\n", "foo.js");
    assert.equal(core.omittedLines, 0);
    assert.equal(core.findings[0].line, 2);
    assert.equal(core.findings[0].column, 1997);
    for (const input of ["upload", "paste"] as const) {
      const value = line + "\r";
      const part = input === "upload" ? { field: "files", value, filename: "bare.js" } : { field: "text", value };
      const req = multipart([part], "wire");
      const parsed = (await req.clone().formData()).get(part.field);
      assert(parsed !== null);
      assert.equal(typeof parsed === "string" ? parsed : await parsed.text(), value);
      const data = await report(req);
      assert.equal(data.coverage.omittedLines, 1);
      assert.equal(data.readiness, null);
      assert.equal(data.findings.length, 0);
    }
  }],
  ["syntax positions incompatible with scan lines use a scoped fallback", async () => {
    for (const delimiter of ["\r", "\u2028", "\u2029"]) {
      const source = "const n = 1;" + delimiter + "const x = MD5;";
      assert.equal(hasNonScanLineBreak(source), true);
      const data = await report(upload(source, "positions.js"));
      assert.equal(data.coverage.status, "partial");
      assert.equal(data.coverage.omittedLines, 0);
      assert.equal(data.coverage.entries[0].mode, "syntax-fallback");
      assert.deepEqual(data.coverage.entries[0].reasons, ["syntax-line-break-mismatch"]);
      assert.equal(data.readiness, null);
      assert.equal(data.findings[0].line, 1);
      assert.equal(data.findings[0].column, source.indexOf("MD5") + 1);
      assert.equal(data.findings[0].sourceContext, undefined);
    }
    assert.equal(hasNonScanLineBreak("a\r\nb\r"), false);
    const css = await report(upload("/* MD5 reference */", "template.css"));
    const pasted = await report(paste("/* MD5 reference */"));
    assert.equal(css.coverage.entries[0].mode, "syntax-fallback");
    assert.deepEqual(css.coverage.entries[0].reasons, ["unsupported-syntax"]);
    assert.equal(css.readiness, null);
    assert.equal(pasted.coverage.status, "complete");
    assert.equal(pasted.coverage.entries[0].mode, "regex-only");
    assert.notEqual(pasted.readiness, null);
  }],
  ["complete zero-match controls distinguish regex and syntax", async () => {
    const cleanPaste = await report(paste("const count = 42;"));
    const cleanUpload = await report(upload("const count = 42;", "source.ts"));
    console.log("no-match", JSON.stringify({ paste: row(cleanPaste), upload: row(cleanUpload) }));
    for (const part of [cleanPaste, cleanUpload]) {
      assert.equal(part.findings.length, 0);
      assert.equal(part.coverage.status, "complete");
      assert.equal(part.coverage.inputsScanned, 1);
      assert.equal(part.coverage.omittedLines, 0);
      assert.equal(part.readiness?.score, 100);
      assert.equal(part.readiness?.grade, "A");
    }
    assert.equal(cleanPaste.coverage.entries[0].mode, "regex-only");
    assert.equal(cleanUpload.coverage.entries[0].mode, "syntax");
  }],
];

async function main() {
  let passes = 0;
  for (const [name, check] of tests) {
    try {
      await check();
      passes++;
      console.log("PASS " + name);
    } catch (error) {
      console.error("FAIL " + name + " — " + (error instanceof Error ? error.message : String(error)));
    }
  }
  console.log(`Web coverage POST checks: ${passes}/${tests.length}`);
  if (passes !== tests.length) process.exitCode = 1;
}
void main();

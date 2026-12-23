import { constants } from "node:fs";
import { open, link, unlink, writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { randomUUID } from "node:crypto";
import { parseArgs } from "node:util";
import { parseComparisonInput, MAX_COMPARISON_BYTES } from "../src/lib/comparison-input";
import { compareReports, comparisonText, type ComparisonInput } from "../src/lib/report-comparison";
import { readComparison } from "../src/lib/comparison-contract";

const usage = "Usage: node node_modules/tsx/dist/cli.mjs scripts/compare-reports.ts BEFORE AFTER [--output FILE] [--text] [--policy-diff]";
let stage = "arguments; " + usage;
async function input(path: string) {
  // Never open a path taken from report content. Reject pipes, devices and large files.
  const handle = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_COMPARISON_BYTES) throw new Error("invalid input file");
    const raw = Buffer.alloc(MAX_COMPARISON_BYTES + 1);
    let used = 0;
    while (used < raw.length) {
      const { bytesRead } = await handle.read(raw, used, raw.length - used, null);
      if (!bytesRead) break;
      used += bytesRead;
    }
    return parseComparisonInput(raw.subarray(0,used));
  } finally { await handle.close(); }
}
async function writeNew(target: string, body: string) {
  const temp = join(dirname(target), ".qs-compare-" + randomUUID());
  try {
    await writeFile(temp,body,{encoding:"utf8",flag:"wx",mode:0o600});
    // Publish only a complete file without replacing an existing path.
    await link(temp,target);
  } finally { await unlink(temp).catch(() => {}); }
}
async function main() {
  const { values, positionals } = parseArgs({
    options:{output:{type:"string"},text:{type:"boolean"},"policy-diff":{type:"boolean"},help:{type:"boolean"}},allowPositionals:true,
  });
  if (values.help && !positionals.length && !values.output && !values.text && !values["policy-diff"]) {
    process.stdout.write(usage + "\n");
    return;
  }
  if (positionals.length !== 2 || values.help || values.output === "") throw new Error("arguments");
  stage = "inputs; choose two local UTF-8 reports, each within the comparison limits";
  const before = await input(positionals[0]), after = await input(positionals[1]);
  stage = "validation; use matching supported inventory or restricted reports and the local installed validator";
  const { assertContract } = await import("../src/lib/report-contracts");
  const prepared = [before,after].map(value => {
    if (!value || typeof value !== "object") throw new Error("invalid report");
    const format = "format" in value && value.format === "quantumsafe-redacted" ? "redacted" : "inventory";
    assertContract(format,value);
    return value as ComparisonInput;
  });
  let body: string;
  if (values["policy-diff"]) {
    const { comparePolicyDiff, policyDiffText } = await import("../src/lib/policy-diff");
    const { readPolicyDiff } = await import("../src/lib/policy-diff-contract");
    const result = comparePolicyDiff(prepared[0],prepared[1]);
    if (!readPolicyDiff(result)) throw new Error("inconsistent detailed result");
    body = values.text ? policyDiffText(result) : JSON.stringify(result,null,2) + "\n";
    if (Buffer.byteLength(body,"utf8")>MAX_COMPARISON_BYTES) throw new Error("detailed result exceeds budget");
  } else {
    const result = compareReports(prepared[0],prepared[1]);
    if (!readComparison(result)) throw new Error("inconsistent result");
    body = values.text ? comparisonText(result) : JSON.stringify(result,null,2) + "\n";
  }
  if (values.output !== undefined) {
    stage = "output; choose a new path on a local filesystem that supports hard links";
    await writeNew(values.output,body);
  } else {
    stage = "output; check the output destination";
    process.stdout.write(body);
  }
}
void main().catch(() => { process.stderr.write("Comparison refused (" + stage + ").\n"); process.exitCode = 2; });

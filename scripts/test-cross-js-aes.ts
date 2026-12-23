/** Native TypeScript AST tests only; the source strings are supplied as data, never evaluated. */
import { writeFileSync } from "node:fs";
import { annotateSource } from "../src/lib/source-context";
import { scanText } from "../src/lib/scanner";
import { aesRows, assertAesFixture, readFixtures } from "./aes-regression-fixtures";

let failures = 0, sites = 0, operations = 0, assertions = 0;
const rows: string[][] = [];
const observe = process.argv.includes("--observe-baseline");
const only = process.argv.find(arg => /^--case=D[0-9]+$/.test(arg))?.slice(7);
const fixtures = readFixtures(only);
for (const fixture of fixtures) {
  const { id, description, source } = fixture;
  const result = annotateSource(source, "fixture.ts", scanText(source, "fixture.ts"));
  const semantic = aesRows(result.findings);
  const payload = semantic.filter(x => ["encrypt", "decrypt", "update"].includes(x.dataFlow!.aes!.role));
  let error = "";
  try {
    if (result.status !== "parsed") throw new Error("actual native TypeScript parser must return parsed");
    assertions++;
    assertions += assertAesFixture(fixture, result.findings, "parser");
  } catch (e) {
    failures++;
    error = (e as Error).message.split("\n")[0];
    if (!observe) console.error(`${id}: ${error}`);
  }
  sites += semantic.length;
  operations += payload.length;
  rows.push([id, description, `parser=${result.status};sites=${semantic.length};payload=${payload.length};${error}`,
    `scripts/test-cross-js-aes.ts#${id}`, error ? "fail" : "pass"]);
}
const csvIndex = process.argv.indexOf("--report");
if (csvIndex !== -1) {
  const csv = [["ID","expected","observed","source test reference","status"], ...rows]
    .map(row => row.map(x => `"${x.replace(/"/g, '""')}"`).join(",")).join("\n");
  writeFileSync(process.argv[csvIndex + 1], csv + "\n", "utf8");
}
console.log(`Cross JS matrix: ${fixtures.length} cases, ${assertions} attempted assertions, ${sites} semantic sites, ${operations} payload sites, ${failures} unmet`);
process.exitCode = failures && !observe ? 1 : 0;

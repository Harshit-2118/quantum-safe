import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { execFileSync } from "node:child_process";
import path from "node:path";

// Source archives and container checkouts need the same freshness check.
const snapshot = () => Object.fromEntries(readdirSync("schemas").filter(name => name.endsWith(".schema.json")).sort()
  .map(name => [name, readFileSync(path.join("schemas", name), "utf8").replace(/\r\n/g, "\n")]));
const before = snapshot();
execFileSync(process.execPath, [path.resolve("node_modules/tsx/dist/cli.mjs"), "scripts/generate-report-schemas.ts"], { stdio: "inherit" });
assert.deepEqual(snapshot(), before, "Committed report schemas are stale; regenerate and review them.");
console.log("Committed report schemas match their generator.");

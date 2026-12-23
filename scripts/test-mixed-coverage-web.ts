/** In-process installed Next handler and browser readers. Never executes fixture modules. */
import { NextRequest } from "next/server";
import { POST } from "../src/app/api/route";
import { buildCbom, buildSarif } from "../src/lib/export-formats";
import type { TlsSourceReport } from "../src/lib/source-tls-report";
import { buildWebCsv, buildWebJson, readWebReport } from "../src/lib/web-scan-report";
import matrix from "./fixtures/evidence-mixed-challenge.json";

const selected = new Set(["EMX04", "EMX06", "EMX08"]);
async function main() {
  const results: { id: string; passed: boolean; sourceTls: TlsSourceReport | object }[] = [];
  for (const fixture of matrix.filter(row => selected.has(row.id))) {
    const form = new FormData();
    form.set("sourceTls", "1");
    const entries = Object.entries(fixture.files).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
    const canaries = [...fixture.canaries];
    for (const [i, [name, source]] of entries.entries()) {
      if (typeof source !== "string") throw new Error("Invalid fixture input");
      const label = "EMX_UPLOAD_PRIVATE_" + i;
      canaries.push(label);
      form.append("files", new File([source], label + (name.endsWith(".py") ? ".py" : ".ts")));
    }
    const response = await POST(new NextRequest("http://localhost/api", { method: "POST", body: form }));
    if (response.status !== 200) throw new Error("Unexpected route status");
    const raw = await response.text();
    const candidate: unknown = JSON.parse(raw);
    const checked = readWebReport(candidate);
    const safe = JSON.stringify([buildWebJson(candidate), buildWebCsv(candidate), buildSarif(candidate), buildCbom(candidate)]);
    const reasons = checked?.coverage?.entries.flatMap(entry => entry.reasons);
    const passed = Boolean(checked?.sourceTls && checked.coverage?.status === "partial" && !checked.readiness &&
      reasons?.includes("unsupported-syntax") && (fixture.id !== "EMX06" || reasons.includes("syntax-error")) &&
      !canaries.some(value => raw.includes(value) || safe.includes(value)));
    results.push({ id: fixture.id, passed, sourceTls: checked?.sourceTls ?? {} });
  }
  console.log(JSON.stringify({ results }));
  return Number(results.some(row => !row.passed));
}
void main().then(exit => { process.exitCode = exit; }).catch(() => {
  console.error("Mixed web consumer failed without a usable report.");
  process.exitCode = 2;
});

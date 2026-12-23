import { readFile } from "node:fs/promises";
import { assertContract, hasLegacyTlsEvidence, type ContractName } from "../src/lib/report-contracts";

async function main() {
  const [contract, file, ...extra] = process.argv.slice(2);
  if (!["inventory", "actions", "reviews", "redacted", "snapshot", "staging", "source-tls"].includes(contract) || !file || extra.length) {
    throw new Error("Usage: npm run validate:report -- inventory|actions|reviews|redacted|snapshot|staging|source-tls <file>");
  }
  const value: unknown = JSON.parse(await readFile(file, "utf8"));
  assertContract(contract as ContractName, value);
  if (hasLegacyTlsEvidence(contract as ContractName, value)) {
    console.warn("Legacy TLS evidence: old signature and verification fields are archival; certificate attribution is ambiguous and not reverified.");
  }
  console.log("Report contract is valid. This does not attest runtime truth or authorize changes.");
}
void main().catch(() => { console.error("Report validation failed. Check the contract name, file, and committed schema."); process.exitCode = 2; });

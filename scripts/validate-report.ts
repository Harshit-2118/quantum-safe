import { readFile } from "node:fs/promises";
import { assertContract, type ContractName } from "../src/lib/report-contracts";

async function main() {
  const [contract, file, ...extra] = process.argv.slice(2);
  if (!["inventory", "actions", "reviews", "redacted", "snapshot", "staging"].includes(contract) || !file || extra.length) {
    throw new Error("Usage: npm run validate:report -- inventory|actions|reviews|redacted|snapshot|staging <file>");
  }
  assertContract(contract as ContractName, JSON.parse(await readFile(file, "utf8")));
  console.log("Report contract is valid. This does not attest runtime truth or authorize changes.");
}
void main().catch(() => { console.error("Report validation failed. Check the contract name, file, and committed schema."); process.exitCode = 2; });

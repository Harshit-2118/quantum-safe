/** Offline-only validation and serialization. Importing this module never invokes
 * migration, OpenSSL, a socket, or a target program. */
import { assertContract } from "./report-contracts";
import { writePrivateArtifact } from "./private-atomic-writer.mjs";

export async function writeStagingReport(destination: string, report: unknown): Promise<void> {
  assertContract("staging", report);
  await writePrivateArtifact(destination, JSON.stringify(report, null, 2) + "\n", { policy: "create-only" });
}

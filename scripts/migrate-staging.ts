import { parseArgs } from "node:util";
import { mkdtemp, readFile, rm, writeFile, access } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import net from "node:net";
import https from "node:https";
import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import recipe from "../recipes/openssl35-hybrid.json";
import { probeTLS, parseHandshake, runOpenSSL } from "../src/lib/tls-inventory";
import { digest, toolVersion, gitProvenance } from "../src/lib/cli-evidence";
import { assertContract } from "../src/lib/report-contracts";

async function stop(server: ChildProcess | undefined) {
  if (!server || !server.pid || server.exitCode !== null || server.signalCode !== null) return;
  const closed = once(server, "close");
  server.kill();
  await closed;
}
async function start(openssl: string, port: number, cert: string, key: string, groups: string) {
  const server = spawn(openssl, ["s_server", "-accept", "127.0.0.1:" + port, "-cert", cert, "-key", key,
    "-tls1_3", "-groups", groups, "-serverpref", "-www"], { stdio: "ignore", windowsHide: true });
  let startupError: Error | undefined;
  server.once("error", error => { startupError = error; });
  for (let attempt = 0; attempt < 40; attempt++) {
    if (startupError || server.exitCode !== null) { await stop(server); throw startupError ?? new Error("Staging server exited"); }
    const ready = await new Promise<boolean>(resolve => {
      const socket = net.connect(port, "127.0.0.1");
      socket.setTimeout(250, () => { socket.destroy(); resolve(false); });
      socket.once("connect", () => { socket.destroy(); resolve(true); });
      socket.once("error", () => resolve(false));
    });
    if (ready) return server;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  await stop(server);
  throw new Error("Staging server readiness timed out");
}
async function smoke(port: number, ca: string) {
  return new Promise<{ status: number; certificateValidated: boolean }>((resolve, reject) => {
    const request = https.get({ hostname: "127.0.0.1", port, servername: "localhost", path: "/", ca,
      rejectUnauthorized: true, agent: false }, response => {
      response.resume();
      response.once("end", () => resolve({ status: response.statusCode ?? 0, certificateValidated: true }));
      response.once("error", reject);
    });
    request.setTimeout(5000, () => request.destroy(new Error("HTTP smoke timeout")));
    request.once("error", reject);
  });
}
async function main() {
  const { values } = parseArgs({ options: { openssl: { type: "string", default: "openssl" },
    output: { type: "string" }, "exercise-rollback": { type: "boolean" }, help: { type: "boolean" } } });
  if (values.help) { console.log("Usage: npm run migrate:staging -- --openssl <OpenSSL-3.5-executable> --output <new-report.json>"); return; }
  if (!values.output) throw new Error("--output is required");
  const output = path.resolve(values.output);
  try { await access(output); throw new Error("Output already exists. Choose a new report path."); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  const openssl = values.openssl!;
  const version = await runOpenSSL(openssl, ["version"], 5000);
  if (version.exitCode !== 0 || !/^OpenSSL 3\.5\./.test(version.output)) throw new Error("This recipe supports OpenSSL 3.5.x.");
  const capabilities = await runOpenSSL(openssl, ["list", "-tls1_3", "-tls-groups"], 5000);
  if (capabilities.exitCode !== 0 || !/\bX25519MLKEM768\b/.test(capabilities.output)) throw new Error("Hybrid group unavailable in this OpenSSL build.");
  const directory = await mkdtemp(path.join(tmpdir(), "qs-migration-"));
  let server: ChildProcess | undefined;
  const stages: { name: string; configuration: string; observedAt: string; probes: Awaited<ReturnType<typeof probeTLS>>;
    classical: ReturnType<typeof parseHandshake>; smoke: Awaited<ReturnType<typeof smoke>>; passed: boolean }[] = [];
  const failures: string[] = [];
  const startedAt = new Date().toISOString();
  let certFingerprint: string | null = null;
  let port: number | null = null;
  try {
    const cert = path.join(directory, "cert.pem");
    const key = path.join(directory, "key.pem");
    const generated = await runOpenSSL(openssl, ["req", "-x509", "-newkey", "rsa:2048", "-noenc", "-keyout", key,
      "-out", cert, "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], 15000);
    if (generated.exitCode !== 0) throw new Error("Temporary staging certificate generation failed");
    const ca = await readFile(cert, "utf8");
    certFingerprint = digest(ca);
    const listener = net.createServer();
    await new Promise<void>(resolve => listener.listen(0, "127.0.0.1", resolve));
    port = (listener.address() as net.AddressInfo).port;
    await new Promise<void>(resolve => listener.close(() => resolve()));
    const stage = async (name: "before" | "after" | "rollback") => {
      await stop(server);
      server = undefined;
      server = await start(openssl, port!, cert, key, recipe[name].groups);
      const probes = await probeTLS("https://localhost:" + port, openssl, cert, 5000);
      const classical = parseHandshake(await runOpenSSL(openssl, ["s_client", "-connect", "127.0.0.1:" + port,
        "-servername", "localhost", "-brief", "-verify_return_error", "-verify_hostname", "localhost", "-CAfile", cert,
        "-tls1_3", "-groups", "X25519"], 5000), { identityVerification: { host: "localhost", mode: "required" } });
      const http = await smoke(port!, ca);
      const hybridExpected = name === "after";
      const passed = probes.baseline.outcome === "validated" && probes.baseline.hostnameValidation === "valid" &&
        classical.outcome === "validated" && classical.hostnameValidation === "valid" &&
        classical.negotiatedGroup === "X25519" && !classical.verifiedHybridKeyExchange && http.status === 200 &&
        (hybridExpected ? probes.hybrid.verifiedHybridKeyExchange : probes.hybrid.outcome === "protocol-rejected");
      stages.push({ name, configuration: recipe[name].groups, observedAt: new Date().toISOString(), probes, classical, smoke: http, passed });
      if (!passed) throw new Error(name + " verification gate failed");
    };
    try {
      await stage("before"); await stage("after");
      if (values["exercise-rollback"]) throw new Error("Intentional post-apply failure for rollback rehearsal");
    }
    catch (error) { failures.push(error instanceof Error ? error.message : String(error)); }
    // Restore the original configuration even when an apply or verification gate fails.
    try { await stage("rollback"); }
    catch (error) { failures.push("Rollback failure: " + (error instanceof Error ? error.message : String(error))); }
  } catch (error) { failures.push(error instanceof Error ? error.message : String(error)); }
  finally {
    await stop(server);
    await rm(directory, { recursive: true, force: true });
  }
  const passed = failures.length === 0 && stages.length === 3 && stages.every(stage => stage.passed);
  const report = { schemaVersion: "1.0", recipe, recipeSha256: digest(JSON.stringify(recipe)), toolVersion,
    clientVersion: version.output.trim(), nodeVersion: process.version, platform: process.platform, architecture: process.arch,
    implementation: gitProvenance(process.cwd()), startedAt, finishedAt: new Date().toISOString(),
    environment: "ephemeral loopback staging", port, certificatePemSha256: certFingerprint,
    stages, failures, passed, intentionalFailureExercise: values["exercise-rollback"] ?? false,
    finalState: "staging server stopped and temporary certificate material removed",
    scope: "Validated TLS 1.3 hybrid key agreement and classical fallback in this staging harness. RSA certificate authentication remains classical." };
  assertContract("staging", report);
  await writeFile(output, JSON.stringify(report, null, 2) + "\n", { flag: "wx" });
  console.log("Staging migration " + (passed ? "passed" : "failed") + ". Report saved to " + output);
  process.exitCode = passed ? 0 : 1;
}
void main().catch(error => { console.error(error instanceof Error ? error.message : String(error)); process.exitCode = 2; });

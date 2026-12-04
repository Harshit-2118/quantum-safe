import { execFile } from "node:child_process";
import { isIP } from "node:net";

export type CommandResult = { output: string; exitCode: number | null; errorCode: string | null };
export function runOpenSSL(executable: string, args: string[], timeout: number): Promise<CommandResult> {
  return new Promise(resolve => {
    const child = execFile(executable, args, { timeout, maxBuffer: 128 * 1024, windowsHide: true }, (error, stdout, stderr) => {
      const failure = error as (Error & { code?: string | number; killed?: boolean }) | null;
      resolve({ output: (stdout + stderr).slice(0, 128 * 1024),
        exitCode: failure ? (typeof failure.code === "number" ? failure.code : null) : 0,
        errorCode: failure?.killed ? "TIMEOUT" : typeof failure?.code === "string" ? failure.code : null });
    });
    child.stdin?.end();
  });
}
export function parseHandshake(result: CommandResult) {
  const text = result.output;
  const protocol = text.match(/Protocol version:\s*(\S+)/)?.[1] ?? null;
  const cipher = text.match(/Ciphersuite:\s*(\S+)/)?.[1] ?? null;
  const group = text.match(/(?:Peer Temp Key|Negotiated TLS1\.3 group):\s*([^,\r\n]+)/)?.[1]?.trim() ?? null;
  const signature = text.match(/Signature type:\s*(\S+)/)?.[1] ?? null;
  const address = text.match(/Connecting to\s+(\S+)/)?.[1] ?? null;
  let outcome = "unclassified-failure";
  if (result.errorCode === "TIMEOUT") outcome = "timeout";
  else if (result.errorCode === "ENOENT") outcome = "client-unavailable";
  else if (/verify error|certificate verify failed|Verification error/i.test(text)) outcome = "certificate-failure";
  else if (/no suitable groups|group.*cannot be set|invalid.*group|unknown.*group/i.test(text)) outcome = "unsupported-client-group";
  else if (/alert handshake failure|no shared cipher|alert protocol version|no suitable key share/i.test(text)) outcome = "protocol-rejected";
  else if (/BIO_connect|connect:errno|Connection refused|Name or service not known|getaddrinfo|connection timed out/i.test(text)) outcome = "network-failure";
  else if (result.exitCode === 0 && /Verification:\s*OK/.test(text) && protocol && cipher) outcome = "validated";
  return { outcome, certificateValidation: outcome === "validated" ? "valid" : outcome === "certificate-failure" ? "failed" : "unknown",
    protocol, cipher, negotiatedGroup: group, certificateSignatureAlgorithm: signature, connectedAddress: address,
    verifiedHybridKeyExchange: outcome === "validated" && protocol === "TLSv1.3" && group === "X25519MLKEM768",
    rawEvidence: text, exitCode: result.exitCode, errorCode: result.errorCode };
}
export function parseTarget(input: string) {
  const url = new URL(input);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || url.pathname !== "/") {
    throw new Error("TLS targets must be HTTPS origins without credentials, paths, queries, or fragments.");
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ""), port: url.port || "443", origin: url.origin };
}
export async function probeTLS(input: string, executable: string, caFile: string | undefined, timeout: number) {
  const target = parseTarget(input);
  const version = await runOpenSSL(executable, ["version"], timeout);
  const capabilities = await runOpenSSL(executable, ["list", "-tls1_3", "-tls-groups"], timeout);
  const hybridAvailable = capabilities.exitCode === 0 && /\bX25519MLKEM768\b/i.test(capabilities.output);
  const connect = isIP(target.host) === 6 ? "[" + target.host + "]:" + target.port : target.host + ":" + target.port;
  const args = ["s_client", "-connect", connect, "-servername", target.host, "-brief", "-verify_return_error",
    isIP(target.host) ? "-verify_ip" : "-verify_hostname", target.host, ...(caFile ? ["-CAfile", caFile] : [])];
  const baseline = parseHandshake(await runOpenSSL(executable, args, timeout));
  const hybrid = hybridAvailable
    ? parseHandshake(await runOpenSSL(executable, [...args, "-tls1_3", "-groups", "X25519MLKEM768"], timeout))
    : { outcome: "unsupported-client-group", certificateValidation: "unknown", verifiedHybridKeyExchange: false,
      rawEvidence: capabilities.output, negotiatedGroup: null };
  return { target, observedAt: new Date().toISOString(), clientVersion: version.output.trim(), clientCapabilities: capabilities,
    postQuantumAuthentication: "not established",
    caSource: caFile ? "user-supplied CA bundle" : "OpenSSL default trust store", baseline, hybrid,
    scope: "One endpoint from this probe location and time. Certificate authentication and each other hop require separate evidence." };
}
export type ConnectionReference = { path: string; line: number; url: string; source: string; destination: string; transport: string };
export function connectionReferences(content: string, file: string): ConnectionReference[] {
  const records: ConnectionReference[] = [];
  content.split("\n").forEach((line, index) => {
    for (const match of line.matchAll(/https?:\/\/[^\s"'<>\x60\\)]+/g)) {
      try {
        const url = new URL(match[0]);
        if (url.username || url.password) continue;
        records.push({ path: file, line: index + 1, url: url.origin,
          source: /^(templates|static)\//.test(file) ? "browser" : "application or tooling",
          destination: url.hostname, transport: url.protocol === "https:" ? "HTTPS declaration" : "HTTP declaration" });
      } catch {
        records.push({ path: file, line: index + 1, url: "dynamic URL", source: "unknown", destination: "unknown", transport: "unresolved declaration" });
      }
    }
  });
  return records;
}

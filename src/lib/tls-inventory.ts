import { execFile } from "node:child_process";
import { isIP } from "node:net";

const MAX_DIAGNOSTICS = 128 * 1024;
const HYBRID_GROUP = "X25519MLKEM768";
const TLS13_CIPHERS = new Set([
  "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
  "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256",
]);
export type CommandResult = { output: string; exitCode: number | null; errorCode: string | null };
export type TlsOutcome = "validated" | "timeout" | "client-unavailable" | "certificate-failure" |
  "unsupported-client-group" | "protocol-rejected" | "network-failure" | "unclassified-failure" | "capability-query-failed";
export type TlsReason = "verification-passed" | "verification-not-reported" | "verification-rejected" |
  "hostname-mismatch" | "chain-validation-failed" | "contradictory-evidence" | "malformed-evidence" |
  "client-not-found" | "command-timeout" | "command-output-limit" | "command-error" | "command-nonzero" |
  "local-group-unsupported" | "capability-query-failed" | "capability-output-unrecognized" |
  "local-group-not-listed" | "protocol-rejected" | "connection-failed";
type UnknownReason = "not-reported" | "ambiguous" | "signature-type-only" | "certificate-source-unavailable" |
  "certificate-source-invalid" | "verification-context-unavailable" | "verification-not-successful" | "probe-not-attempted";
const UNKNOWN_FIELDS = [
  "protocol", "cipher", "negotiatedGroup", "connectedAddress", "peerHandshakeSignatureScheme",
  "leafCertificatePublicKeyType", "leafCertificateIssuerSignatureAlgorithm", "presentedCertificateChainLength",
  "verificationTargetHost", "hostnameValidation",
] as const;
type Unknowns = Record<typeof UNKNOWN_FIELDS[number], UnknownReason | null>;

export type SameConnectionCertificateEvidence = {
  /** Structured certificate-specific metadata from the same captured connection, not a handshake label. */
  source: "same-connection-x509";
  leafPublicKeyType?: string | null;
  leafIssuerSignatureAlgorithm?: string | null;
  presentedChainLength?: number | null;
};
export type HandshakeContext = {
  /** Only pass this when the actual command required verification of this DNS name or IP address. */
  identityVerification?: { host: string; mode: "required" };
  /** Only pass trustworthy same-connection metadata if it already exists; default probes do not collect it. */
  certificateEvidence?: SameConnectionCertificateEvidence;
};

/** OpenSSL brief handshake diagnostics go to stderr; s_client stdout can carry peer application bytes. */
export function selectOpenSSLOutput(command: string | undefined, stdout: string, stderr: string, succeeded: boolean): string {
  return (command === "s_client" ? stderr : command === "list" && succeeded ? stdout : stdout + stderr).slice(0, MAX_DIAGNOSTICS);
}

export function runOpenSSL(executable: string, args: string[], timeout: number): Promise<CommandResult> {
  return new Promise(resolve => {
    const child = execFile(executable, args, { timeout, maxBuffer: MAX_DIAGNOSTICS, windowsHide: true }, (error, stdout, stderr) => {
      const failure = error as (Error & { code?: string | number; killed?: boolean }) | null;
      resolve({
        output: selectOpenSSLOutput(args[0], stdout, stderr, !failure),
        exitCode: failure ? (typeof failure.code === "number" ? failure.code : null) : 0,
        errorCode: typeof failure?.code === "string" ? failure.code : failure?.killed ? "TIMEOUT" : null,
      });
    });
    child.stdin?.end();
  });
}

function canonicalHost(value: unknown): string | null {
  if (typeof value !== "string" || value.length > 253 || !value.length) return null;
  if (isIP(value) === 6) {
    try { return new URL("https://[" + value + "]").hostname.slice(1, -1); }
    catch { return null; }
  }
  if (isIP(value) === 4) return value;
  const name = value.endsWith(".") ? value.slice(0, -1) : value;
  return name.split(".").every(label => /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(label))
    ? value.toLowerCase() : null;
}

// A presented match can contradict the required invocation, but cannot identify
// which host was actually required. Partial wildcard spellings stay opaque.
function incompatiblePeername(label: string, expectedHost: string): boolean {
  const key = (host: string) => host.replace(/\.$/, "");
  const exact = canonicalHost(label);
  if (exact !== null) return key(exact) !== key(expectedHost);
  if (!label.startsWith("*.")) return false;
  const suffix = canonicalHost(label.slice(2));
  if (!suffix || isIP(suffix)) return false;
  if (isIP(expectedHost)) return true;
  const labels = key(expectedHost).split(".");
  return labels.slice(1).join(".") !== key(suffix);
}

type Field = { value: string | null; reason: "not-reported" | "ambiguous" | null; invalid: boolean };
const cleanToken = (value: string) => /^[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}$/.test(value) ? value : null;
const modernScheme = (value: string) => {
  const lower = value.toLowerCase();
  return /^(?:[a-z][a-z0-9]*(?:_[a-z0-9]+)+|ed25519|ed448)$/.test(lower) && lower.length <= 96 ? lower : null;
};

function field(lines: string[], label: RegExp, normalize: (value: string, line: string) => string | null,
  allowRepeated = false): Field {
  let found = false, invalid = false;
  const values = new Set<string>();
  let rows = 0;
  for (const line of lines) {
    const match = line.match(label);
    if (!match) continue;
    found = true;
    const candidate = normalize(match[1].trim(), line);
    if (candidate === null) invalid = true;
    else values.add(candidate);
    rows++;
  }
  if (invalid || values.size > 1 || (!allowRepeated && rows > 1)) {
    return { value: null, reason: "ambiguous", invalid: true };
  }
  return { value: values.values().next().value ?? null, reason: found ? null : "not-reported", invalid: false };
}

function groupName(value: string, line: string): string | null {
  // Old temporary-key lines may identify ECDH separately from its named curve.
  // A DH key size alone does not identify the negotiated named group.
  const parts = value.split(",").map(part => part.trim());
  const legacyCurve = /^ECDH$/i.test(parts[0]);
  if (/^\s*Negotiated TLS1\.3 group:/i.test(line)) {
    if (parts.length !== 1 || legacyCurve) return null;
  } else if ((legacyCurve && (parts.length !== 3 || !/^\d+ bits$/i.test(parts[2]))) ||
      (!legacyCurve && (parts.length > 2 || (parts.length === 2 && !/^\d+ bits$/i.test(parts[1]))))) return null;
  const name = legacyCurve ? parts[1] : parts[0];
  if (!cleanToken(name) || /^\d/.test(name) || /^DH$/i.test(name)) return null;
  const lower = name.toLowerCase();
  if (legacyCurve && lower === HYBRID_GROUP.toLowerCase()) return null;
  return lower === HYBRID_GROUP.toLowerCase() ? HYBRID_GROUP : lower === "x25519" ? "X25519" : lower === "x448" ? "X448" : name;
}

function probeFailure(result: CommandResult): { outcome: TlsOutcome; reason: TlsReason } | null {
  switch (result.errorCode) {
    case "ETIMEDOUT":
    case "TIMEOUT": return { outcome: "timeout", reason: "command-timeout" };
    case "ENOENT": return { outcome: "client-unavailable", reason: "client-not-found" };
    case "ERR_CHILD_PROCESS_STDIO_MAXBUFFER":
    case "ENOBUFS": return { outcome: "unclassified-failure", reason: "command-output-limit" };
    case null: return null;
    default: return { outcome: "unclassified-failure", reason: "command-error" };
  }
}

function readCertificateEvidence(input: SameConnectionCertificateEvidence | undefined, noCertificate: boolean) {
  let reason: UnknownReason = "certificate-source-unavailable";
  if (input?.source === "same-connection-x509" && !noCertificate) {
    const key = input.leafPublicKeyType ?? null;
    const issuerSignature = input.leafIssuerSignatureAlgorithm ?? null;
    const chainLength = input.presentedChainLength ?? null;
    const safeLabel = (value: unknown) => value === null || (typeof value === "string" &&
      /^[A-Za-z0-9][A-Za-z0-9_.+()/-]{0,95}$/.test(value));
    if (safeLabel(key) && safeLabel(issuerSignature) &&
        (chainLength === null || (Number.isInteger(chainLength) && chainLength >= 1 && chainLength <= 32))) {
      return { source: input.source, key, issuerSignature, chainLength, reason: "not-reported" as const };
    }
  }
  if (input !== undefined) reason = "certificate-source-invalid";
  return { source: null, key: null, issuerSignature: null, chainLength: null, reason };
}

export function parseHandshake(result: CommandResult, context: HandshakeContext = {}) {
  const text = typeof result.output === "string" ? result.output.slice(0, MAX_DIAGNOSTICS) : "";
  const lines = text.split(/\r?\n/);
  const protocol = field(lines, /^\s*Protocol version:\s*(.*?)\s*$/i,
    value => /^TLSv1(?:\.[0-3])?$/.test(value) ? value : null);
  const cipher = field(lines, /^\s*Ciphersuite:\s*(.*?)\s*$/i,
    value => /(?:^|[-_])(?:NONE|NULL|UNDEFINED)(?:$|[-_])/i.test(value) ? null : cleanToken(value));
  // Legacy brief and newer negotiated-group labels can both describe the same group.
  // A plain DH bit count does not establish a named group, but can contradict one.
  const dh = /^\s*(?:Peer|Server) Temp Key:\s*DH,\s*(\d+) bits\s*$/i;
  const dhRows = lines.flatMap(line => { const match = line.match(dh); return match ? [match[1]] : []; });
  const groupLines = lines.filter(line => !dh.test(line));
  const group = field(groupLines, /^\s*(?:(?:Peer|Server) Temp Key|Negotiated TLS1\.3 group):\s*(.*?)\s*$/i, groupName, true);
  const establishedRows = lines.filter(line => /^\s*CONNECTION ESTABLISHED\s*$/i.test(line)).length;
  const address = field(lines, /^\s*Connecting to\s+(.*?)\s*$/i,
    value => /^[A-Za-z0-9.:%\[\]_-]{1,253}$/.test(value) ? value : null);
  const signatureLabel = field(lines, /^\s*(?:Peer )?Signature type:\s*(.*?)\s*$/i, cleanToken);
  const signature = signatureLabel.value === null ? null : modernScheme(signatureLabel.value);
  const verification = field(lines, /^\s*Verification:\s*(.*?)\s*$/i,
    value => value.length > 0 && value.length <= 256 ? value : null);
  // A certificate can have an empty subject and SAN identities. Do not retain
  // subject text; recognize only the anchored, unique brief certificate marker.
  const peerCertificateMarkers = lines.filter(line => /^\s*Peer certificate:[^\r\n]*$/i.test(line)).length;
  const noCertificate = lines.some(line => /^\s*(?:No peer certificate(?: or raw public key)?(?: available| presented)?|Peer used raw public key)\s*$/i.test(line));
  const certificate = readCertificateEvidence(context.certificateEvidence, noCertificate || peerCertificateMarkers > 1);
  const verificationTargetHost = context.identityVerification?.mode === "required"
    ? canonicalHost(context.identityVerification.host) : null;
  // Subject and presented peername are endpoint data, never failure evidence or identity binding.
  const diagnostics = lines.filter(line => !/^\s*(?:Peer certificate|Verified peername):/i.test(line));
  const diagnosticText = diagnostics.join("\n");
  const hostMismatch = diagnostics.some(line =>
    /^\s*(?:(?:verify error|verification error|verify return code):[^\r\n]*|)(?:host(?:name| name)|IP address) mismatch\b/i.test(line));
  const chainFailure = diagnostics.some(line => /^\s*(?:verify error:|verification error:|verify return code:\s*[1-9]\d*\b|certificate verify failed\b)/i.test(line)
    || /(?:^|:)certificate verify failed\b/i.test(line));
  const peername = field(lines, /^\s*Verified peername:\s*(.*?)\s*$/i,
    value => value.length > 0 && value.length <= 253 ? value : null);
  const contradictions = protocol.invalid || cipher.invalid || group.invalid || address.invalid || signatureLabel.invalid ||
    verification.invalid || peername.invalid || establishedRows > 1 || peerCertificateMarkers > 1 ||
    (noCertificate && peerCertificateMarkers !== 0) ||
    (group.value === HYBRID_GROUP && protocol.value !== null && protocol.value !== "TLSv1.3") ||
    dhRows.length > 1 || (dhRows.length === 1 && group.value !== null && group.value.toLowerCase() !== "ffdhe" + dhRows[0]) ||
    (peername.value !== null && verificationTargetHost !== null && incompatiblePeername(peername.value, verificationTargetHost));

  let failure = probeFailure(result);
  if (typeof result.output !== "string") failure = { outcome: "unclassified-failure", reason: "malformed-evidence" };
  else if (result.output.length > MAX_DIAGNOSTICS || /[\u0000\u001b]/.test(text)) {
    failure = { outcome: "unclassified-failure", reason: result.output.length > MAX_DIAGNOSTICS ? "command-output-limit" : "malformed-evidence" };
  }
  if (!failure) {
    if (hostMismatch) failure = { outcome: "certificate-failure", reason: "hostname-mismatch" };
    else if (chainFailure) failure = { outcome: "certificate-failure", reason: "chain-validation-failed" };
    else if (/no suitable groups|group.*cannot be set|invalid.*group|unknown.*group/i.test(diagnosticText)) failure = { outcome: "unsupported-client-group", reason: "local-group-unsupported" };
    else if (/alert handshake failure|no shared cipher|alert protocol version|no suitable key share|alert no application protocol/i.test(diagnosticText)) failure = { outcome: "protocol-rejected", reason: "protocol-rejected" };
    else if (/BIO_connect|connect:errno|Connection refused|Name or service not known|getaddrinfo|connection timed out/i.test(diagnosticText)) failure = { outcome: "network-failure", reason: "connection-failed" };
    else if (contradictions) failure = { outcome: "unclassified-failure", reason: "contradictory-evidence" };
    else if (noCertificate || (verification.value !== null && verification.value !== "OK")) {
      failure = { outcome: "certificate-failure", reason: "verification-rejected" };
    } else if (result.exitCode !== 0) failure = { outcome: "unclassified-failure", reason: "command-nonzero" };
    else if (verification.value !== "OK" || peerCertificateMarkers !== 1) {
      failure = { outcome: "unclassified-failure", reason: "verification-not-reported" };
    }
    else if (protocol.value === null || cipher.value === null || establishedRows !== 1 ||
        (protocol.value === "TLSv1.3" && !TLS13_CIPHERS.has(cipher.value))) {
      failure = { outcome: "unclassified-failure", reason: "malformed-evidence" };
    }
  }
  const outcome = failure?.outcome ?? "validated";
  const reason = failure?.reason ?? "verification-passed";
  const certificateValidation = outcome === "validated" ? "valid" as const
    : outcome === "certificate-failure" ? "failed" as const : "unknown" as const;
  const hostnameValidation = reason === "hostname-mismatch" ? "failed" as const
    : outcome === "validated" && verificationTargetHost !== null ? "valid" as const : "unknown" as const;
  const unknownReasons: Unknowns = {
    protocol: protocol.reason, cipher: cipher.reason, negotiatedGroup: group.reason, connectedAddress: address.reason,
    peerHandshakeSignatureScheme: signature === null ? signatureLabel.reason ?? "signature-type-only" : null,
    leafCertificatePublicKeyType: certificate.key === null ? certificate.reason : null,
    leafCertificateIssuerSignatureAlgorithm: certificate.issuerSignature === null ? certificate.reason : null,
    presentedCertificateChainLength: certificate.chainLength === null ? certificate.reason : null,
    verificationTargetHost: verificationTargetHost === null ? "verification-context-unavailable" : null,
    hostnameValidation: hostnameValidation === "unknown"
      ? verificationTargetHost === null ? "verification-context-unavailable" : "verification-not-successful" : null,
  };
  return {
    evidenceVersion: "2.0" as const, outcome, reason, certificateValidation, hostnameValidation,
    verificationTargetHost, protocol: protocol.value, cipher: cipher.value, negotiatedGroup: group.value,
    connectedAddress: address.value, peerHandshakeSignatureScheme: signature,
    leafCertificatePublicKeyType: certificate.key, leafCertificateIssuerSignatureAlgorithm: certificate.issuerSignature,
    presentedCertificateChainLength: certificate.chainLength, certificateEvidenceSource: certificate.source,
    unknownReasons,
    verifiedHybridKeyExchange: outcome === "validated" && hostnameValidation === "valid" &&
      protocol.value === "TLSv1.3" && group.value === HYBRID_GROUP,
    rawEvidence: text, exitCode: result.exitCode, errorCode: result.errorCode,
  };
}

export function parseTarget(input: string) {
  const url = new URL(input);
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || url.pathname !== "/") {
    throw new Error("TLS targets must be HTTPS origins without credentials, paths, queries, or fragments.");
  }
  return { host: url.hostname.replace(/^\[|\]$/g, ""), port: url.port || "443", origin: url.origin };
}

export function classifyHybridCapability(result: CommandResult):
  { available: true } | { available: false; outcome: TlsOutcome; reason: TlsReason } {
  const failure = probeFailure(result);
  if (failure?.outcome === "client-unavailable" || failure?.outcome === "timeout") return { available: false, ...failure };
  if (failure || result.exitCode !== 0) return { available: false, outcome: "capability-query-failed",
    reason: failure?.reason === "command-output-limit" ? failure.reason : "capability-query-failed" };
  const tokens = typeof result.output === "string" && result.output.length <= MAX_DIAGNOSTICS
    ? result.output.trim().split(/[: \t\r\n]+/) : [];
  // OpenSSL 3.5 lists group names as a colon-delimited line. Also accept plain
  // whitespace-delimited names; prose/errors are not evidence of support.
  if (!tokens.length || !tokens.every(token => /^(?:x25519(?:mlkem768)?|x448|(?:sec[pt]|brainpoolp|ffdhe|mlkem|p-)\d[a-z0-9-]*)$/i.test(token))) {
    return { available: false, outcome: "capability-query-failed", reason: "capability-output-unrecognized" };
  }
  return tokens.some(token => token.toLowerCase() === HYBRID_GROUP.toLowerCase()) ? { available: true }
    : { available: false, outcome: "unsupported-client-group", reason: "local-group-not-listed" };
}

export async function probeTLS(input: string, executable: string, caFile: string | undefined, timeout: number) {
  const target = parseTarget(input);
  const version = await runOpenSSL(executable, ["version"], timeout);
  const capabilities = await runOpenSSL(executable, ["list", "-tls1_3", "-tls-groups"], timeout);
  const hybridCapability = classifyHybridCapability(capabilities);
  const connect = isIP(target.host) === 6 ? "[" + target.host + "]:" + target.port : target.host + ":" + target.port;
  const args = ["s_client", "-connect", connect, "-servername", target.host, "-brief", "-verify_return_error",
    isIP(target.host) ? "-verify_ip" : "-verify_hostname", target.host, ...(caFile ? ["-CAfile", caFile] : [])];
  const context: HandshakeContext = { identityVerification: { host: target.host, mode: "required" } };
  const baseline = parseHandshake(await runOpenSSL(executable, args, timeout), context);
  let hybrid: ReturnType<typeof parseHandshake>;
  if (hybridCapability.available) {
    hybrid = parseHandshake(await runOpenSSL(executable, [...args, "-tls1_3", "-groups", HYBRID_GROUP], timeout), context);
  } else {
    const unavailable = parseHandshake({ ...capabilities, output: "" }, context);
    for (const key of UNKNOWN_FIELDS) {
      if (key !== "verificationTargetHost") unavailable.unknownReasons[key] = "probe-not-attempted";
    }
    hybrid = { ...unavailable, outcome: hybridCapability.outcome, reason: hybridCapability.reason, rawEvidence: capabilities.output };
  }
  return { target, observedAt: new Date().toISOString(), clientVersion: version.output.trim(), clientCapabilities: capabilities,
    postQuantumAuthentication: "not established",
    caSource: caFile ? "user-supplied CA bundle" : "OpenSSL default trust store", baseline, hybrid,
    scope: "One endpoint from this probe location and time. Certificate attribution and each other hop require separate evidence." };
}

function object(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : null;
}

/** Legacy evidence remains readable, but cannot freshly verify an action or restricted report. */
export function isVerifiedHybridProbe(input: unknown): boolean {
  const probe = object(input);
  const target = object(probe?.target);
  const hybrid = object(probe?.hybrid);
  if (!target || !hybrid || typeof target.origin !== "string" || target.origin.length > 1024 ||
      hybrid.evidenceVersion !== "2.0" || hybrid.outcome !== "validated" || hybrid.reason !== "verification-passed" ||
      hybrid.exitCode !== 0 || hybrid.errorCode !== null || hybrid.certificateValidation !== "valid" ||
      hybrid.hostnameValidation !== "valid" || hybrid.protocol !== "TLSv1.3" || hybrid.negotiatedGroup !== HYBRID_GROUP ||
      hybrid.verifiedHybridKeyExchange !== true || typeof hybrid.rawEvidence !== "string") return false;
  let parsed: ReturnType<typeof parseTarget>;
  try { parsed = parseTarget(target.origin); } catch { return false; }
  if (parsed.origin !== target.origin || parsed.host !== target.host || parsed.port !== target.port ||
      parsed.host !== hybrid.verificationTargetHost) return false;
  const reasons = object(hybrid.unknownReasons);
  if (!reasons || reasons.protocol !== null || reasons.cipher !== null ||
      reasons.negotiatedGroup !== null || reasons.hostnameValidation !== null || reasons.verificationTargetHost !== null) return false;
  const checked = parseHandshake({ output: hybrid.rawEvidence, exitCode: 0, errorCode: null },
    { identityVerification: { host: parsed.host, mode: "required" } });
  return checked.verifiedHybridKeyExchange === true && checked.cipher === hybrid.cipher &&
    checked.connectedAddress === hybrid.connectedAddress && checked.peerHandshakeSignatureScheme === hybrid.peerHandshakeSignatureScheme;
}
export type ConnectionReference = { path: string; line: number; url: string; source: string; destination: string; transport: string };
export function connectionReferences(content: string, file: string, limit=Infinity): ConnectionReference[] {
  const records: ConnectionReference[] = [];
  if(limit<=0)return records;
  for (const [index,line] of content.split("\n").entries()) {
    for (const match of line.matchAll(/https?:\/\/[^\s"'<>\x60\\)]+/g)) {
      try {
        const url = new URL(match[0]);
        if (url.username || url.password) continue;
        records.push({ path: file, line: index + 1, url: url.origin,
          source: /^(templates|static)\//.test(file) ? "browser" : "application or tooling",
          destination: url.hostname, transport: url.protocol === "https:" ? "HTTPS declaration" : "HTTP declaration" });
        if(records.length>=limit)return records;
      } catch {
        records.push({ path: file, line: index + 1, url: "dynamic URL", source: "unknown", destination: "unknown", transport: "unresolved declaration" });
        if(records.length>=limit)return records;
      }
    }
  }
  return records;
}

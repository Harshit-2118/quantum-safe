// =====================================================================
// QuantumSafe Scanner — standards-grade export formats
//   SARIF 2.1.0  (OASIS / GitHub code scanning) — findings as results
//   CBOM         (CycloneDX 1.6 cryptography BOM) — algorithms as assets
// Pure functions, client-safe: both emitters run entirely in the browser
// from the ScanResult already in memory. No network, no dependencies.
// =====================================================================
import type { Finding } from "./crypto-rules";
import { reportScope, type WebReportInput } from "./web-scan-report";

const TOOL_NAME = "QuantumSafe Scanner";
const TOOL_VERSION = "0.1.0";
const TOOL_INFO_URI = "https://csrc.nist.gov/pubs/sp/800/131/a/r3/final";

function downloadText(text: string, filename: string, mime: string) {
  const blob = new Blob([text], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// =============================== SARIF ===============================
// Severity map: Critical/High -> error, Medium -> warning.
// (SARIF levels are error | warning | note | none.)
function sarifLevel(severity: string): "error" | "warning" | "note" {
  switch (severity) {
    case "Critical":
    case "High":
      return "error";
    case "Medium":
      return "warning";
    default:
      return "note";
  }
}

/**
 * Emit the scan result as SARIF 2.1.0 — the format GitHub Advanced
 * Security / Azure DevOps / Visual Studio Code ingest natively.
 */
export function buildSarif(result: unknown): object {
  const scope = reportScope(result);
  const { readiness: score } = scope;
  const findings = scope.inspected?.findings ?? [];
  // One tool rule per unique detection rule (deduped by name).
  const seenRules = new Map<string, Finding["rule"]>();
  for (const f of findings) {
    if (!seenRules.has(f.rule.name)) seenRules.set(f.rule.name, f.rule);
  }

  const semanticAes = new Set(findings.filter(f => f.dataFlow?.aes).map(f => f.rule.name));
  const rules = [...seenRules.entries()].map(([name, rule]) => ({
    id: name,
    name: `QuantumSafe/${name}`,
    shortDescription: { text: `${name} usage detected (${rule.severity})` },
    fullDescription: { text: rule.explanation },
    help: {
      text: rule.recommendation,
      markdown: `**Migration deadline:** ${rule.migrationDeadline}\n\n${rule.recommendation}\n\n${rule.fixedExample}`,
    },
    helpUri: TOOL_INFO_URI,
    properties: {
      category: rule.category,
      severity: rule.severity,
      migrationDeadline: rule.migrationDeadline,
      detectionConfidence: rule.detectionConfidence,
      realWorldAttack: rule.realWorldAttack,
      ...(!semanticAes.has(name) ? { "security-severity":
        rule.severity === "Critical" ? "9.5" : rule.severity === "High" ? "8.0" : "5.5" } : {}),
    },
  }));

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        // Scanner display locations use one-based UTF-16 code units, as
        // JavaScript string indexes do. Tabs count as one unit, not a stop.
        columnKind: "utf16CodeUnits",
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
            informationUri: TOOL_INFO_URI,
            semanticVersion: TOOL_VERSION,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: scope.status === "complete",
            endTimeUtc: new Date().toISOString(),
            properties: {
              coverageStatus: scope.status,
              coverageMessage: scope.message,
              analysisModes: scope.entryModes,
              coverageReasons: scope.reasonCodes,
              ...(scope.coverage ? { coverage: scope.coverage, filesScanned: scope.coverage.inputsScanned } : {}),
              ...(score ? { readinessScore: score.score, readinessGrade: score.grade } : {}),
            },
          },
        ],
        results: findings.map((f) => ({
          ruleId: f.rule.name,
          ruleIndex: [...seenRules.keys()].indexOf(f.rule.name),
          level: f.dataFlow?.aes ? "note" : sarifLevel(f.rule.severity),
          kind: "review",
          message: {
            text: f.dataFlow?.aes ? f.explanation : `${f.rule.name} detected: ${f.matchedText}. ${f.rule.recommendation} (NIST migration deadline: ${f.rule.migrationDeadline})`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line, ...(typeof f.column === "number" &&
                  Number.isSafeInteger(f.column) && f.column > 0 ? { startColumn: f.column } : {}) },
              },
              logicalLocations: [
                { name: f.rule.name, kind: "resource" },
              ],
            },
          ],
          partialFingerprints: { quantumSafeMatchId: f.id },
          properties: {
            category: f.rule.category,
            matchedText: f.matchedText,
            businessRisk: f.rule.businessRisk,
            ...(f.dataFlow?.aes ? { aes: f.dataFlow.aes } : {}),
          },
        })),
      },
    ],
  };
}

export function exportAsSARIF(result: WebReportInput) {
  downloadText(
    JSON.stringify(buildSarif(result), null, 2),
    "quantumsafe-findings.sarif.json",
    "application/json"
  );
}

// ================================ CBOM ================================
// CycloneDX 1.6 cryptographic bill of materials. Every detected algorithm
// becomes a cryptographic-asset component. NIST quantum security level:
//   0 = broken by quantum attack (Shor) / not quantum-resistant
//   1 = partial resistance (legacy hash/symmetric under Grover)
//   2 = ~128-bit post-quantum strength (AES-256, SHA-384 class)
type CbomAsset = {
  parameterSet?: string;
  primitive: string;
  nistQuantumSecurityLevel: number;
};

// Mapping for selected algorithm families in the KB. Keys are
// matched as case-insensitive prefixes of the rule/algorithm name.
const CBOM_MAP: Array<[RegExp, CbomAsset]> = [
  // --- Asymmetric (Shor-broken) ---
  [/^RSA/, { primitive: "pke", nistQuantumSecurityLevel: 0 }],
  [/^(DSA|ECDSA|EdDSA)/, { primitive: "signature", nistQuantumSecurityLevel: 0 }],
  [/^(ECC|ECB|EC\b|Curve|P-192|P-224|P-256|P-384|P-521|secp)/, { primitive: "pk", nistQuantumSecurityLevel: 0 }],
  [/^(Diffie|DH|ECDH|Small)/, { primitive: "kem", nistQuantumSecurityLevel: 0 }],
  // --- Symmetric ---
  [/^(DES|3DES|DESede)/, { parameterSet: "DES/3DES-56,112", primitive: "blockcipher", nistQuantumSecurityLevel: 0 }],
  [/^RC4/, { parameterSet: "RC4", primitive: "streamcipher", nistQuantumSecurityLevel: 0 }],
  [/^Blowfish/, { parameterSet: "Blowfish", primitive: "blockcipher", nistQuantumSecurityLevel: 1 }],
  [/^(IDEA|SEED|ARIA|Camellia|CAST)/, { primitive: "blockcipher", nistQuantumSecurityLevel: 1 }],
  [/^AES-256/, { parameterSet: "AES-256", primitive: "blockcipher", nistQuantumSecurityLevel: 2 }],
  [/^AES-128/, { parameterSet: "AES-128", primitive: "blockcipher", nistQuantumSecurityLevel: 1 }],
  [/^AES/, { parameterSet: "AES", primitive: "blockcipher", nistQuantumSecurityLevel: 1 }],
  // --- Hashes ---
  [/^(MD5|MD2|MD4)/, { parameterSet: "MD5", primitive: "hash", nistQuantumSecurityLevel: 0 }],
  [/^SHA-?1/, { parameterSet: "SHA-1", primitive: "hash", nistQuantumSecurityLevel: 0 }],
  [/^SHA-?2(24|56)/, { parameterSet: "SHA-256", primitive: "hash", nistQuantumSecurityLevel: 1 }],
  [/^SHA-?(384|512)/, { parameterSet: "SHA-384/512", primitive: "hash", nistQuantumSecurityLevel: 2 }],
  [/^HMAC/, { primitive: "mac", nistQuantumSecurityLevel: 1 }],
  // --- Protocols (assetType protocol at the call site) ---
  [/^SSL/, { parameterSet: "SSL", primitive: "ae", nistQuantumSecurityLevel: 0 }],
  [/^TLS-?1\.[01]/, { parameterSet: "TLS 1.0/1.1", primitive: "ae", nistQuantumSecurityLevel: 0 }],
  [/^TLS-?1\.2/, { parameterSet: "TLS 1.2", primitive: "ae", nistQuantumSecurityLevel: 1 }],
];

function cbomAssetFor(name: string, category: string): CbomAsset & { assetType: string } {
  for (const [re, asset] of CBOM_MAP) {
    if (re.test(name)) {
      return { ...asset, assetType: category === "Protocol" ? "protocol" : "algorithm" };
    }
  }
  // Fallback: unknown algorithm family — treat as classical (conservative).
  return {
    assetType: category === "Protocol" ? "protocol" : "algorithm",
    primitive:
      category === "Asymmetric" ? "pk" :
      category === "Hash" ? "hash" :
      category === "Symmetric" ? "blockcipher" :
      category === "Key Exchange" ? "kem" : "ae",
    nistQuantumSecurityLevel: 0,
  };
}

/**
 * Emit a CycloneDX 1.6 CBOM describing every unique crypto asset the scan
 * observed — the inventory format IBM originated and the PQC migration
 * ecosystem is standardising on.
 */
export function buildCbom(result: unknown): object {
  const scope = reportScope(result);
  const { readiness: score } = scope;
  const findings = scope.inspected?.findings ?? [];
  // Dedupe assets by algorithm name, remembering worst severity + occurrences.
  const assets = new Map<string, { rule: Finding["rule"]; count: number; files: Set<string>; semanticAes: boolean }>();
  for (const f of findings) {
    const e = assets.get(f.rule.name);
    if (e) {
      e.count++;
      e.semanticAes ||= Boolean(f.dataFlow?.aes);
      e.files.add(f.file);
    } else {
      assets.set(f.rule.name, { rule: f.rule, count: 1, files: new Set([f.file]), semanticAes: Boolean(f.dataFlow?.aes) });
    }
  }

  const serial = typeof crypto !== "undefined" && crypto.randomUUID
    ? crypto.randomUUID()
    : `${Date.now()}-0000-4000-8000-000000000000`;

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${serial}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          { type: "application", name: TOOL_NAME, version: TOOL_VERSION },
        ],
      },
      properties: [
        { name: "quantumsafe:findings", value: String(findings.length) },
        { name: "quantumsafe:coverage-status", value: scope.status },
        { name: "quantumsafe:coverage-message", value: scope.message },
        { name: "quantumsafe:analysis-modes", value: scope.entryModes.join(", ") },
        { name: "quantumsafe:coverage-reasons", value: scope.reasonCodes.join(", ") },
        ...(scope.coverage ? [
          { name: "quantumsafe:coverage-schema", value: scope.coverage.schemaVersion },
          { name: "quantumsafe:files-scanned", value: String(scope.coverage.inputsScanned) },
          { name: "quantumsafe:inputs-attempted", value: String(scope.coverage.inputsAttempted) },
          { name: "quantumsafe:inputs-unscanned", value: String(scope.coverage.inputsUnscanned) },
          { name: "quantumsafe:omitted-lines", value: String(scope.coverage.omittedLines) },
        ] : []),
        ...(score ? [
          { name: "quantumsafe:readiness-score", value: String(score.score) },
          { name: "quantumsafe:readiness-grade", value: score.grade },
        ] : []),
        { name: "quantumsafe:standard", value: "CycloneDX 1.6 crypto-properties (CBOM)" },
      ],
    },
    components: [...assets.entries()].map(([name, e]) => {
      const asset = cbomAssetFor(name, e.rule.category);
      return {
        type: "cryptographic-asset",
        "bom-ref": `crypto:${name}`,
        name,
        description: `${e.rule.category} cryptographic asset detected in ${e.files.size} file(s), ${e.count} occurrence(s). ${e.rule.explanation}`,
        cryptoProperties: {
          assetType: asset.assetType,
          algorithmProperties: {
            parameterSet: asset.parameterSet,
            primitive: asset.primitive,
            ...(!e.semanticAes ? { nistQuantumSecurityLevel: asset.nistQuantumSecurityLevel } : {}),
          },
        },
        properties: [
          { name: "quantumsafe:severity", value: e.rule.severity },
          { name: "quantumsafe:recommendation", value: e.rule.recommendation },
          { name: "quantumsafe:migration-deadline", value: e.rule.migrationDeadline },
          { name: "quantumsafe:occurrences", value: String(e.count) },
        ],
      };
    }),
  };
}

export function exportAsCBOM(result: WebReportInput) {
  downloadText(
    JSON.stringify(buildCbom(result), null, 2),
    "quantumsafe-cbom.json",
    "application/json"
  );
}

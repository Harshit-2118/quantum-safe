import {
  DETECTION_RULES,
  type DetectionRule,
  type Finding,
  type ScanResult,
} from "./crypto-rules";
import { buildQuantumScore, type PqcAgility } from "./quantum-score";
import { isInventoryRule } from "./crypto-api";
import { logicalScanLines, MAX_SCAN_LINE_LENGTH } from "./scan-lines";

// Pre-compile all rule regexes once at module load (much faster than
// re-compiling per line per rule on large files).
const COMPILED_RULES: { rule: DetectionRule; regex: RegExp }[] = [];
let invalidRuleCount = 0;
for (const rule of DETECTION_RULES) {
  try {
    // Case-sensitive flag for acronym rules that collide with English words
    COMPILED_RULES.push({
      rule,
      regex: new RegExp(rule.pattern, rule.caseSensitive ? "g" : "gi"),
    });
  } catch {
    // Skip invalid regex patterns (defensive; all rules are validated at build time).
    invalidRuleCount++;
  }
}

function assessMatch(rule: DetectionRule, matchedText: string) {
  if (isInventoryRule(rule.name)) {
    return { assessment: "inventory-only" as const, assessmentReason: rule.name + " usage alone does not establish a weakness. Review its purpose and security requirements before changing it." };
  }
  if (rule.name === "HTTP (no TLS)") {
    if (/[{}$]/.test(matchedText)) {
      return { assessment: "needs-review" as const, assessmentReason: "The HTTP destination is constructed dynamically. Resolve its runtime host and deployment path." };
    }
    try {
      const host = new URL(matchedText).hostname.toLowerCase();
      if (host === "localhost" || host.endsWith(".localhost") || host === "[::1]" ||
          /^127\.(?:\d{1,3}\.){2}\d{1,3}$/.test(host) || host === "0.0.0.0" ||
          host === "test" || host.endsWith(".test") || host === "invalid" || host.endsWith(".invalid")) {
        return { assessment: "inventory-only" as const, assessmentReason: "Loopback, bind, or reserved test destination. Review deployment separately." };
      }
    } catch {
      return { assessment: "needs-review" as const, assessmentReason: "The HTTP reference could not be resolved to a literal destination." };
    }
  }
  return { assessment: "needs-review" as const, assessmentReason: "Review the matched code and data flow to confirm the rule applies." };
}

/** Legacy callers still receive the same findings array. */
export function scanText(content: string, fileName: string): Finding[] {
  return scanTextWithCoverage(content, fileName).findings;
}

/** Coverage is captured in the same pass that enforces the line limit. */
export function scanTextWithCoverage(content: string, fileName: string, findingLimit=Infinity) {
  const findings: Finding[] = [];
  const lines = logicalScanLines(content);
  let omittedLines = 0;
  let inspectedLines = 0;
  let regexErrors = invalidRuleCount;
  let findingId = 0;

  for (let lineNum = 0; lineNum < lines.length; lineNum++) {
    const line = lines[lineNum];
    if (line.length > MAX_SCAN_LINE_LENGTH) {
      omittedLines++;
      continue;
    }
    // Skip lines that consist entirely of whitespace and control characters.
    if (!/[^\s\p{Cc}]/u.test(line)) continue;
    inspectedLines++;

    for (const { rule, regex } of COMPILED_RULES) {
      regex.lastIndex = 0; // reset stateful 'g' regex
      try {
        for (const match of line.matchAll(regex)) {
          if (findings.length>=findingLimit)
            return {findings,omittedLines,inspectedLines,regexErrors,findingLimitReached:true};
          findingId++;
          findings.push({
            id: `finding-${findingId}`,
            file: fileName,
            line: lineNum + 1,
            column: match.index! + 1,
            matchedText: match[0],
            rule,
            explanation: rule.explanation,
            ...assessMatch(rule, match[0]),
          });
        }
      } catch {
        // Defensive: do not mistake a failed rule for a clean scan.
        regexErrors++;
      }
    }
  }

  return { findings, omittedLines, inspectedLines, regexErrors };
}

export function summarizeResults(
  allFindings: Finding[],
  totalFiles: number
): ScanResult["summary"] {
  const uniqueAlgorithms = [...new Set(allFindings.map((f) => f.rule.name))];
  const critical = allFindings.filter((f) => f.rule.severity === "Critical").length;
  const high = allFindings.filter((f) => f.rule.severity === "High").length;
  const medium = allFindings.filter((f) => f.rule.severity === "Medium").length;

  return { totalFilesScanned: totalFiles, totalFindings: allFindings.length, critical, high, medium, uniqueAlgorithms };
}

export function aggregateResults(
  allFindings: Finding[],
  totalFiles: number,
  agility: PqcAgility = { filesWithPqc: 0, signals: [] }
): ScanResult {
  return {
    findings: allFindings,
    summary: summarizeResults(allFindings, totalFiles),
    readiness: buildQuantumScore(allFindings.filter(finding => finding.assessment !== "inventory-only"), totalFiles, agility),
  };
}

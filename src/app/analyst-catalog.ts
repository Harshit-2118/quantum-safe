import { DETECTION_RULES, type Finding } from "@/lib/crypto-rules";

/** An adjacent operation may hold private material even if the match itself is harmless. */
export function catalogAnalystFinding(finding: Pick<Finding, "rule" | "line" | "dataFlow">): Finding | null {
  if (finding.dataFlow?.aes) return null;
  const rule = DETECTION_RULES.find(entry => entry.name === finding.rule.name);
  if (!rule) return null;
  return {
    id: "catalog-note",
    file: "Scanned input",
    line: finding.line,
    matchedText: rule.name,
    rule,
    explanation: rule.explanation,
  };
}

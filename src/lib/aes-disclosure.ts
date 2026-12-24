import { projectPrivateFlow, privateTypedDigestRule } from "./private-flow";
import type { Finding } from "./crypto-rules";
import { AES_API_RULE, DETECTION_RULES } from "./crypto-rules";
import { AES_ARGUMENT_TRACE_KINDS, AES_TRACE_KINDS, aesReviewReason, readAesEvidence } from "./aes-evidence";

const rules = new Map(DETECTION_RULES.map(rule => [rule.name, rule]));
const trace = new Set<string>(AES_TRACE_KINDS);
const withColumn = new Set<string>(AES_ARGUMENT_TRACE_KINDS);
const coordinate = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n > 0;

export function browserAesFlow(finding: Finding): Finding["dataFlow"] {
  const flow = finding.dataFlow;
  if (!flow?.aes) return;
  const aes = readAesEvidence(flow.aes, flow.resolvedCallee, flow.algorithm, flow.operation);
  if (!aes || (aes.provider !== "node-crypto" && aes.provider !== "web-crypto") || finding.rule.name !== flow.algorithm) return;
  const steps = Array.isArray(flow.evidence) ? flow.evidence.slice(0, 8) : [];
  return {
    aes, resolvedCallee: flow.resolvedCallee, algorithm: flow.algorithm, operation: flow.operation,
    algorithmStatus: "known-family", keySizeStatus: "unverified", conditional: flow.conditional === true,
    method: "bounded-javascript-aes",
    evidence: steps.flatMap(step => step && coordinate(step.line) && trace.has(step.kind)
      ? [{ line: step.line, kind: step.kind, ...(withColumn.has(step.kind) && coordinate(step.column) ? {column: step.column} : {}) }]
      : []),
  };
}

/** Only canonical labels and closed metadata cross this browser disclosure boundary. */
export function discloseBrowserAesScope(finding: Finding, ordinal: number, inputOrdinal: number): Finding | null {
  const dataFlow = finding.dataFlow?.aes ? browserAesFlow(finding) : projectPrivateFlow(finding);
  if (finding.dataFlow?.aes && !dataFlow) return null;
  const rule = dataFlow?.aes ? { ...AES_API_RULE, name: dataFlow.algorithm } : rules.get(finding.rule.name) ?? privateTypedDigestRule(finding);
  if (!rule || !coordinate(finding.line)) return null;
  const explanation = dataFlow?.aes ? aesReviewReason(dataFlow.aes) : rule.explanation;
  return {
    id: "input-" + inputOrdinal + "-match-" + ordinal,
    file: "Input " + inputOrdinal,
    line: finding.line, ...(coordinate(finding.column) ? {column: finding.column} : {}),
    rule, matchedText: dataFlow?.resolvedCallee ?? rule.name, explanation,
    assessment: dataFlow?.aes
      ? (dataFlow.aes.reasons.length || dataFlow.aes.authenticationOrder === "before-check" ? "needs-review" : "inventory-only")
      : finding.assessment === "inventory-only" ? "inventory-only" : "needs-review",
    assessmentReason: explanation, ...(dataFlow ? {dataFlow} : {}),
  };
}

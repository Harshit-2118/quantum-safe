// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
export type AnalystVerdict = "confirmed" | "likely-false-positive" | "needs-review";

export interface AnalystInput {
  file: string;
  line: number;
  matchedText: string;
  ruleName: string;
  category: string;
  severity: string;
  explanation: string;
  recommendation: string;
  realWorldAttack: string;
  businessRisk: string;
  migrationDeadline: string;
  codeContext?: string;
}

export interface AnalystResult {
  verdict: AnalystVerdict;
  quantumImpact: string;
  migrationPlan: string;
  riskNarrative: string;
  signals: string[];
  model: string;
  mode: "llm" | "offline";
  analyzedAt: string;
}


export function offlineAnalyst(input: AnalystInput): AnalystResult {
  const signals: string[] = [];
  if (/(^|[/\\\\])(tests?|fixtures?|examples?|docs?|benchmarks?)([/\\\\]|$)/i.test(input.file)) signals.push("The path suggests a test, example, or documentation context. Confirm actual runtime use.");
  return {
    verdict: "needs-review",
    quantumImpact: "The source match identifies a review candidate. Its cryptographic purpose and deployed behavior need independent evidence.",
    migrationPlan: input.recommendation || "Record the active use, identify its configuration owner, and test a supported migration in staging.",
    riskNarrative: "Review " + input.ruleName + " at " + input.file + ":" + input.line + ". Document data sensitivity, active use, and the evidence supporting any migration decision.",
    signals, model: "quantumsafe-offline-analyst", mode: "offline", analyzedAt: new Date().toISOString(),
  };
}

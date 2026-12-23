/** Pure closed comparison wire definitions. */
export const modes = ["sites", "aggregate"] as const;
export const comparisonReasons = ["restricted-input", "different-project", "different-rules-or-tool",
  "different-scan-configuration", "different-evidence-profile", "unknown-evidence-profile",
  "partial-before", "partial-after", "coverage-lost", "opaque-metadata-identity", "runtime-evidence-uncompared", "unmatched-source-scope", "ambiguous-sites",
  "possible-movement", "unknown-evidence"] as const;
export const tallyKeys = ["appeared", "persisted", "changedEvidence", "metadataMatch", "metadataChanged",
  "noLongerObserved", "unmatchedBefore", "unmatchedAfter"] as const;
export type Reason = typeof comparisonReasons[number];
export type Tally = Record<typeof tallyKeys[number], number>;
export type Side = { observations: number; algorithms: number; filesScanned: number; incomplete: boolean };
export type Comparison = { schemaVersion: "1.0"; format: "quantumsafe-comparison"; mode: typeof modes[number];
  reasons: Reason[]; before: Side; after: Side; counts: Tally; observationDelta: number };

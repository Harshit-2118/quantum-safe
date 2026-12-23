import { comparisonReasons, modes, tallyKeys, type Comparison } from "./comparison-types";

const finiteCount = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const shape = (v: unknown, keys: readonly string[]): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.keys(v).length === keys.length &&
  keys.every(k => Object.hasOwn(v,k));
const sideKeys = ["observations", "algorithms", "filesScanned", "incomplete"] as const;
const exactSide = (v: unknown): v is Comparison["before"] =>
  shape(v, sideKeys) && finiteCount(v.observations) && finiteCount(v.algorithms) &&
  v.algorithms <= v.observations && finiteCount(v.filesScanned) && typeof v.incomplete === "boolean";

/** Closed wire reader, additionally checks arithmetic not representable in draft-07. */
export function readComparison(value: unknown): Comparison | undefined {
  if (!shape(value, ["schemaVersion", "format", "mode", "reasons", "before", "after", "counts", "observationDelta"]) ||
      value.schemaVersion !== "1.0" || value.format !== "quantumsafe-comparison" ||
      (value.mode !== "sites" && value.mode !== "aggregate") ||
      !Array.isArray(value.reasons) || value.reasons.length > comparisonReasons.length ||
      !exactSide(value.before) || !exactSide(value.after) || !shape(value.counts,tallyKeys)) return;
  const reasons = new Set(value.reasons);
  if (reasons.size !== value.reasons.length ||
      !comparisonReasons.filter(r => reasons.has(r)).every((r, i) => r === (value.reasons as unknown[])[i]) ||
      comparisonReasons.filter(r => reasons.has(r)).length !== reasons.size ||
      !tallyKeys.every(k => finiteCount((value.counts as Record<string,unknown>)[k]))) return;
  if (reasons.has("partial-before") !== value.before.incomplete ||
      reasons.has("partial-after") !== value.after.incomplete ||
      reasons.has("coverage-lost") !== (!value.before.incomplete && value.after.incomplete)) return;
  const counts = value.counts as Comparison["counts"];
  const paired = counts.persisted + counts.changedEvidence + counts.metadataMatch + counts.metadataChanged;
  if (paired + counts.noLongerObserved + counts.unmatchedBefore !== value.before.observations ||
      paired + counts.appeared + counts.unmatchedAfter !== value.after.observations ||
      value.observationDelta !== value.after.observations - value.before.observations) return;
  const aggregateReasons = comparisonReasons.slice(0,11).some(reason => reasons.has(reason));
  if ((value.mode === "aggregate") !== aggregateReasons ||
      (value.mode === "aggregate" && (paired || counts.appeared || counts.noLongerObserved)) ||
      counts.metadataMatch !== 0 || counts.metadataChanged !== 0) return;
  return value as unknown as Comparison;
}

const count = {type:"integer", minimum:0, maximum:Number.MAX_SAFE_INTEGER};
const closed = <T extends Record<string,unknown>>(properties:T) =>
  ({type:"object", properties, required:Object.keys(properties), additionalProperties:false});
export const comparisonSchema = {
  $schema:"http://json-schema.org/draft-07/schema#",
  $id:"https://quantumsafe.invalid/schemas/comparison-1.0.schema.json",
  ...closed({
    schemaVersion:{const:"1.0"}, format:{const:"quantumsafe-comparison"}, mode:{enum:modes},
    reasons:{type:"array", maxItems:comparisonReasons.length, uniqueItems:true, items:{enum:comparisonReasons}},
    before:closed({observations:count, algorithms:count, filesScanned:count, incomplete:{type:"boolean"}}),
    after:closed({observations:count, algorithms:count, filesScanned:count, incomplete:{type:"boolean"}}),
    counts:closed(Object.fromEntries(tallyKeys.map(key => [key,key.startsWith("metadata") ? {const:0} : count]))),
    observationDelta:{type:"integer", minimum:-Number.MAX_SAFE_INTEGER, maximum:Number.MAX_SAFE_INTEGER},
  }),
};

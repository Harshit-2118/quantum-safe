import Ajv from "ajv";
import inventory from "../../schemas/inventory-1.13.schema.json";
import actions from "../../schemas/actions-1.0.schema.json";
import reviews from "../../schemas/reviews-1.0.schema.json";
import redacted from "../../schemas/redacted-1.0.schema.json";
import snapshot from "../../schemas/python-snapshot-1.0.schema.json";
import staging from "../../schemas/staging-1.0.schema.json";

const ajv = new Ajv({ allErrors: true, jsonPointers: true, coerceTypes: false, useDefaults: false, removeAdditional: false });
const validators = { inventory: ajv.compile(inventory), actions: ajv.compile(actions), reviews: ajv.compile(reviews), redacted: ajv.compile(redacted), snapshot: ajv.compile(snapshot), staging: ajv.compile(staging) };
export type ContractName = keyof typeof validators;
type IntegrityReport = {
  summary: { totalFindings: number };
  inventory: { occurrences: number; locations: { id: string; evidenceHash: string }[] }[];
  migrationActions: { id: string; evidenceHash: string; state: string; subject: { kind: string; findingId: string | null; origin: string | null } }[];
  tlsProbes: { target: { origin: string }; hybrid: { verifiedHybridKeyExchange: boolean } }[];
};
export function assertContract(name: ContractName, value: unknown): void {
  if (!validators[name](value)) throw new Error("Data does not match the committed " + name + " JSON Schema contract.");
  if (name !== "inventory") return;
  const report = value as IntegrityReport;
  const locations = report.inventory.flatMap(item => item.locations);
  const fail = () => { throw new Error("Inventory report cross-record integrity check failed."); };
  if (report.summary.totalFindings !== locations.length || new Set(locations.map(item => item.id)).size !== locations.length ||
    report.inventory.some(item => item.occurrences !== item.locations.length) ||
    new Set(report.migrationActions.map(item => item.id)).size !== report.migrationActions.length) fail();
  for (const location of locations) {
    const actions = report.migrationActions.filter(action => action.subject.findingId === location.id);
    if (actions.length !== 1 || actions[0].subject.kind !== "source-finding" || actions[0].evidenceHash !== location.evidenceHash) fail();
  }
  for (const action of report.migrationActions) {
    if (action.subject.kind === "source-finding" && !locations.some(item => item.id === action.subject.findingId)) fail();
    if (action.state === "verified-for-stated-scope" && !report.tlsProbes.some(probe =>
      probe.target.origin === action.subject.origin && probe.hybrid.verifiedHybridKeyExchange)) fail();
  }
}

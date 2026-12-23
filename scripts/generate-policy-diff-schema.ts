import { readFileSync, writeFileSync } from "node:fs";
import { policyDiffSchema } from "../src/lib/policy-diff-contract";
const path="schemas/policy-diff-2.0.schema.json";
// Keep the generated policy clauses readable without expanding every short
// predicate across dozens of lines.
function stable(value:unknown,depth=0):string {
  const here="  ".repeat(depth), next=here+"  ";
  if (Array.isArray(value)) {
    if (!value.length) return "[]";
    return "[\n"+value.map(v=>next+(JSON.stringify(v).length<=360?JSON.stringify(v):stable(v,depth+1))).join(",\n")+"\n"+here+"]";
  }
  if (value && typeof value==="object") {
    const entries=Object.entries(value);
    if (!entries.length) return "{}";
    return "{\n"+entries.map(([key,v])=>next+JSON.stringify(key)+": "+stable(v,depth+1)).join(",\n")+"\n"+here+"}";
  }
  return JSON.stringify(value);
}
const data=stable(policyDiffSchema)+"\n";
if (process.argv.slice(2).includes("--check")) {
  if (readFileSync(path,"utf8")!==data) throw new Error("Policy diff schema is stale.");
} else writeFileSync(path,data,"utf8");

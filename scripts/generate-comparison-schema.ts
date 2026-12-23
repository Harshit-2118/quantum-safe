import { readFileSync, writeFileSync } from "node:fs";
import { comparisonSchema } from "../src/lib/comparison-contract";
const schema = "schemas/comparison-1.0.schema.json";
const text = JSON.stringify(comparisonSchema,null,2) + "\n";
if (process.argv.slice(2).includes("--check")) {
  if (readFileSync(schema,"utf8") !== text) throw new Error("Comparison schema is stale.");
} else writeFileSync(schema,text,"utf8");

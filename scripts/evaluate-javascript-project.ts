import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { annotateJavaScriptProject } from "../src/lib/javascript-project";
import { annotateSource, SOURCE_CONTEXT_VERSION } from "../src/lib/source-context";
import { scanText } from "../src/lib/scanner";
import { gitProvenance } from "../src/lib/cli-evidence";

const names=["src/lib/cli-evidence.ts","src/lib/migration-actions.ts"];
const files=names.map(path=>{const source=readFileSync(path,"utf8");return {path,source,findings:scanText(source,path)};});
const cross=(findings:ReturnType<typeof scanText>)=>findings.filter(f=>f.dataFlow?.callChains?.some(chain=>chain.some(edge=>
  edge.path==="src/lib/migration-actions.ts"&&edge.functionPath==="src/lib/cli-evidence.ts")));
const baseline=files.flatMap(file=>annotateSource(file.source,file.path,file.findings).findings);
const linked=annotateJavaScriptProject(files);
const found=cross(linked.files.flatMap(file=>file.findings));
assert.equal(cross(baseline).length,0);
assert(found.some(f=>f.rule.name==="SHA-256"),"Expected actual production helper linkage");
assert(linked.issues.some(issue=>issue.reason==="missing-or-excluded-module"),"Keep omitted dependency scope explicit");
const report={schemaVersion:1,analyzerVersion:SOURCE_CONTEXT_VERSION,labelStatus:"agent-proposed; independent review pending",
  implementation:gitProvenance(process.cwd()),projectHash:linked.hash,
  scope:"Two actual QuantumSafe production files supplied as a partial source graph, not a whole-project acceptance scan.",
  sourceFiles:files.map(file=>({path:file.path,sha256:createHash("sha256").update(file.source.replace(/\r\n/g,"\n")).digest("hex")})),
  comparison:{baselineMode:"current engine in per-file mode without a module graph",baselineCrossFileSites:cross(baseline).length,
    afterMode:"bounded ES-module graph over the two supplied files",afterCrossFileSites:found.length},
  findings:found.map(f=>({path:f.file,line:f.line,column:f.column,algorithm:f.rule.name,dataFlow:f.dataFlow})),
  issues:linked.issues,incomplete:true,
  limitations:["Known omitted local dependencies keep this selected scope incomplete.","Caller evidence is static and does not establish runtime execution or PQ protection.",
    "This compares analysis modes, not independent accuracy or two released scanner commits."]};
const index=process.argv.indexOf("--output");
if(index>=0){assert(process.argv[index+1],"--output needs a path");writeFileSync(process.argv[index+1],JSON.stringify(report,null,2)+"\n");}
console.log(JSON.stringify(report,null,2));

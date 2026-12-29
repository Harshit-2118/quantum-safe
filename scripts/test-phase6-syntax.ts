// Inert development strings. No scanned modules are loaded.
import assert from "node:assert/strict";
import { annotateSource } from "../src/lib/source-context";
import { annotateJavaScriptProject } from "../src/lib/javascript-project";
import { annotateScalableJavaScriptProject } from "../src/lib/javascript-scale-project";
import { analyzeJavaScriptTls } from "../src/lib/javascript-tls";
import { analyzeNodePq } from "../src/lib/pq-node";
import { scanRecoveryJavaScript } from "../src/lib/recovery-javascript.mjs";
import { scanConfigurationProof } from "../src/lib/configproof-analyzer.mjs";
import { analyzeJavaScriptFrameworks } from "../src/lib/js-framework-inventory.mjs";
import { analyzeJoseDeclarations } from "../src/lib/advanced-jose.mjs";

const call = 'import {createHash} from "node:crypto"; createHash("sha256");';
for (const typed of ["const a: string = 'x';", "interface T { k: string }", "type T = number;", "const a = 2 as number;"]) {
  const source = typed + "\n" + call;
  for (const ext of ["js","cjs","mjs","jsx"]) {
    const path = "invalid." + ext;
    assert.equal(annotateSource(source,path,[]).status,"parse-error");
    assert.equal(annotateSource(call,path,[]).status,"parsed");
    const tls = analyzeJavaScriptTls([{path,source}]);
    assert(tls.limited && !tls.observations.length);
  }
  for (const ext of ["ts","cts","mts","tsx"])
    assert.equal(annotateSource(source,"valid."+ext,[]).status,"parsed");
  const file = {path:"invalid.js",source};
  for (const analyze of [annotateJavaScriptProject,annotateScalableJavaScriptProject]) {
    const result = analyze([{...file,findings:[]},{path:"ok.js",source:call,findings:[]}]);
    const bad = result.files.find(f=>f.path===file.path);
    assert.equal(bad?.status,"parse-error");
    assert(!bad?.findings.some(f=>f.dataFlow));
    assert.equal(result.files.find(f=>f.path==="ok.js")?.status,"parsed");
  }
  for (const scan of [scanRecoveryJavaScript,scanConfigurationProof]) {
    const report=scan(source,"javascript");
    assert.equal(report.status,"partial");
    assert(report.reasons.includes("syntax-error"));
    assert.equal(report.facts.length,0);
  }
  const pq=analyzeNodePq([{...file,input:1}]);
  assert(pq.reasons.includes("unsupported-form") && !pq.facts.length);
  const framework=analyzeJavaScriptFrameworks({version:1,files:[file]});
  assert.equal(framework.files[0].status,"partial");
  assert(!framework.facts.length);
  assert.equal(analyzeJoseDeclarations([{...file,ordinal:1}]).rows[0].reason,"partial-source");
}
// Do not silently switch to another physical module when the exact JS
// pathname is present but rejected. Dropping that path creates a false call.
for (const [js,ts] of [["cjs","cts"],["js","ts"],["mjs","mts"]]) {
  const caller = js === "cjs" ? 'const {run}=require("./helper.cjs");' :
    'import {run} from "./helper.' + js + '";';
  const provider = js === "cjs" ?
    'const c=require("node:crypto"); module.exports.run=(a:string)=>c.createHash(a);' :
    'import {createHash} from "node:crypto"; export const run=(a:string)=>createHash(a);';
  const files = [
    {path:"a."+js,source:caller+' run("sha256");',findings:[]},
    {path:"helper."+js,source:provider,findings:[]},
    {path:"helper."+ts,source:provider,findings:[]},
  ];
  const conflict=annotateJavaScriptProject(files);
  assert(conflict.issues.some(x=>x.reason==="ambiguous-local-module"),js);
  assert(!conflict.files.some(f=>f.findings.some(x=>x.dataFlow?.resolvedCallee)),js);
  assert(annotateJavaScriptProject([files[0],files[2]]).files
    .some(f=>f.findings.some(x=>x.dataFlow?.resolvedCallee==="node:crypto.createHash")),ts);
}
console.log("JS/TS syntax boundaries passed across ordinary, project, scaled, TLS, PQ and optional lanes");

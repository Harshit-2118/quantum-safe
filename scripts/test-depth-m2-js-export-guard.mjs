// Supplemental independently requested guard; original frozen plan unchanged.
// The fixture strings are inert source text, never evaluated.
import {createRequire} from 'node:module';import {fileURLToPath,pathToFileURL} from 'node:url';import {resolve} from 'node:path';import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
let installed;try{req.resolve('typescript');installed=true;}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;installed=false;}
const helper='import {createHash} from "node:crypto";export function run(a){return createHash(a)}';
const cases=[
 {id:'DEPTH-M2-EXPORT-ESCAPE',source:'const ns=await import("./x.mjs");export {ns};ns.run("sha256");',enabled:true,want:0,issue:'module-namespace-mutation-or-escape'},
 {id:'DEPTH-M2-EXPORT-ALIAS-ESCAPE',source:'const ns=await import("./x.mjs");const alias=ns;export {alias as out};ns.run("sha256");',enabled:true,want:0,issue:'module-namespace-mutation-or-escape'},
 {id:'DEPTH-M2-EXPORT-DEFAULT-DISABLED',source:'const ns=await import("./x.mjs");ns.run("sha256");',enabled:false,want:0,issue:'unsupported-dynamic-import'},
 {id:'DEPTH-M2-EXPORT-NONESCAPE',source:'const ns=await import("./x.mjs");ns.run("sha256");',enabled:true,want:1},
];
const records=[];
if(!installed){for(const c of cases)records.push({id:c.id,state:'skip',fidelity:'unavailable',reason:'missing-typescript',expectedCount:c.want});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
 const {annotateJavaScriptProject}=await get('javascript-project.ts');const{scanText}=await get('scanner.ts');
 for(const c of cases){
  let facts=[],issues=[];
  try{
   const result=annotateJavaScriptProject(Object.entries({'x.mts':helper,'main.mts':c.source}).map(([path,source])=>({path,source,findings:scanText(source,path)})),false,{experimentalAwaitedLiteralImport:c.enabled});
   facts=result.files.flatMap(f=>f.findings.filter(x=>x.dataFlow).map(x=>({rule:x.rule.name,callee:x.dataFlow.resolvedCallee})));
   issues=result.issues.map(x=>x.reason);
   assert(result.files.every(f=>f.status==='parsed'));assert.equal(facts.length,c.want);
   if(c.issue)assert(issues.includes(c.issue));
   if(c.want)assert.deepEqual(facts,[{rule:'SHA-256',callee:'node:crypto.createHash'}]);
   records.push({id:c.id,state:'pass',fidelity:'installed-typescript-parser',expectedCount:c.want,facts,issues});
  }catch(e){records.push({id:c.id,state:'fail',fidelity:'installed-typescript-parser',expectedCount:c.want,facts,issues,reason:e.code==='ERR_ASSERTION'?e.message.split('\n')[0]:'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({records,summary},null,2));
if(summary.fail)process.exitCode=1;

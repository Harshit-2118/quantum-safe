// Actual native parser, inert source projects, no target execution.
import {readFileSync} from'node:fs';import{createRequire}from'node:module';import{resolve}from'node:path';import{fileURLToPath,pathToFileURL}from'node:url';import assert from'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url))),req=createRequire(pathToFileURL(resolve(root,'package.json')));
const plan=JSON.parse(readFileSync(new URL('./fieldproof-js-authority-plan.json',import.meta.url),'utf8')),records=[];
let available;try{req.resolve('typescript');available=true}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;available=false}
if(!available){for(const c of plan.cases)records.push({id:c.id,state:'skip',reason:'missing-typescript',expected:c.rules});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);const{scanText}=await get('scanner.ts'),{annotateJavaScriptProject}=await get('javascript-project.ts');
 for(const c of plan.cases){let facts=[],issues=[];
  try{
   const r=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
   issues=r.issues.map(i=>i.reason);assert(r.files.every(f=>f.status==='parsed'));
   facts=r.files.flatMap(f=>f.findings.filter(x=>x.dataFlow).map(x=>({rule:x.rule.name,callee:x.dataFlow.resolvedCallee,conditional:x.dataFlow.conditional})));
   assert.deepEqual(facts.map(x=>x.rule).sort(),c.rules.slice().sort());
   if(c.issue)assert(issues.includes(c.issue));
   records.push({id:c.id,state:'pass',mode:'actual-typescript-parser',expected:c.rules,facts,issues});
  }catch(e){records.push({id:c.id,state:'fail',mode:'actual-typescript-parser',expected:c.rules,facts,issues,reason:e.code==='ERR_ASSERTION'?'operation-or-authority-mismatch':'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,records},null,2));if(summary.fail)process.exitCode=1;

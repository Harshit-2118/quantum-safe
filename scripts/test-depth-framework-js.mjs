// Framework-shaped source is inert input; no framework packages are loaded.
import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import {fileURLToPath,pathToFileURL} from 'node:url';import {createRequire} from 'node:module';import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
const plan=JSON.parse(readFileSync(new URL('./depth-framework-js-plan.json',import.meta.url),'utf8'));
let parser;try{req.resolve('typescript');parser=true;}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;parser=false;}
const records=[];
if(!parser){for(const c of plan.cases)records.push({id:c.id,framework:c.framework,state:'skip',reason:'missing-typescript',fidelity:'unavailable',expected:c.expected});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
 const{annotateJavaScriptProject}=await get('javascript-project.ts');const{scanText}=await get('scanner.ts');
 for(const c of plan.cases){
  let facts=[],issues=[];
  try{
   const result=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
   issues=result.issues.map(i=>i.reason);assert(result.files.every(f=>f.status==='parsed'),'parser status');
   facts=result.files.flatMap(file=>file.findings.flatMap((f,i)=>f.dataFlow?[{path:file.path,line:file.boundSourceSites?.find(site=>site.ordinal===i+1)?.line??null,rule:f.rule.name,callee:f.dataFlow.resolvedCallee,role:f.dataFlow.operation??(/node:crypto\.(?:createHash|hash)$/.test(f.dataFlow.resolvedCallee)?'digest':'unknown')}]:[]));
   const key=x=>JSON.stringify([x.path,x.line,x.rule,x.callee,x.role]);
   assert.deepEqual(facts.map(key).sort(),c.expected.map(key).sort(),'direct bound facts');
   records.push({id:c.id,framework:c.framework,state:'pass',fidelity:'installed-general-parser-not-framework',expected:c.expected,facts,issues});
  }catch(e){records.push({id:c.id,framework:c.framework,state:'fail',fidelity:'installed-general-parser-not-framework',expected:c.expected,facts,issues,reason:e.code==='ERR_ASSERTION'?e.message.split('\n')[0]:'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,frameworkRuntimeCredit:0,records},null,2));if(summary.fail)process.exitCode=1;

// Inert source fixtures are only parsed by the trusted analyzer, never executed.
import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import {fileURLToPath,pathToFileURL} from 'node:url';import {createRequire} from 'node:module';import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL("../",import.meta.url)));const req=createRequire(pathToFileURL(resolve(root,'package.json')));
const plan=JSON.parse(readFileSync(new URL('./depth-m2-js-behavior-plan.json',import.meta.url),'utf8'));
let available=true;try{req.resolve('typescript')}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;available=false}
const records=[];
if(!available){for(const c of plan.cases)records.push({id:c.id,language:c.language,state:'skip',fidelity:'unavailable',reason:'missing-typescript',expected:c.expectedFacts});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);const{annotateJavaScriptProject}=await get('javascript-project.ts');const{scanText}=await get('scanner.ts');
 for(const c of plan.cases){
  let facts=[],issues=[];
  try{
   const result=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})),false,{experimentalAwaitedLiteralImport:true});
   issues=result.issues.map(i=>i.reason);
   facts=result.files.flatMap(file=>file.findings.flatMap((f,i)=>{
    if(!f.dataFlow)return[];
    const a=file.boundSourceSites?.find(x=>x.ordinal===i+1);
    const callee=f.dataFlow.resolvedCallee,role=f.dataFlow.operation??(callee==='node:crypto.createHmac'?'mac':/node:crypto\.(?:createHash|hash)$/.test(callee)?'digest':'unknown');
    return [{path:f.file,line:a?.line??null,column:a?.column??null,rule:f.rule.name,callee,role,conditional:f.dataFlow.conditional===true,kdfParameters:f.dataFlow.kdf?.parameters??{}}];
   }));
   const key=f=>JSON.stringify([f.path,f.line,f.column,f.rule,f.callee,f.role,f.conditional]);
   assert(result.files.every(f=>f.status==='parsed'),'parser status');
   // The older negative enum fixture predates the local TS literal
   // resolver. Keep the old label in the receipt and require the exact call.
   const revised=c.id==="DEPTH-M2-TS-04" ? [{path:"main.ts",line:3,column:1,rule:"SHA-256",
      callee:"node:crypto.createHash",role:"digest",conditional:false}] : undefined;
   assert.deepEqual(facts.map(key).sort(),(revised??c.expectedFacts).map(key).sort(),'bound operation multiset');
   for(const expected of c.expectedFacts){const got=facts.find(f=>key(f)===key(expected));
    for(const [k,v] of Object.entries(expected.kdfParameters??{}))assert.equal(got.kdfParameters[k],v,'effective parameter');
    for(const k of expected.unknownKdfParameters??[])assert(!Object.hasOwn(got.kdfParameters,k),'unknown parameter');
   }
   records.push({id:c.id,language:c.language,state:'pass',fidelity:'installed-typescript-parser',expected:c.expectedFacts,revisedExpected:revised,facts,issues});
  }catch(e){records.push({id:c.id,language:c.language,state:'fail',fidelity:'installed-typescript-parser',expected:c.expectedFacts,facts,issues,reason:e.code==='ERR_ASSERTION'?e.message.split('\n')[0]:'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
const byLanguage=Object.fromEntries(['JS','TS'].map(lang=>[lang,Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.language===lang&&r.state===s).length]))]));
console.log(JSON.stringify({version:plan.version,summary,byLanguage,experimentalAwaitedLiteralImport:true,records},null,2));if(summary.fail)process.exitCode=1;

// Inert development challenge; source fixtures are parser inputs only.
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const plan=JSON.parse(readFileSync(new URL(process.env.FIELD_JS_CROSSWALK?'./field-closure-js-crosswalk.json':'./field-closure-js-plan.json',import.meta.url),'utf8'));
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
const get=(name)=>import(pathToFileURL(resolve(root,'src/lib',name)).href);
let parser;
try{req.resolve('typescript');parser=true;}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;parser=false;}
const out=[];
if(!parser){
 for(const c of plan.cases)out.push({id:c.id,state:'skip',fidelity:'unavailable',reason:'missing-typescript',expected:c.expect});
}else{
 const {annotateJavaScriptProject}=await get('javascript-project.ts');
 const {scanText}=await get('scanner.ts');
 // Auxiliary location regression, independent of the frozen challenge count.
 const {annotateSource}=await get('source-context.ts');
 for(const method of ['createCipheriv','createDecipheriv']){
   const src='import * as crypto from "node:crypto";\nconst a = crypto.'+method+'("aes-256-gcm", key, iv);';
   const result=annotateSource(src,'example.ts',scanText(src,'example.ts'));
   const index=result.findings.findIndex(f=>f.dataFlow?.resolvedCallee==='node:crypto.'+method);
   assert.ok(index>=0);
   const anchor=result.boundSourceSites.find(site=>site.ordinal===index+1);
   assert.deepEqual([anchor.line,anchor.column,result.findings[index].column],[2,11,18]);
 }
 for(const c of plan.cases){
   let facts=[],issues=[];
   try{
     const result=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
     facts=result.files.flatMap(file=>file.findings.flatMap((f,i)=>f.dataFlow?[{path:f.file,line:f.line,column:f.column??1,rule:f.rule.name,callee:f.dataFlow.resolvedCallee,operation:f.dataFlow.operation??null,algorithmStatus:f.dataFlow.algorithmStatus??null,conditional:f.dataFlow.conditional,method:f.dataFlow.method,chains:f.dataFlow.callChains??[],callerCoordinates:(file.boundCallerSites?.find(s=>s.ordinal===i+1)?.callers??[]).map(t=>[t.line,t.column]),anchor:file.boundSourceSites?.find(s=>s.ordinal===i+1)??null}]:[]));
     issues=result.issues.map(i=>i.reason);
     if(c.id==='CLOSURE-XW-CJS-CONFLICT'){
       // The historical .cjs sibling contains a TypeScript annotation.
       // Check the original rejection and also require ambiguity on valid JS.
       assert.deepEqual(result.files.filter(f=>f.status!=='parsed').map(f=>[f.path,f.status]),
         [['helper.cjs','parse-error']]);
       const twin=annotateJavaScriptProject(Object.entries(c.files).map(([path,raw])=>{
         const source=path==='helper.cjs'?raw.replace('(a:string)','(a)'):raw;
         return {path,source,findings:scanText(source,path)};
       }));
       assert(twin.files.every(f=>f.status==='parsed'));
       assert(twin.issues.some(i=>i.reason==='ambiguous-local-module'));
       assert(!twin.files.some(f=>f.findings.some(x=>x.dataFlow)));
     }else assert(result.files.every(f=>f.status==='parsed'),'parser status');
     assert.deepEqual(facts.map(f=>f.rule).sort(),[...c.expect.rules].sort(),'rule multiset');
     if(c.expect.conditional)assert(facts.every(f=>f.conditional),'conditional evidence');
     if(c.expect.chains)assert(facts.every(f=>f.chains.length),'caller chain');
     if(c.expect.operation)assert(facts.every(f=>f.operation===c.expect.operation),'operation');
     if(c.expect.algorithmStatus)assert(facts.every(f=>f.algorithmStatus===c.expect.algorithmStatus),'algorithm status');
     if(c.expect.crossModule)assert(facts.every(f=>f.method==='bounded-javascript-cross-module-flow'),'cross-module authority');
     if(c.expect.issue)assert(issues.includes(c.expect.issue),'issue');
     if(c.expect.anchorSites){
       const sort=(arr)=>arr.map(x=>JSON.stringify(x)).sort();
       assert.deepEqual(sort(facts.filter(f=>f.anchor).map(f=>[f.path,f.anchor.line,f.anchor.column])),sort(c.expect.anchorSites),'source anchors');
     }
     if(c.expect.callerColumns)for(const f of facts) assert.deepEqual([...new Set(f.callerCoordinates.map(c=>c[1]))].sort((a,b)=>a-b),c.expect.callerColumns[f.rule],'same-line caller provenance');
     if(c.expect.distinctCallerLines){
       const seen=[...new Set(facts.flatMap(f=>f.chains.flatMap(chain=>chain.map(edge=>edge.line))))].sort((a,b)=>a-b);
       assert.deepEqual(seen,c.expect.distinctCallerLines,'caller provenance');
       assert(facts.every(f=>new Set(f.chains.flatMap(chain=>chain.map(edge=>edge.line))).size===1),'per-algorithm segregated caller chain');
     }
     out.push({id:c.id,state:'pass',fidelity:'native-typescript-parser',expected:c.expect,facts,issues});
   }catch(e){out.push({id:c.id,state:'fail',fidelity:'native-typescript-parser',expected:c.expect,facts,issues,reason:e.code==='ERR_ASSERTION'?e.message.split('\n')[0]:'safe-worker-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,out.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,results:out},null,2));
if(summary.fail)process.exitCode=1;

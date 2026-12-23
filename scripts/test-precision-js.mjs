// Source inputs are inert, never imported or executed.
import {readFileSync} from 'node:fs';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
const plan=JSON.parse(readFileSync(new URL('./precision-js-plan.json',import.meta.url),'utf8'));
let installed=true;
try{req.resolve('typescript')}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;installed=false;}
const rows=[];
if(!installed){
 for(const c of plan.cases)rows.push({id:c.id,state:'skip',fidelity:'unavailable',reason:'missing-typescript',expected:c.expect});
}else{
 const get=name=>import(pathToFileURL(resolve(root,'src/lib',name)).href);
 const {annotateSource}=await get('source-context.ts');
 const {scanText}=await get('scanner.ts');
 for(const c of plan.cases){
  let facts=[];
  try{
   const result=annotateSource(c.source,c.path,scanText(c.source,c.path));
   assert.equal(result.status,'parsed','parser status');
   const byOrdinal=new Map((result.boundSourceSites??[]).map(a=>[a.ordinal,a]));
   facts=result.findings.flatMap((f,i)=>f.dataFlow?[{
    family:f.rule.name,callee:f.dataFlow.resolvedCallee,
    role:f.dataFlow.operation??(f.dataFlow.resolvedCallee==='node:crypto.createHmac'?'mac':/node:crypto\.(?:createHash|hash)$/.test(f.dataFlow.resolvedCallee)?'digest':'unknown'),
    anchor:byOrdinal.has(i+1)?[byOrdinal.get(i+1).line,byOrdinal.get(i+1).column]:null,
    display:[f.line,f.column??1],...(f.dataFlow.aes?{aesRole:f.dataFlow.aes.role}:{}),...(f.dataFlow.algorithmStatus?{algorithmStatus:f.dataFlow.algorithmStatus}:{})
   }]:[]);
   const key=x=>JSON.stringify([x.family,x.callee,x.role,x.anchor,x.aesRole??null]);
   assert.deepEqual(facts.map(key).sort(),c.expect.map(key).sort(),'operation-coordinate multiset');
   for(const e of c.expect.filter(e=>e.algorithmStatus))assert.equal(facts.find(f=>key(f)===key(e))?.algorithmStatus,e.algorithmStatus,'algorithm status');
   rows.push({id:c.id,state:'pass',fidelity:'installed-typescript-parser',expected:c.expect,facts});
  }catch(e){rows.push({id:c.id,state:'fail',fidelity:'installed-typescript-parser',expected:c.expect,facts,reason:e.code==='ERR_ASSERTION'?e.message.split('\n')[0]:'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,rows},null,2));
if(summary.fail)process.exitCode=1;

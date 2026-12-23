import {readFileSync} from 'node:fs';import{createRequire}from'node:module';import{resolve}from'node:path';import{fileURLToPath,pathToFileURL}from'node:url';import assert from'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url))),req=createRequire(pathToFileURL(resolve(root,'package.json')));
const plan=JSON.parse(readFileSync(new URL('./fieldproof-js-flow-plan.json',import.meta.url),'utf8')),records=[];
let available;try{req.resolve('typescript');available=true}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;available=false}
if(!available){for(const c of plan.cases)records.push({id:c.id,state:'skip',reason:'missing-typescript',expected:c.expect});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);const{scanText}=await get('scanner.ts'),{annotateSource}=await get('source-context.ts');
 for(const c of plan.cases){let facts=[];
  try{
   const r=annotateSource(c.source,'fixture.ts',scanText(c.source,'fixture.ts'));assert.equal(r.status,'parsed');
   facts=r.findings.filter(f=>f.dataFlow).map(f=>({rule:f.rule.name,callee:f.dataFlow.resolvedCallee,parameters:f.dataFlow.kdf?.parameters??{},conditional:f.dataFlow.conditional}));
   assert.deepEqual(facts.map(f=>f.rule).sort(),c.expect.rules.slice().sort());
   const params=facts.find(f=>f.rule==='scrypt API')?.parameters??{};
   for(const[k,v]of Object.entries(c.expect.kdf??{}))assert.equal(params[k],v);
   for(const k of c.expect.unknown??[])assert(!Object.hasOwn(params,k));
   records.push({id:c.id,state:'pass',mode:'actual-typescript-parser',expected:c.expect,facts});
  }catch(e){records.push({id:c.id,state:'fail',mode:'actual-typescript-parser',expected:c.expect,facts,reason:e.code==='ERR_ASSERTION'?'operation-or-parameter-mismatch':'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,records},null,2));if(summary.fail)process.exitCode=1;

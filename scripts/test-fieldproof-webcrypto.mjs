// Inert source fixtures, actual trusted native TS parser. No target execution.
import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import {fileURLToPath,pathToFileURL} from 'node:url';import {createRequire} from 'node:module';import assert from 'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
let available;try{req.resolve('typescript');available=true}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e;available=false;}
const plan=JSON.parse(readFileSync(new URL('./fieldproof-webcrypto-plan.json',import.meta.url),'utf8')),records=[];
if(!available){for(const c of plan.cases)records.push({id:c.id,state:'skip',reason:'missing-typescript',expected:c.expect});}
else{
 const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
 const{scanText}=await get('scanner.ts');const{annotateSource}=await get('source-context.ts');
 for(const c of plan.cases){let facts=[];
  try{
   const r=annotateSource(c.source,'fixture.ts',scanText(c.source,'fixture.ts'));assert.equal(r.status,'parsed');
   facts=r.findings.flatMap((f,i)=>f.dataFlow?.resolvedCallee?.startsWith('webcrypto.subtle.')?[{
    callee:f.dataFlow.resolvedCallee,rule:f.rule.name,role:f.dataFlow.operation??'digest',
    anchor:(r.boundSourceSites??[]).filter(a=>a.ordinal===i+1).map(a=>[a.line,a.column])[0]??null,
    evidenceKinds:f.dataFlow.evidence.map(e=>e.kind),assessment:f.assessment
   }]:[]);
   const key=x=>JSON.stringify([x.callee,x.rule,x.role,x.anchor]);
   assert.deepEqual(facts.map(key).sort(),c.expect.map(key).sort(),'operation-anchor multiset');
   for(const f of facts){
    assert.equal(f.assessment,'inventory-only');
    if(f.callee.endsWith('.digest'))assert(f.evidenceKinds.includes('webcrypto-digest-algorithm'));
    else {assert(f.evidenceKinds.includes('webcrypto-hmac-algorithm'));if(!f.callee.endsWith('.generateKey'))assert(f.evidenceKinds.includes('webcrypto-hmac-key-provenance'));}
   }
   records.push({id:c.id,state:'pass',mode:'actual-typescript-parser',expected:c.expect,facts});
  }catch(e){records.push({id:c.id,state:'fail',mode:'actual-typescript-parser',expected:c.expect,facts,reason:e.code==='ERR_ASSERTION'?'operation-or-evidence-mismatch':'safe-parser-error'});}
 }
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,records},null,2));if(summary.fail)process.exitCode=1;

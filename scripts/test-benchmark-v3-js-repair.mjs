// Inert native TS parser cases. Never load or execute fixture code.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]??fileURLToPath(new URL('../',import.meta.url)));
const native=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await native('scanner.ts');
const {annotateSource}=await native('source-context.ts');
const {annotateJavaScriptProject}=await native('javascript-project.ts');
const {auditFieldFinding}=await native('field-purpose.ts');
const cases=[];
const pref='import * as c from "node:crypto"; import {promisify as p} from "node:util";\n';
const bound=(source,project=false)=>{
 const path='sample.ts',findings=scanText(source,path);
 const r=project?annotateJavaScriptProject([{path,source,findings}]).files[0]:annotateSource(source,path,findings);
 assert.equal(r.status,'parsed');
 return r.findings.flatMap((f,i)=>f.dataFlow?[{family:f.rule.name,callee:f.dataFlow.resolvedCallee,operation:f.dataFlow.operation,algorithmStatus:f.dataFlow.algorithmStatus,conditional:f.dataFlow.conditional,anchor:r.boundSourceSites?.find(a=>a.ordinal===i+1)??null,advice:auditFieldFinding(f).recommendation}]:[]);
};
function check(id,source,wanted,project=false){try{const facts=bound(source,project);assert.deepEqual(facts.map(f=>f.callee).sort(),[...wanted].sort());for(const f of facts)assert(f.anchor);cases.push({id,state:'pass',facts});}catch(e){cases.push({id,state:'fail',reason:e.message});}}
check('JSR01-sign',pref+'const s=p(c.sign); export const make=(d,k)=>s(runtime,d,k);',['node:crypto.sign']);
check('JSR02-verify',pref+'const v=p(c.verify); export async function check(d,k,s){return await v(runtime,d,k,s)}',['node:crypto.verify'],true);
check('JSR03-shadow',pref+'function f(p){const s=p(c.sign);s(runtime,d,k)}',[]);
check('JSR04-foreign',pref+'const s=p(fake.sign);s(runtime,d,k);',[]);
check('JSR05-adaptation-escape',pref+'expose(c.sign);const s=p(c.sign);s(runtime,d,k);',[]);
check('JSR06-unknown-spread',pref+'const s=p(c.sign);s(...dynamic);',[]);
check('JSR07-wrong-arity',pref+'const s=p(c.sign);s(runtime,d);',[]);
check('JSR08-neighbor',pref+'const s=p(c.sign);s(runtime,d,k);c.createHash("sha256");',['node:crypto.sign','node:crypto.createHash'],true);
check('JSR09-direct-unknown',pref+'c.sign(runtime,d,k);',['node:crypto.sign']);
check('JSR10-declaration','declare function promisify(x:unknown):unknown; declare function sign(x:string):unknown;',[]);
// Native CLI + supplied actual Ajv, not installed tsx. Restriction has a
// distinct output contract; no paths, excerpts, source values or identity.
const tmp=mkdtempSync(join(tmpdir(),'qs-v3-js-repair-'));
try{
 const target=join(tmp,'input'),local=join(tmp,'local.json'),restricted=join(tmp,'restricted.json');
 mkdirSync(target);
 writeFileSync(join(target,'private-canary.ts'),pref+'const s=p(c.sign);s(runtime,"QS_CANARY_NEVER_SECRET",key);');
 function run(out,extra=[]){
  const result=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',pathToFileURL(join(root,'scripts/pq-test-register.mjs')).href,join(root,'scripts/fieldproof-native-cli.mjs'),target,'--format','json','--output',out,...extra],{encoding:'utf8',timeout:30000});
  assert.equal(result.status,0);return JSON.parse(readFileSync(out,'utf8'));
 }
 try{
  const full=run(local);
  const item=full.inventory.find(i=>i.algorithm==='Signature API');assert(item);
  assert.equal(item.occurrences,1);assert.equal(item.locations[0].assessment,'inventory-only');
  assert.equal(item.locations[0].dataFlow.algorithmStatus,'unresolved-key-type');
  assert.equal(item.locations[0].dataFlow.operation,'signing');
  const action=full.migrationActions.find(a=>a.subject.findingId===item.locations[0].id);
  assert.equal(action.state,'inventory-observation');
  cases.push({id:'JSR11-local-inventory',state:'pass'});
 }catch(e){cases.push({id:'JSR11-local-inventory',state:'fail',reason:e.message});}
 try{
  const redacted=run(restricted,['--redact']);
  const item=redacted.inventory.find(i=>i.algorithm==='Signature API');assert(item);
  assert.equal(item.findings[0].assessment,'inventory-only');
  assert.equal(item.findings[0].actionState,'inventory-observation');
  const rendered=JSON.stringify(redacted);
  for(const marker of ['QS_CANARY_NEVER_SECRET','private-canary.ts','resolvedCallee','evidenceHash'])assert(!rendered.includes(marker));
  cases.push({id:'JSR12-restricted-inventory',state:'pass'});
 }catch(e){cases.push({id:'JSR12-restricted-inventory',state:'fail',reason:e.message});}
}finally{rmSync(tmp,{recursive:true,force:true});}
console.log(JSON.stringify({tests:cases}));if(cases.some(t=>t.state==='fail'))process.exitCode=1;

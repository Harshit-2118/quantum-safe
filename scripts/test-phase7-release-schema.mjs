// Independent source inventory product CLI schema checks on inert generated inputs.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
const root=resolve(process.argv[2]??'.'),select=new Set(process.argv.slice(3));
const req=createRequire(join(root,'package.json'));
const Ajv=req('ajv'),ajv=new Ajv({allErrors:true});
const validate=ajv.compile(JSON.parse(readFileSync(join(root,'schemas/recovery-source-v1.schema.json'),'utf8')));
const temp=mkdtempSync(join(tmpdir(),'p7-schema-'));
const rows=[], tests=new Map();
writeFileSync(join(temp,'client.js'),"import {createHash as h} from 'node:crypto';\nh('sha512');\n");
writeFileSync(join(temp,'other.ts'),"import {randomUUID as newId} from 'node:crypto';\nnewId();\n");
writeFileSync(join(temp,'broken.js'),"import {createHash as f} from 'node:crypto';\nconst = f('sha512');");
function run(files,args=[]){
  const r=spawnSync(process.execPath,[join(root,'scripts/recovery-inventory.mjs'),'--root',temp,...files.flatMap(p=>['--file',p]),...args],{cwd:temp,encoding:'utf8',timeout:20000,maxBuffer:1024*1024});
  if(r.error||r.signal||![0,2].includes(r.status))throw Error('source inventory CLI failure');
  const report=JSON.parse(r.stdout);return {report,exit:r.status};
}
const local=()=>run(['client.js']);
const restricted=()=>run(['client.js','other.ts'],['--mode','project','--redact']);
tests.set('40-06',['actual CLI local source report is schema-valid with exact intended source fact',()=>{
 const {report:r,exit}=local();assert.equal(exit,0);assert(validate(r));assert.equal(r.scope,'local-source-only');
 assert.equal(r.files.length,1);assert.equal(r.files[0].facts.length,1);const f=r.files[0].facts[0];
 assert.equal(f.provider,'node:crypto');assert.equal(f.family,'SHA-512');assert.equal(f.operation,'digest');assert.equal(f.evidenceTier,'source-only');return {exit,facts:1,schema:true};
}]);
tests.set('40-07',['alternate project+restricted mode produces schema-valid source-only envelope',()=>{
 const {report:r,exit}=restricted();assert([0,2].includes(exit));assert(validate(r));assert.equal(r.scope,'restricted-source-only');assert.equal(r.mode,'project');
 assert.equal(r.files,2);assert.equal(Object.values(r.statuses).reduce((a,b)=>a+b,0),2);assert.equal(r.groups.reduce((n,g)=>n+g.count,0),2);assert(!JSON.stringify(r).includes('client.js'));return {exit,statuses:r.statuses,facts:2,schema:true,localPaths:false};
}]);
tests.set('40-08',['mutated evidence tier cannot assert runtime execution against unchanged schema',()=>{
 const {report:r,exit}=local();assert.equal(exit,0);assert(validate(r));r.files[0].facts[0].evidenceTier='runtime-verified';assert(!validate(r));return {mutantRejected:true,positiveControl:true};
}]);
tests.set('40-09',['malformed inert source cannot be reported as parsed or claim definite operation',()=>{
 const {report:r,exit}=run(['broken.js']);assert.equal(exit,2);assert(validate(r));assert.notEqual(r.files[0].status,'parsed');assert.equal(r.files[0].facts.length,0);return {exit,status:r.files[0].status,schema:true,facts:0};
}]);
const canonical=x=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.entries(v).sort(([a],[b])=>a.localeCompare(b))):v);
tests.set('40-10',['reordered file list preserves canonical restricted aggregate and schema validity',()=>{
 const a=restricted(),b=run(['other.ts','client.js'],['--mode','project','--redact']);assert([0,2].includes(a.exit));assert.equal(a.exit,b.exit);assert(validate(a.report));assert(validate(b.report));assert.equal(canonical(a.report),canonical(b.report));return {equivalent:true,exits:[a.exit,b.exit],schema:true};
}]);
try{
 for(const [id,[expected,test]] of tests){if(select.size&&!select.has(id))continue;try{rows.push({id,expected,observed:test(),state:'pass'})}catch(e){rows.push({id,expected,observed:{error:e?.name??'Error'},state:'fail'})}}
}finally{rmSync(temp,{force:true,recursive:true})}
for(const row of rows)console.log(JSON.stringify(row));
process.exitCode=rows.length&&(rows.every(r=>r.state==='pass'))?0:1;

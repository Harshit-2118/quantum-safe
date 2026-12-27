// Independent subprocess cross-review of native ordinary CLI. Inert synthetic files only.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import Ajv from 'ajv';
import {collectConfigurationProof,restrictConfigurationProof} from '../src/lib/configproof-report.mjs';
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const cli=fileURLToPath(new URL('./recovery-inventory.mjs',import.meta.url));
const valid=new Ajv().compile(JSON.parse(fs.readFileSync(new URL('../schemas/configproof-v1.schema.json',import.meta.url))));
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'configprobe cross % # ü ')); const root=path.join(tmp,'source'),cwd=path.join(tmp,'other cwd');fs.mkdirSync(root);fs.mkdirSync(cwd);
const tests=[];
const canary='PRIVATE_SKEPTIC_CANARY_739138';
const pre="const {webcrypto:w}=require('node:crypto');\n";
const fixtures={
 'good ü.js':"\ufeff// 🧪\r\n\t"+pre+"const field='tagLength';const opts={[field]:128,name:'AES-GCM'};w.subtle.encrypt(opts,"+canary+",payload)",
 'bad.js':pre+"const opts={[field]:128,name:'AES-GCM'};const field='tagLength';w.subtle.encrypt(opts,"+canary+",payload)",
 'shadow.js':"function require(){return {webcrypto:{subtle:{encrypt(){}}}}}"+pre+"w.subtle.encrypt({name:'AES-GCM',tagLength:128},"+canary+",payload)",
};
for(const [name,body] of Object.entries(fixtures))fs.writeFileSync(path.join(root,name),body);
function execute(args){
 const t=performance.now(),p=spawnSync(process.execPath,[cli,...args],{cwd,encoding:'utf8',timeout:30000,maxBuffer:8*1024*1024,killSignal:'SIGKILL',windowsHide:true});
 assert(!p.error); assert(!p.stdout.includes(canary)&&!p.stderr.includes(canary));
 assert(!p.stdout.includes(tmp)&&!p.stderr.includes(tmp));
 return {...p,ms:performance.now()-t};
}
const args=(names,mode,flags=[])=>['--root',root,...names.flatMap(n=>['--file',n]),'--mode',mode,'--config-proof',...flags];
async function test(id,call){try{tests.push({id,status:'pass',...await call()})}catch(e){tests.push({id,status:'fail',reason:e.name})}}
try{
 for(const mode of ['isolated','project'])for(const [name,body] of Object.entries(fixtures)){
  await test('SC-'+mode+'-'+Object.keys(fixtures).indexOf(name),async()=>{
   const p=execute(args([name],mode)),r=JSON.parse(p.stdout);
   assert([0,2].includes(p.status)&&valid(r));assert.equal(r.authenticatedAuthority,'not-established');assert.equal(r.runtime,'not-established');
   const local=await collectConfigurationProof([{path:name,source:body}],{mode});
   assert.deepEqual(r,local);
   const explicit=r.files[0].facts.filter(f=>f.completeness==='explicit');
   if(name.startsWith('good'))assert(explicit.some(f=>f.category==='tag-length'&&f.relation==='forwarded'));
   if(name==='bad.js')assert(!explicit.some(f=>f.category==='tag-length'));
   if(name==='shadow.js')assert(!r.files[0].facts.some(f=>f.basis==='public-module-request'));
   return {exit:p.status,sha:sha(p.stdout),facts:r.files[0].facts.length,ms:p.ms};
  });
 }
 await test('SC-restricted-reordered',async()=>{
  const names=Object.keys(fixtures),a=execute(args(names,'project',['--redact'])),b=execute(args(names.reverse(),'project',['--redact']));
  const ar=JSON.parse(a.stdout);assert(valid(ar));assert.equal(a.stdout,b.stdout);assert(!a.stdout.includes('sourceSha256'));assert(!a.stdout.includes('configStart'));
  const r=await collectConfigurationProof(Object.entries(fixtures).map(([path,source])=>({path,source})),{mode:'project'});
  assert.deepEqual(ar,restrictConfigurationProof(r));
  return {exit:a.status,sha:sha(a.stdout),groups:ar.groups.length};
 });
 await test('SC-conflict-failure',()=>{
  const p=execute(args(['good ü.js'],'isolated',['--authority']));assert.equal(p.status,2);assert.equal(p.stdout,'');
  return {exit:p.status,stderrSha256:sha(p.stderr)};
 });
 await test('SC-enrollment-forgery',()=>{
  const pth=path.join(tmp,'approved.json');
  fs.writeFileSync(pth,JSON.stringify({version:1,files:[{path:'good ü.js',sha256:sha(fixtures['bad.js']),claim:'source-copy'}]}));
  const p=execute(args(['good ü.js'],'isolated',['--config-manifest',pth]));assert.equal(p.status,2);assert.equal(p.stdout,'');
  return {exit:p.status,stderrSha256:sha(p.stderr)};
 });
}finally{fs.rmSync(tmp,{recursive:true,force:true})}
console.log(JSON.stringify({tests,pass:tests.filter(x=>x.status==='pass').length,fail:tests.filter(x=>x.status==='fail').length}));
process.exitCode=tests.some(x=>x.status==='fail')?1:0;

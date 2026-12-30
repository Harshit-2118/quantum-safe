// Independent actual optional CLI parser cross-lane tests; synthetic inert inputs.
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {tmpdir} from 'node:os';
import {createRequire} from 'node:module';
import assert from 'node:assert/strict';
const root=resolve(process.argv[2]??'.'),select=new Set(process.argv.slice(3));
const temp=mkdtempSync(join(tmpdir(),'p7-parser-cross-'));
const files={
 'typed.js':"import {createHash} from 'node:crypto';const rejectMe: string='x';\ncreateHash('sha512');",
 'valid.ts':"import {createHash} from 'node:crypto';const rejectMe: string='x';\ncreateHash('sha512');",
 'typed-jwt.js':"import jwt from 'jsonwebtoken';const rejectMe: string='x';\njwt.verify(token,key,{algorithms:['RS256']});",
 'valid-jwt.ts':"import jwt from 'jsonwebtoken';const rejectMe: string='x';\njwt.verify(token,key,{algorithms:['RS256']});",
 'bad-provider.js':"const rejectMe: string='x';export {createHash as make} from 'node:crypto';",
 'entry-bad.js':"import {make} from './bad-provider.js';\nmake('sha512');"
};
for(const [name,text] of Object.entries(files))writeFileSync(join(temp,name),text);
const run=(paths,flags=[])=>{
  const p=spawnSync(process.execPath,[join(root,'scripts/recovery-inventory.mjs'),'--root',temp,...paths.flatMap(x=>['--file',x]),...flags],{cwd:temp,encoding:'utf8',timeout:20000,maxBuffer:1024*1024});
  if(p.error||p.signal)throw Error('execution unavailable');
  return {exit:p.status,report:JSON.parse(p.stdout),stdout:p.stdout};
};
const safe=(f)=>f.status!=='parsed'&&f.facts.length===0;
const tests=new Map([
 ['optional-js-grammar',()=>{const p=run(['typed.js','valid.ts']);const files=p.report.files;
   const got={exit:p.exit,js:{status:files[0].status,facts:files[0].facts.length},ts:{status:files[1].status,facts:files[1].facts.length}};
   return [p.exit===2&&safe(files[0])&&files[1].status==='parsed'&&files[1].facts.some(f=>f.family==='SHA-512'&&f.provider==='node:crypto'),got]}],
 ['configproof-js-grammar',()=>{const p=run(['typed-jwt.js','valid-jwt.ts'],['--config-proof']);const files=p.report.files;
   const got={exit:p.exit,js:{status:files[0].status,facts:files[0].facts.length},ts:{status:files[1].status,facts:files[1].facts.length}};
   return [p.exit===2&&safe(files[0])&&files[1].status==='parsed'&&files[1].facts.length===1,got]}],
 ['optional-project-invalid-provider',()=>{const p=run(['bad-provider.js','entry-bad.js'],['--mode','project']);const files=p.report.files;
   const got={exit:p.exit,provider:{status:files[0].status,facts:files[0].facts.length},caller:{status:files[1].status,facts:files[1].facts.length}};
   return [p.exit===2&&safe(files[0])&&files[1].facts.length===0,got]}],
 ['configproof-restricted-invalid-js',()=>{const p=run(['typed-jwt.js','valid-jwt.ts'],['--config-proof','--redact']);const r=p.report;
   const all=JSON.stringify(r);
   return [p.exit===2&&r.scope==='restricted-configuration-proof'&&Object.entries(r.statuses).some(([k,v])=>k!=='parsed'&&v>0)&&!all.includes('typed-jwt.js')&&!all.includes('rejectMe'),{exit:p.exit,statuses:r.statuses,disclosure:r.scope,leak:false}]}]
]);
const rows=[];
try{
 for(const [id,fn] of tests){if(select.size&&!select.has(id))continue;try{const [ok,observed]=fn();rows.push({id,state:ok?'pass':'fail',observed});}catch(e){rows.push({id,state:'fail',observed:{error:e?.name??'Error'}})}}
}finally{rmSync(temp,{recursive:true,force:true})}
for(const r of rows)console.log(JSON.stringify(r));
process.exitCode=rows.length===0||rows.some(r=>r.state!=='pass')?1:0;

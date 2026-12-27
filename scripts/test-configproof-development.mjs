import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const root=fileURLToPath(new URL('../',import.meta.url));
const dir=mkdtempSync(join(tmpdir(),'qs-configproof-'));
const run=(file,...args)=>{
 const proc=spawnSync(process.execPath,['scripts/'+file+'.mjs',...args],
  {cwd:root,timeout:300000,encoding:'utf8',maxBuffer:16*1024*1024});
 if(proc.error)throw proc.error;
 if(proc.status!==0&&file!=='configproof-challenge-native'){
  console.error(proc.stdout.slice(-1500),proc.stderr.slice(-500));
  throw Error(file+' failed');
 }
 console.log(file,proc.status);
 return proc.status;
};
try{
 for(const suite of ['analyzer','policy-context','challenge-geometry','challenge-lifetime','cache'])
  run('test-configproof-'+suite);
 if(process.env.QS_PRE_CONFIG_ROOT)run('test-configproof-cli',process.env.QS_PRE_CONFIG_ROOT);
 else throw Error('QS_PRE_CONFIG_ROOT must point to a separate installed pre-ConfigProof checkout');
 const output=join(dir,'challenge');
 const exit=run('configproof-challenge-native',root,'scripts/configproof-development-plan.json',output,'post');
 const rows=readFileSync(join(output,'detail-configproof-challenge-post.jsonl'),'utf8').trim().split('\n').map(JSON.parse);
 assert.equal(rows.length,670);
 assert.equal(new Set(rows.map(r=>r.id)).size,670);
 // Preserve the original positive misses. No substitutions, negative or safety exceptions.
 const misses=new Set('002 006 008 009 028 029 030 031 032 034 036 037 039 040 041 044 045 050 053 054 056 059 060 089 090 091 092 093 094 095 101 102 103 104 105 136'.split(' '));
 const remaining=[];
 for(const r of rows){
  assert(!r.error&&r.coordinate&&r.privacy,r.id);
  if(r.expectation==='withhold')assert(r.exact&&r.anchorNegative&&r.overlapNegative,r.id);
  if(!r.exact||!r.semantic){
   assert(r.expectation==='visible'&&/^CP-\d{3}P-[IP]$/.test(r.id)&&misses.has(r.id.slice(3,6)),r.id);
   remaining.push(r.id);
  }
 }
 assert.equal(exit,remaining.length?1:0);
 console.log(JSON.stringify({mode:'development-regression',rawChallengeExit:exit,remaining}));
}finally{rmSync(dir,{recursive:true,force:true});}

// Real subprocess time-limit negative exercise, not a mock parser success.
// The only executed synthetic program is our inert sleep-only test shim;
// input Python bytes are never run. Also test actual trusted syntax worker.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,copyFileSync,chmodSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {performance} from 'node:perf_hooks';
import {RECOVERY_LIMITS} from '../src/lib/recovery-inventory.mjs';
const python=process.argv[2];if(!python)throw Error('trusted absolute Python required');
const cli=fileURLToPath(new URL('./recovery-inventory.mjs',import.meta.url));
const t=mkdtempSync(join(tmpdir(),'qs-jsproof-timeout-')),root=join(t,'root');mkdirSync(root);
const tests={},details={};let fails=0;
const check=(id,f)=>{try{f();tests[id]='pass';}catch(e){tests[id]='fail';fails++;console.error(id+': '+e.message.slice(0,160));}};
const run=(p,program=cli)=>{const args=['--root',root,'--file','sample.py','--precision',...(p?['--python',p]:[])];const st=performance.now();const r=spawnSync(process.execPath,[program,...args],{encoding:'utf8',timeout:35000,maxBuffer:8*1024*1024});return {r,ms:performance.now()-st};};
try{
 writeFileSync(join(root,'sample.py'),'import hashlib\nhashlib.sha256(data)\n# TIMEOUT_CANARY_477\n');
 check('JPT01-actual-worker-timeout',()=>{
  let result;
  if(process.platform==='win32'){
   // Windows cannot launch a shell shebang as an interpreter. Run an exact
   // disposable copy of the CLI with only its Python worker replaced by a sleeper.
   const temp=mkdtempSync(fileURLToPath(new URL('../.timeout-control-',import.meta.url)));
   try{
    for(const dir of ['scripts','src/lib','schemas'])mkdirSync(join(temp,dir),{recursive:true});
    for(const file of ['scripts/recovery-inventory.mjs','src/lib/private-atomic-writer.mjs','src/lib/recovery-inventory.mjs',
      'src/lib/recovery-precision.mjs','schemas/recovery-source-v1.schema.json',
      'schemas/recovery-precision-v2.schema.json']){
     copyFileSync(new URL('../'+file,import.meta.url),join(temp,file));
    }
    writeFileSync(join(temp,'src/lib/recovery-python.py'),'import time; time.sleep(30)\n');
    result=run(python,join(temp,'scripts/recovery-inventory.mjs'));
   }finally{rmSync(temp,{recursive:true,force:true});}
  }else{
   const shim=join(t,'sleep-worker');
   writeFileSync(shim,'#!/bin/sh\nexec sleep 30\n');chmodSync(shim,0o700);
   result=run(shim);
  }
  const {r,ms}=result;assert.equal(r.status,2);const a=JSON.parse(r.stdout);assert.equal(a.files[0].status,'partial');assert.ok(a.files[0].reasons.includes('python-worker-timeout'));assert.equal(a.files[0].facts.length,0);assert.ok(ms>=RECOVERY_LIMITS.workerMs-250&&ms<35000);assert.ok(!r.stderr.includes('TIMEOUT_CANARY_477'));details.workerTimeoutMs=RECOVERY_LIMITS.workerMs;details.actualElapsedMs=ms;details.cliExit=r.status;});
 check('JPT02-unavailable-not-empty',()=>{const {r}=run();assert.equal(r.status,2);const a=JSON.parse(r.stdout);assert.equal(a.files[0].status,'unavailable');assert.equal(a.files[0].facts.length,0);});
 check('JPT03-real-native-positive',()=>{const {r,ms}=run(python);assert.equal(r.status,0);const a=JSON.parse(r.stdout);assert.equal(a.files[0].status,'parsed');assert.equal(a.files[0].facts.length,1);details.realWorkerMs=ms;});
}finally{rmSync(t,{recursive:true,force:true});}
console.log(JSON.stringify({tests,details,pass:Object.values(tests).filter(x=>x==='pass').length,fail:fails,scope:'actual timeout negative control; sleep-only test shim is not a parser substitution, native positive actual'}));process.exitCode=fails?1:0;

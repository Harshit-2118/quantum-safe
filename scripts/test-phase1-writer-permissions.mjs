// Separate child processes establish umask before writing; product writer
// never reads or mutates it. Real POSIX fd/path measurements, no ACL claim.
import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {writePrivateArtifact} from '../src/lib/private-atomic-writer.mjs';
const bits=st=>(Number(st.mode)&0o777).toString(8).padStart(4,'0');
const body='phase1-invented-artifact\n';
if(process.argv[2]==='--child'){
 const mask=Number.parseInt(process.argv[3],8);
 process.umask(mask);
 const before=process.umask();
 const base=await fs.mkdtemp(path.join(await fs.realpath(tmpdir()),'qs-phase1-mode-'));
 try{
  await fs.chmod(base,0o700);
  const created=[],beforePublish=[];
  const injected={...fs,open:async(...args)=>{const h=await fs.open(...args);created.push(bits(await h.stat()));return h;},
   rename:async(a,b)=>{beforePublish.push(bits(await fs.lstat(a)));await fs.rename(a,b);},
   link:async(a,b)=>{beforePublish.push(bits(await fs.lstat(a)));await fs.link(a,b);}};
  const report=path.join(base,'report.json'),template=path.join(base,'template.json');
  await writePrivateArtifact(report,body,{policy:'replace',fs:injected});
  await writePrivateArtifact(template,body,{policy:'create-only',fs:injected});
  const final=[bits(await fs.lstat(report)),bits(await fs.lstat(template))];
  const after=process.umask(),independent=path.join(base,'unrelated');
  const h=await fs.open(independent,'wx',0o666);const independentMode=bits(await h.stat());await h.close();
  assert.equal(await fs.readFile(report,'utf8'),body);assert.equal(await fs.readFile(template,'utf8'),body);
  const expected=(0o600&~mask).toString(8).padStart(4,'0');
  assert.deepEqual(created,[expected,expected]);assert.deepEqual(beforePublish,[expected,expected]);assert.deepEqual(final,[expected,expected]);
  assert.equal(before,mask);assert.equal(after,mask);assert.equal(independentMode,(0o666&~mask).toString(8).padStart(4,'0'));
  assert.deepEqual((await fs.readdir(base)).sort(),['report.json','template.json','unrelated']);
  process.stdout.write(JSON.stringify({umask:process.argv[3],created,beforePublish,final,maskBefore:before.toString(8).padStart(3,'0'),maskAfter:after.toString(8).padStart(3,'0'),independentMode,tempEntries:0})+'\n');
 }finally{await fs.rm(base,{recursive:true,force:true});}
}else{
 const results=[];
 if(process.platform==='win32'){
  results.push({id:'temp-mode-before-publish',status:'skip',reason:'POSIX mode checks unavailable on Windows'},{id:'no-umask-mutation',status:'skip',reason:'POSIX umask check unavailable on Windows'});
 }else{
  const children=[];
  for(const mask of ['022','000','077']){
   const run=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--child',mask],{encoding:'utf8',timeout:30000});
   if(run.status!==0){results.push({id:'temp-mode-before-publish',status:'fail',reason:'isolated-child-failed',exit:run.status,umask:mask},{id:'no-umask-mutation',status:'fail',reason:'isolated-child-failed',exit:run.status,umask:mask});break;}
   children.push(JSON.parse(run.stdout));
  }
  if(children.length===3){
   results.push({id:'temp-mode-before-publish',status:'pass',observed:{children:children.map(({umask,created,beforePublish,final,tempEntries})=>({umask,created,beforePublish,final,tempEntries})),completeOutput:true}});
   results.push({id:'no-umask-mutation',status:'pass',observed:{children:children.map(({umask,maskBefore,maskAfter,independentMode})=>({umask,maskBefore,maskAfter,independentMode})),parentNeverChangedMask:true}});
  }
 }
 for(const row of results)process.stdout.write(JSON.stringify(row)+'\n');
 if(results.some(x=>x.status==='fail'))process.exitCode=1;
}

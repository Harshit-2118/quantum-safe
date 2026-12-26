import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import path from 'node:path';
import {tmpdir} from 'node:os';
import {writePrivateArtifact,PRIVATE_ARTIFACT_ATTEMPTS,PrivateArtifactError} from '../src/lib/private-atomic-writer.mjs';
const results=[];
const body='complete-inert-report\n';
const err=code=>Object.assign(new Error('synthetic-path-and-value-must-not-leak'),{code});
const token=n=>n.toString(16).padStart(32,'0');
const tempName=n=>'.qs-private-'+token(n)+'.tmp';
const temp=(base,n)=>path.join(base,tempName(n));
const bits=async p=>Number((await fs.lstat(p)).mode)&0o777;
const mode=async p=>(await bits(p)).toString(8).padStart(4,'0');
const content=async p=>fs.readFile(p,'utf8');
const exists=async p=>{try{await fs.lstat(p);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}};
const list=async p=>(await fs.readdir(p)).sort();
const withFs=overrides=>({...fs,...overrides});
const trackHandle=(h,changes={})=>({stat:(...a)=>h.stat(...a),writeFile:(...a)=>h.writeFile(...a),chmod:(...a)=>h.chmod(...a),close:()=>h.close(),...changes});
async function rejected(run,{stage,code,published=false}={}){
 let error;
 try{await run();}catch(e){error=e;}
 assert(error instanceof PrivateArtifactError);
 if(stage)assert.equal(error.stage,stage);
 if(code)assert.equal(error.code,code);
 assert.equal(error.published,published);
 assert(!error.message.includes('synthetic-path-and-value-must-not-leak'));
 return {stage:error.stage,code:error.code??null,published:error.published};
}
async function record(id,fn,{posix=false}={}){
 if(posix&&process.platform==='win32'){results.push({id,status:'skip',reason:'POSIX mode/ACL scope not available'});return;}
 const root=await fs.mkdtemp(path.join(await fs.realpath(tmpdir()),'qs-phase1-writer-'));
 try{
  await fs.chmod(root,0o700);
  const observed=await fn(root);
  results.push({id,status:'pass',observed});
 }catch(error){
  results.push({id,status:'fail',reason:error.name??'Error'});
 }finally{await fs.rm(root,{recursive:true,force:true});}
}
const target=d=>path.join(d,'report.json');
const old=async(d,mode=0o600)=>{await fs.writeFile(target(d),'previous',{mode});return target(d);};
const noneTemp=async(d,expected)=>assert.deepEqual(await list(d),expected.slice().sort());
await record('fresh-destination',async d=>{
 await writePrivateArtifact(target(d),body,{policy:'replace'});
 assert.equal(await content(target(d)),body);await noneTemp(d,['report.json']);
 return{bytes:Buffer.byteLength(body),complete:true,newMode:await mode(target(d)),tempEntries:0};
});
await record('replace-existing-report',async d=>{
 const dest=await old(d,0o600),prior=await fs.stat(dest,{bigint:true});
 await writePrivateArtifact(dest,body,{policy:'replace'});
 assert.equal(await content(dest),body);const after=await fs.stat(dest,{bigint:true});assert.notEqual(after.ino,prior.ino);await noneTemp(d,['report.json']);
 return{previousReplaced:true,newInode:true,complete:true,mode:await mode(dest)};
});
await record('preexisting-temp-sentinel',async d=>{
 const dest=await old(d);
 await fs.writeFile(temp(d,1),'sentinel',{flag:'wx',mode:0o600});const sentinel=await fs.stat(temp(d,1),{bigint:true});
 const tokens=[token(1),token(2)];await writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>tokens.shift()});
 const now=await fs.stat(temp(d,1),{bigint:true});assert.equal(now.ino,sentinel.ino);assert.equal(await content(temp(d,1)),'sentinel');assert.equal(await content(dest),body);
 await noneTemp(d,['report.json',tempName(1)]);
 return{sentinelUnchanged:true,sentinelInodeUnchanged:true,newReportComplete:true,ownedTempRemoved:true};
});
await record('retry-after-collision',async d=>{
 for(const n of [3,4])await fs.writeFile(temp(d,n),'sentinel-'+n,{mode:0o600,flag:'wx'});
 let count=0;const tokens=[token(3),token(4),token(5)];
 await writePrivateArtifact(target(d),body,{policy:'create-only',randomToken:()=>tokens.shift(),fs:withFs({open:(...a)=>{count++;return fs.open(...a);}})});
 assert.equal(count,3);assert.equal(await content(temp(d,3)),'sentinel-3');assert.equal(await content(temp(d,4)),'sentinel-4');assert.equal(await content(target(d)),body);await noneTemp(d,[tempName(3),tempName(4),'report.json']);
 return{exclusiveOpenAttempts:count,collisionSentinelsPreserved:2,complete:true,ownedTempRemoved:true};
});
await record('retry-exhaustion',async d=>{
 const dest=await old(d);await fs.writeFile(temp(d,6),'sentinel',{mode:0o600,flag:'wx'});let attempts=0,unlinks=0;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>{attempts++;return token(6)},fs:withFs({unlink:(...a)=>{unlinks++;return fs.unlink(...a);}})}),{stage:'collision-limit',code:'EEXIST'});
 assert.equal(attempts,PRIVATE_ARTIFACT_ATTEMPTS);assert.equal(unlinks,0);assert.equal(await content(dest),'previous');assert.equal(await content(temp(d,6)),'sentinel');
 return{...error,attempts,unlinks,previousIntact:true,sentinelIntact:true};
});
await record('exclusive-open-failure',async d=>{
 const dest=await old(d);await fs.writeFile(temp(d,7),'sentinel',{mode:0o600,flag:'wx'});let attempts=0,unlinks=0;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(7),fs:withFs({open:async()=>{attempts++;throw err('EACCES');},unlink:async()=>{unlinks++;throw Error('Unexpected unlink');}})}),{stage:'temporary-open',code:'EACCES'});
 assert.equal(attempts,1);assert.equal(unlinks,0);assert.equal(await content(dest),'previous');assert.equal(await content(temp(d,7)),'sentinel');
 return{...error,attempts,unlinks,previousIntact:true,sentinelIntact:true};
});
await record('failure-after-open',async d=>{
 const dest=await old(d);let h,first=true;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(8),fs:withFs({open:async(...a)=>(h=await fs.open(...a)),lstat:async(p,...a)=>{if(p===temp(d,8)&&first){first=false;throw err('EIO');}return fs.lstat(p,...a);}})}),{stage:'temporary-identity',code:'EIO'});
 assert.equal(h.fd,-1);assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);
 return{...error,ownedDescriptorClosed:true,ownedTempRemoved:true,previousIntact:true};
});
await record('partial-write-failure',async d=>{
 const dest=await old(d);let h;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(9),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{writeFile:async()=>{await h.writeFile('partial');throw err('EIO');}});}})}),{stage:'write',code:'EIO'});
 assert.equal(h.fd,-1);assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);
 return{...error,partialBytesWritten:7,descriptorClosed:true,ownedTempRemoved:true,previousIntact:true};
});
await record('close-failure',async d=>{
 const dest=await old(d);let h,calls=0;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(10),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{close:async()=>{if(++calls===1)throw err('EIO');await h.close();}});}})}),{stage:'close',code:'EIO'});
 assert.equal(calls,2);assert.equal(h.fd,-1);assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);
 return{...error,closeAttempts:calls,descriptorClosed:true,previousIntact:true,ownedTempRemoved:true};
});
await record('rename-failure',async d=>{
 const dest=await old(d);let renameCalls=0,published=false;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(11),fs:withFs({rename:async()=>{renameCalls++;throw err('EXDEV');},link:async()=>{published=true;throw Error('Unexpected fallback');}})}),{stage:'publish',code:'EXDEV'});
 assert.equal(renameCalls,1);assert.equal(published,false);assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);
 return{...error,renameCalls,alternateFallback:false,previousIntact:true,ownedTempRemoved:true};
});
await record('cleanup-primary-error',async d=>{
 const dest=await old(d);let h,unlinks=0;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(12),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{writeFile:async()=>{await h.writeFile('partial');throw err('EIO');}});},unlink:async()=>{unlinks++;throw err('EPERM');}})}),{stage:'write',code:'EIO'});
 assert.equal(h.fd,-1);assert.equal(unlinks,1);assert.equal(await content(dest),'previous');assert.equal(await content(temp(d,12)),'partial');
 return{...error,descriptorClosed:true,cleanupAttempts:unlinks,ownedOrphanMode:await mode(temp(d,12)),previousIntact:true};
});
await record('success-no-temp',async d=>{
 const x=path.join(d,'review.json'),y=target(d);
 await writePrivateArtifact(x,'unicode Î©',{policy:'create-only'});
 await writePrivateArtifact(y,Buffer.from('complete bytes'),{policy:'replace'});
 assert.equal(await content(x),'unicode Î©');assert.equal(await content(y),'complete bytes');await noneTemp(d,['review.json','report.json']);
 return{createOnlyComplete:true,replaceComplete:true,tempEntries:0};
});
await record('parallel-distinct-writers',async d=>{
 const targets=Array.from({length:4},(_,i)=>path.join(d,'report-'+i+'.json'));
 await Promise.all(targets.map((p,i)=>writePrivateArtifact(p,body+i,{policy:'replace'})));
 for(const [i,p] of targets.entries())assert.equal(await content(p),body+i);
 await noneTemp(d,targets.map(p=>path.basename(p)));
 return{writers:4,completeOutputs:4,tempEntries:0};
});
await record('same-report-complete-winner',async d=>{
 const dest=await old(d);
 await Promise.all(['A'.repeat(200000),'B'.repeat(200000)].map(x=>writePrivateArtifact(dest,x,{policy:'replace'})));
 const result=await content(dest);assert(['A'.repeat(200000),'B'.repeat(200000)].includes(result));await noneTemp(d,['report.json']);
 return{writers:2,completeWinner:true,bytes:Buffer.byteLength(result),tempEntries:0};
});
await record('same-template-one-winner',async d=>{
 const dest=path.join(d,'template.json');let linkCalls=0,release;const barrier=new Promise(resolve=>{release=resolve;});
 const ops=withFs({link:async(...a)=>{if(++linkCalls===2)release();await barrier;await fs.link(...a);}});
 const results=await Promise.allSettled(['complete-A','complete-B'].map(x=>writePrivateArtifact(dest,x,{policy:'create-only',fs:ops})));
 assert.equal(linkCalls,2);assert.equal(results.filter(x=>x.status==='fulfilled').length,1);const loser=results.find(x=>x.status==='rejected');assert.equal(loser.reason.code,'EEXIST');assert.equal(loser.reason.stage,'publish');assert(['complete-A','complete-B'].includes(await content(dest)));await noneTemp(d,['template.json']);
 return{publishLinkCalls:2,winners:1,losers:1,loserCode:loser.reason.code,completeWinner:true,tempEntries:0};
});
await record('missing-parent',async d=>{
 const parent=path.join(d,'missing');
 const error=await rejected(()=>writePrivateArtifact(path.join(parent,'out'),body,{policy:'replace'}),{stage:'parent'});
 assert(!await exists(parent));await noneTemp(d,[]);
 return{...error,parentCreated:false,tempEntries:0};
});
await record('non-directory-parent',async d=>{
 const parent=path.join(d,'regular');await fs.writeFile(parent,'sentinel');const error=await rejected(()=>writePrivateArtifact(path.join(parent,'out'),body),{stage:'parent'});
 assert.equal(await content(parent),'sentinel');await noneTemp(d,['regular']);
 return{...error,regularParentIntact:true,tempEntries:0};
});
await record('unicode-path',async d=>{
 const parent=path.join(d,'Î©æ¼¢');await fs.mkdir(parent,{mode:0o700});const dest=path.join(parent,'Ã©vidence.json');
 await writePrivateArtifact(dest,body,{policy:'create-only'});assert.equal(await content(dest),body);await noneTemp(parent,['Ã©vidence.json']);return{complete:true,unicodeParentAndBasename:true,tempEntries:0};
});
await record('space-path',async d=>{
 const parent=path.join(d,'space parent');await fs.mkdir(parent,{mode:0o700});const dest=path.join(parent,'space output.json');
 await writePrivateArtifact(dest,body,{policy:'replace'});assert.equal(await content(dest),body);await noneTemp(parent,['space output.json']);return{complete:true,parentAndBasenameSpaces:true,tempEntries:0};
});
await record('posix-private-parent',async d=>{
 const parent=path.join(d,'p');await fs.mkdir(parent,{mode:0o700});const dest=path.join(parent,'out');
 await writePrivateArtifact(dest,body);assert.equal(await content(dest),body);assert.equal((await bits(parent))&0o077,0);assert.equal((await bits(dest))&0o077,0);return{parentMode:await mode(parent),outputMode:await mode(dest),complete:true};
},{posix:true});
await record('posix-permission-failure',async d=>{
 if(process.geteuid()===0)throw Error('requires-unprivileged-process');
 const parent=path.join(d,'read-only');await fs.mkdir(parent,{mode:0o700});await fs.writeFile(path.join(parent,'sentinel'),'sentinel',{mode:0o400});await fs.chmod(parent,0o500);
 let error;
 try{error=await rejected(()=>writePrivateArtifact(path.join(parent,'out'),body,{policy:'replace'}),{stage:'temporary-open',code:'EACCES'});assert.equal(await content(path.join(parent,'sentinel')),'sentinel');await noneTemp(parent,['sentinel']);}
 finally{await fs.chmod(parent,0o700);}
 return{...error,parentModeDuringWrite:'0500',sentinelUnchanged:true,tempEntries:0};
},{posix:true});
// Extra independent regression guards for path ownership and write completion.
await record('stat-failure-unverified-orphan',async d=>{
 let h;const error=await rejected(()=>writePrivateArtifact(target(d),body,{policy:'replace',randomToken:()=>token(13),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{stat:async()=>{throw err('EIO');}});}})}),{stage:'temporary-identity',code:'EIO'});
 assert.equal(h.fd,-1);assert(await exists(temp(d,13)));assert(!await exists(target(d)));if(process.platform!=='win32')assert.equal((await bits(temp(d,13)))&0o077,0);
 return{...error,descriptorClosed:true,unverifiedOrphanRetained:true,publication:false};
});
await record('partial-success-size-mismatch',async d=>{
 const dest=await old(d);let h;const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{writeFile:()=>h.writeFile('x')});}})}),{stage:'write'});
 assert.equal(h.fd,-1);assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);return{...error,partialSuccessRejected:true,previousIntact:true,descriptorClosed:true,tempEntries:0};
});
await record('substituted-temp-path',async d=>{
 const dest=await old(d);let h;const moved=path.join(d,'owned-moved');const original=temp(d,14);
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(14),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{writeFile:async()=>{await h.writeFile('partial');await fs.rename(original,moved);await fs.writeFile(original,'unrelated-sentinel',{mode:0o600,flag:'wx'});throw err('EIO');}});}})}),{stage:'write',code:'EIO'});
 assert.equal(h.fd,-1);assert.equal(await content(original),'unrelated-sentinel');assert.equal(await content(moved),'partial');assert.equal(await content(dest),'previous');
 return{...error,substitutionSentinelIntact:true,ownedMovedInodeRetained:true,previousIntact:true,descriptorClosed:true};
});
await record('substituted-parent-path',async d=>{
 const parent=path.join(d,'p'),moved=path.join(d,'moved');await fs.mkdir(parent,{mode:0o700});const dest=await old(parent);let h;const original=temp(parent,15);
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(15),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{close:async()=>{await h.close();await fs.rename(parent,moved);await fs.mkdir(parent,{mode:0o700});await fs.writeFile(original,'unrelated-sentinel',{mode:0o600,flag:'wx'});}});}})}),{stage:'parent'});
 assert.equal(h.fd,-1);assert.equal(await content(original),'unrelated-sentinel');assert.equal(await content(target(moved)),'previous');assert(await exists(temp(moved,15)));assert(!await exists(dest));
 return{...error,newParentSentinelIntact:true,previousIntact:true,ownedMovedTempRetained:true,descriptorClosed:true};
});
await record('latest-mode-tightening',async d=>{
 const dest=await old(d,0o600);
 await writePrivateArtifact(dest,body,{policy:'replace',fs:withFs({open:async(...a)=>{const h=await fs.open(...a);return trackHandle(h,{writeFile:async(...args)=>{await h.writeFile(...args);await fs.chmod(dest,0o400);}});}})});
 assert.equal(await mode(dest),'0400');assert.equal(await content(dest),body);await noneTemp(d,['report.json']);
 return{tightenedTargetPreserved:true,outputMode:await mode(dest),complete:true};
},{posix:true});
await record('mode-tightens-after-close',async d=>{
 const dest=await old(d,0o600);
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',fs:withFs({open:async(...a)=>{const h=await fs.open(...a);return trackHandle(h,{close:async()=>{await h.close();await fs.chmod(dest,0o400);}});}})}),{stage:'permissions'});
 assert.equal(await mode(dest),'0400');assert.equal(await content(dest),'previous');await noneTemp(d,['report.json']);
 return{...error,tighteningRespected:true,previousIntact:true,tempEntries:0};
},{posix:true});
await record('restrictive-same-target-and-failed-replace',async d=>{
 for(const m of [0o400,0o000]){
  const dir=path.join(d,'case-'+m);await fs.mkdir(dir,{mode:0o700});const dest=await old(dir,0o600);await fs.chmod(dest,m);
  await Promise.all(['complete-a','complete-b'].map(x=>writePrivateArtifact(dest,x,{policy:'replace'})));
  assert.equal(await bits(dest),m);await fs.chmod(dest,0o600);const winner=await content(dest);assert(['complete-a','complete-b'].includes(winner));await fs.chmod(dest,m);
  await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',fs:withFs({rename:async()=>{throw err('EIO');}})}),{stage:'publish',code:'EIO'});
  assert.equal(await bits(dest),m);await fs.chmod(dest,0o600);assert.equal(await content(dest),winner);await noneTemp(dir,['report.json']);
 }
 return{ownerModesPreserved:['0400','0000'],parallelCompleteWinner:true,failedReplacementPreservedWinnerAndMode:true};
},{posix:true});
await record('post-link-cleanup-failure',async d=>{
 const dest=path.join(d,'new.json'),t=temp(d,16);
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'create-only',randomToken:()=>token(16),fs:withFs({unlink:async()=>{throw err('EPERM');}})}),{stage:'cleanup',code:'EPERM',published:true});
 assert.equal(await content(dest),body);assert.equal(await content(t),body);assert.equal((await fs.stat(dest,{bigint:true})).ino,(await fs.stat(t,{bigint:true})).ino);
 return{...error,completePublished:true,ownedOrphanRetained:true,sameInode:true};
});
await record('symlink-parent-and-destination',async d=>{
 const parent=path.join(d,'real');await fs.mkdir(parent,{mode:0o700});const alias=path.join(d,'alias');await fs.symlink(parent,alias,'dir');
 await rejected(()=>writePrivateArtifact(path.join(alias,'out'),body),{stage:'parent'});assert(!await exists(path.join(parent,'out')));
 const original=path.join(parent,'sentinel');await fs.writeFile(original,'sentinel',{mode:0o600});const dest=path.join(parent,'link');await fs.symlink(original,dest);
 await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace'}),{stage:'destination'});assert.equal(await content(original),'sentinel');assert((await fs.lstat(dest)).isSymbolicLink());return{parentSymlinkRefused:true,destinationSymlinkRefused:true,sentinelIntact:true};
},{posix:true});
await record('shared-parent-refused',async d=>{
 const parent=path.join(d,'shared');await fs.mkdir(parent,{mode:0o700});await fs.chmod(parent,0o770);
 const error=await rejected(()=>writePrivateArtifact(path.join(parent,'out'),body),{stage:'parent'});
 assert(!await exists(path.join(parent,'out')));await fs.chmod(parent,0o700);return{...error,parentModeDuringWrite:'0770',publication:false};
},{posix:true});
await record('temporary-name-equals-target',async d=>{
 const dest=temp(d,17);const tokens=[token(17),token(18)];let opens=[];
 await writePrivateArtifact(dest,body,{policy:'create-only',randomToken:()=>tokens.shift(),fs:withFs({open:(p,...args)=>{opens.push(path.basename(p));return fs.open(p,...args);}})});
 assert.deepEqual(opens,[tempName(18)]);assert.equal(await content(dest),body);await noneTemp(d,[tempName(17)]);
 return{targetNeverOpenedAsTemporary:true,exclusiveOpenAttempts:opens.length,complete:true};
});
await record('temp-reappears-after-rename',async d=>{
 const dest=await old(d);const t=temp(d,19);let unlinks=0;
 await writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(19),fs:withFs({rename:async(a,b)=>{await fs.rename(a,b);await fs.writeFile(a,'substitute',{mode:0o600,flag:'wx'});},unlink:async(...a)=>{unlinks++;await fs.unlink(...a);}})});
 assert.equal(unlinks,0);assert.equal(await content(t),'substitute');assert.equal(await content(dest),body);
 return{unlinks,substituteSentinelIntact:true,completeReplacement:true};
});
await record('temporary-hardlink-change',async d=>{
 const dest=await old(d),t=temp(d,20),alias=path.join(d,'extra-link');let h;
 const error=await rejected(()=>writePrivateArtifact(dest,body,{policy:'replace',randomToken:()=>token(20),fs:withFs({open:async(...a)=>{h=await fs.open(...a);return trackHandle(h,{writeFile:async(...args)=>{await h.writeFile(...args);await fs.link(t,alias);}});}})}),{stage:'write'});
 assert.equal(h.fd,-1);assert.equal(await content(dest),'previous');assert.equal(await content(alias),body);assert(!await exists(t));
 return{...error,extraLinkNotDeleted:true,previousIntact:true,descriptorClosed:true};
});
for(const r of results)process.stdout.write(JSON.stringify(r)+'\n');
if(results.some(r=>r.status==='fail'))process.exitCode=1;

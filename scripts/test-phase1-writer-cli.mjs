// Real ordinary CLI calls through the test-only Node type-strip + actual
// supplied parser/schema kit loader. Only inventoried inert synthetic source,
// private disposable paths and an empty-package offline Python venv.
import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
const runtime=process.argv[2],python=process.argv[3];if(!runtime||!path.isAbsolute(runtime)||!python||!path.isAbsolute(python))throw Error('Absolute Phase1 runtime and Python required');
const root=await fs.realpath(fileURLToPath(new URL('../',import.meta.url)));
const loader=path.join(root,'scripts/test-phase1-writer-loader.mjs'),entry=path.join(root,'scripts/cli.ts');
const base=await fs.mkdtemp(path.join(await fs.realpath(tmpdir()),'qs-phase1-cli-writer-'));
const results=[];
const sha=b=>createHash('sha256').update(b).digest('hex');
const mode=async p=>(Number((await fs.lstat(p)).mode)&0o777).toString(8).padStart(4,'0');
const exists=async p=>{try{await fs.lstat(p);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}};
const read=async p=>fs.readFile(p);
const project=path.join(base,'project'),out=path.join(base,'out'),venv=path.join(base,'venv');
const reports=['report-022.json','report-000.json','actions.json','reviews.json','snapshot.json'].map(x=>path.join(out,x));
const [report22,report00,action,review,snapshot]=reports;
const ephemeralPython=path.join(venv,process.platform==='win32'?'Scripts/python.exe':'bin/python');
const env={PATH:process.env.PATH??'',HOME:base,TMPDIR:base,LANG:'C.UTF-8',LC_ALL:'C.UTF-8',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:process.platform==='win32'?'NUL':'/dev/null',QS_PHASE1_RUNTIME:runtime,QS_PHASE1_SOURCE_ROOT:root};
if(process.platform==='win32'){Object.assign(env,{SystemRoot:process.env.SystemRoot,ComSpec:process.env.ComSpec,USERPROFILE:base,TEMP:base,TMP:base});}
function run(args,mask='022',format='json'){
 const nodeArgs=['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',loader,entry,project,'--format',format,...args];
 const start=performance.now();
 const r=process.platform==='win32'?spawnSync(process.execPath,nodeArgs,{cwd:base,env,encoding:'utf8',timeout:45000,maxBuffer:8*1024*1024}):
   spawnSync('/bin/sh',['-c','umask "$1"; shift; exec "$@"','sh',mask,process.execPath,...nodeArgs],{cwd:base,env,encoding:'utf8',timeout:45000,maxBuffer:8*1024*1024});
 return{exit:r.status,stdout:r.stdout??'',stderr:r.stderr??'',timeout:r.error?.code==='ETIMEDOUT',elapsedMs:Math.round(performance.now()-start)};
}
async function check(id,fn,{posix=false}={}){
 if(posix&&process.platform==='win32'){results.push({id,status:'skip',reason:'POSIX mode check unavailable on Windows'});return;}
 try{results.push({id,status:'pass',observed:await fn()});}
 catch(e){results.push({id,status:'fail',reason:e.name??'Error'});}
}
async function jsonFile(p){const data=await read(p);return{data,value:JSON.parse(data.toString('utf8')),bytes:data.length,sha256:sha(data)};}
function success(r){assert.equal(r.exit,0);assert.equal(r.stdout,'');assert.equal(r.timeout,false);}
function refusal(r){assert.equal(r.exit,2);assert.equal(r.stdout,'');assert.equal(r.timeout,false);}
function safeDetails(r){return{exit:r.exit,elapsedMs:r.elapsedMs,stdoutBytes:Buffer.byteLength(r.stdout),stderrSha256:sha(r.stderr)};}
try{
 await fs.chmod(base,0o700);await fs.mkdir(project,{mode:0o700});await fs.mkdir(out,{mode:0o700});
 await fs.writeFile(path.join(project,'case.js'),"const crypto = require('node:crypto'); crypto.createHash('sha256');\n",{mode:0o600});
 const v=spawnSync(python,['-I','-B','-m','venv','--without-pip',venv],{env,encoding:'utf8',cwd:base,timeout:30000,maxBuffer:1024*1024});assert.equal(v.status,0);
 const snapshotArgs=['--python',ephemeralPython,'--environment-id','phase1-ephemeral','--export-python-snapshot',snapshot];
 const first=run(['--output',report22,'--export-actions',action,'--export-reviews',review,...snapshotArgs],'022');
 await check('new-report-mode-022',async()=>{success(first);const r=await jsonFile(report22);assert.equal(await mode(report22),'0600');assert(r.value.summary&&r.value.inventory);return{...safeDetails(first),umask:'022',mode:await mode(report22),bytes:r.bytes,reportSha256:r.sha256,jsonValid:true};},{posix:true});
 await check('new-action-mode',async()=>{success(first);const r=await jsonFile(action);assert.equal(await mode(action),'0600');assert.equal(r.value.schemaVersion,'1.0');return{...safeDetails(first),umask:'022',mode:await mode(action),bytes:r.bytes,reportSha256:r.sha256,jsonValid:true};},{posix:true});
 await check('new-review-mode',async()=>{success(first);const r=await jsonFile(review);assert.equal(await mode(review),'0600');assert(Array.isArray(r.value.records));return{...safeDetails(first),umask:'022',mode:await mode(review),bytes:r.bytes,reportSha256:r.sha256,jsonValid:true};},{posix:true});
 await check('new-snapshot-mode',async()=>{success(first);const r=await jsonFile(snapshot);assert.equal(await mode(snapshot),'0600');assert.equal(r.value.packages.length,0);assert.equal(r.value.environmentId,'phase1-ephemeral');assert.equal(r.value.origin,'local');return{...safeDetails(first),umask:'022',mode:await mode(snapshot),bytes:r.bytes,reportSha256:r.sha256,jsonValid:true,isolatedPackageCount:0};},{posix:true});
 const permissive=run(['--output',report00],'000');
 await check('new-report-mode-000',async()=>{success(permissive);const r=await jsonFile(report00);assert.equal(await mode(report00),'0600');assert(r.value.summary&&r.value.inventory);return{...safeDetails(permissive),umask:'000',mode:await mode(report00),bytes:r.bytes,reportSha256:r.sha256,jsonValid:true};},{posix:true});
 for(const [id,p,args] of [['review-create-only',review,['--export-reviews',review]],['action-create-only',action,['--export-actions',action]],['snapshot-create-only',snapshot,snapshotArgs]]){
  await check(id,async()=>{const before=sha(await read(p)),previousMode=await mode(p);const r=run(args);refusal(r);assert.equal(sha(await read(p)),before);assert.equal(await mode(p),previousMode);return{...safeDetails(r),existingIntact:true,existingModeIntact:true,exclusiveRefusal:true};});
 }
 await check('report-replaces-complete-bytes',async()=>{
  const before=await jsonFile(report22);
  await fs.writeFile(path.join(project,'case.js'),"const crypto=require('node:crypto'); crypto.createHash('sha512'); crypto.createHash('sha256');\n",{mode:0o600});
  const r=run(['--output',report22]);success(r);const after=await jsonFile(report22);assert.notEqual(after.sha256,before.sha256);assert(after.value.summary&&after.value.inventory);assert.equal((await fs.readdir(out)).filter(n=>n.startsWith('.qs-private-')).length,0);
  return{...safeDetails(r),previousSha256:before.sha256,newSha256:after.sha256,bytes:after.bytes,completeJSON:true,tempEntries:0};
 });
 await check('existing-private-report-mode',async()=>{
  const measured=[];
  for(const m of [0o600,0o400,0o000]){
   await fs.chmod(report00,m);
   const r=run(['--output',report00],'000');success(r);assert.equal(Number((await fs.lstat(report00)).mode)&0o777,m);
   // Test owns this disposable inode: temporarily restore owner read access to
   // verify JSON after measuring the unchanged restrictive mode.
   await fs.chmod(report00,0o600);const data=await jsonFile(report00);assert(data.value.summary&&data.value.inventory);
   measured.push({mode:m.toString(8).padStart(4,'0'),exit:r.exit,completeJSON:true,bytes:data.bytes});
  }
  return{umask:'000',replacements:measured,noWidening:true};
 },{posix:true});
 await check('output-input-alias-guard',async()=>{
  const measured=[];
  for(const [name,source,flag] of [['review',review,'--reviews'],['action',action,'--actions'],['snapshot',snapshot,'--python-snapshot']]){
   const alias=path.join(out,name+'-alias.json'),before=sha(await read(source));await fs.link(source,alias);
   const r=run([flag,source,'--output',alias]);refusal(r);assert.equal(sha(await read(source)),before);assert.equal(sha(await read(alias)),before);assert.equal((await fs.stat(source,{bigint:true})).ino,(await fs.stat(alias,{bigint:true})).ino);
   measured.push({kind:name,exit:r.exit,hardlinkInodePreserved:true,inputAndAliasBytesIntact:true});
  }
  const duplicate=path.join(out,'duplicate-export.json');
  await fs.link(review,duplicate);const before=sha(await read(review));const dup=run(['--export-actions',duplicate,'--export-reviews',review]);refusal(dup);assert.equal(sha(await read(review)),before);assert.equal(sha(await read(duplicate)),before);
  const same=run(['--reviews',review,'--output',review]);refusal(same);assert.equal(sha(await read(review)),before);
  return{hardlinkCases:measured,duplicateOutputAliasExit:dup.exit,lexicalAliasExit:same.exit,allOriginalBytesIntact:true};
 },{posix:true});
 await check('explicit-input-and-portable-name-aliases',async()=>{
  const ca=path.join(out,'invented-ca.pem'),exe=path.join(out,'inert-not-executable');
  await fs.writeFile(ca,'INVENTED NOT A CERTIFICATE',{mode:0o600});await fs.writeFile(exe,'INERT NOT AN EXECUTABLE',{mode:0o600});
  const measured=[];
  for(const [flag,source,extra] of [['--ca-file',ca,[]],['--python',exe,['--environment-id','unused-fixture']],['--python-syntax',exe,[]],['--openssl',exe,[]]]){
   const alias=path.join(out,flag.slice(2)+'-guard-alias.json'),before=sha(await read(source));await fs.link(source,alias);
   const r=run([flag,source,...extra,'--output',alias]);refusal(r);assert.equal(sha(await read(source)),before);assert.equal(sha(await read(alias)),before);assert(r.stderr.includes('paths must differ'));measured.push({kind:flag.slice(2),exit:r.exit,inputAndAliasIntact:true,preflightRefusal:true});
  }
  for(const [a,b] of [['Ambiguous.json','ambiguous.json'],['é.json','e\u0301.json']]){
   const x=path.join(out,a),y=path.join(out,b);const r=run(['--output',x,'--export-actions',y]);refusal(r);assert(!await exists(x));assert(!await exists(y));assert(r.stderr.includes('paths must differ'));
  }
  return{explicitLocalInputs:measured,caseAndNfcAliasRefusals:2,noArtifactsCreated:true,noProbeOrExecutableRun:true};
 },{posix:true});
 await check('project-source-replacement-refused',async()=>{
  const actionCandidate=path.join(out,'must-not-publish-actions.json'),cases=[];
  for(const [name,body] of [['protected-code.js','const x = 1;'],['protected-config.json','{"service":"inert"}'],['protected-text.txt','arbitrary source text'],['package.json','{"name":"inert-project"}']]){
   const file=path.join(project,name);await fs.writeFile(file,body,{mode:0o600,flag:'wx'});const before=sha(await read(file));
   const result=run(['--output',file,'--export-actions',actionCandidate]);refusal(result);
   assert(result.stderr.includes('Existing project files cannot be replaced'));
   assert.equal(sha(await read(file)),before);assert(!await exists(actionCandidate));cases.push({kind:path.extname(name),exit:result.exit,existingBytesIntact:true,otherArtifactNotPublished:true});
  }
  return{cases,allExistingProjectBytesIntact:true,noArtifactsPublished:true};
 });
 await check('external-alias-to-project-source-refused',async()=>{
  const source=path.join(project,'protected-code.js'),alias=path.join(out,'external-hardlink-report.json'),reviewCandidate=path.join(out,'must-not-publish-review.json');const before=sha(await read(source));
  await fs.link(source,alias);const r=run(['--output',alias,'--export-reviews',reviewCandidate]);refusal(r);
  assert(r.stderr.includes('Existing project files cannot be replaced'));assert.equal(sha(await read(source)),before);assert.equal(sha(await read(alias)),before);assert.equal((await fs.stat(source,{bigint:true})).ino,(await fs.stat(alias,{bigint:true})).ino);assert(!await exists(reviewCandidate));
  return{exit:r.exit,sourceBytesIntact:true,externalAliasBytesIntact:true,hardlinkIdentityIntact:true,otherArtifactNotPublished:true};
 },{posix:true});
 await check('validated-in-project-json-replacement',async()=>{
  const results=[];
  for(const restricted of [false,true]){
   const dest=path.join(project,restricted?'prior-restricted.json':'prior-inventory.json');
   const args=[...(restricted?['--redact']:[]),'--output',dest];const first=run(args);success(first);const before=await jsonFile(dest);
   const second=run(args);success(second);const after=await jsonFile(dest);
   assert.equal(await mode(dest),'0600');if(restricted)assert.equal(after.value.format,'quantumsafe-redacted');else assert.equal(after.value.provenance.projectIdentity,before.value.provenance.projectIdentity);
   results.push({restricted,firstExit:first.exit,secondExit:second.exit,priorJsonValidated:true,completeNewJson:true});
  }
  return{results,validSameRootReportsReplace:true};
 },{posix:true});
 await check('external-text-report-replacement',async()=>{
  const dest=path.join(out,'text-report.txt');const first=run(['--output',dest],'022','text');success(first);const before=await read(dest);assert(before.toString().startsWith('QuantumSafe crypto inventory\n'));
  const second=run(['--output',dest],'022','text');success(second);const after=await read(dest);assert(after.toString().startsWith('QuantumSafe crypto inventory\n'));assert(after.toString().includes('Coverage details'));
  return{firstExit:first.exit,secondExit:second.exit,completeText:true,externalPrivateFolder:true,mode:await mode(dest)};
 });
 // Compatibility: an explicit unavailable syntax interpreter remains a
 // normal incomplete scan, not a preflight destination failure.
 await check('missing-explicit-interpreter-parent-coverage',async()=>{
  const fixture=path.join(project,'phase1-inert.py'), dest=path.join(out,'missing-runtime-report.json');
  await fs.writeFile(fixture,"value = 1\n",{mode:0o600,flag:'wx'});
  const missing=path.join(base,'missing-interpreter-parent','python');
  const result=run(['--python-syntax',missing,'--output',dest]);
  assert.equal(result.exit,2);assert.equal(result.timeout,false);assert(await exists(dest));
  const report=await jsonFile(dest);assert.equal(report.value.summary.incomplete,true);
  return{...safeDetails(result),incompleteReportPreserved:true,missingInterpreterNotProbedOutsideExplicitPath:true};
 });
 await check('restricted-diagnostics-path-canary',async()=>{
  const sentinel='qs-phase1-path-canary-invented',missing=path.join(out,sentinel,'missing.json');
  const r=run(['--redact','--output',missing]);refusal(r);assert(!r.stderr.includes(sentinel));assert(!r.stderr.includes(base));assert(!await exists(missing));
  const dest=path.join(out,sentinel+'.json');const ok=run(['--redact','--output',dest]);success(ok);assert(!ok.stderr.includes(sentinel));assert(!ok.stderr.includes(base));const j=await jsonFile(dest);assert.equal(j.value.format,'quantumsafe-redacted');assert(!j.data.includes(Buffer.from(sentinel)));
  return{refusalExit:r.exit,successExit:ok.exit,stderrPathCanaryAbsent:true,restrictedReportPathCanaryAbsent:true,restrictedFormat:j.value.format,completeJSON:true};
 });
}catch(e){
 results.push({id:'cli-harness-setup',status:'fail',reason:e.name??'Error'});
}finally{await fs.rm(base,{recursive:true,force:true});}
for(const row of results)process.stdout.write(JSON.stringify(row)+'\n');
if(results.some(x=>x.status==='fail'))process.exitCode=1;

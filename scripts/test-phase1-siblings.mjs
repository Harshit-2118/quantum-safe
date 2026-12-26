// Actual comparator and optional inventory commands; staging writer function
// only. All data invented and every write confined to a fresh owned fixture.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,lstatSync,readdirSync,rmSync,symlinkSync,readlinkSync,existsSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {restrictedReport,syntheticStagingReport,fixtureSource} from './test-phase1-sibling-fixtures.mjs';
const root=resolve(process.argv[2]),runtime=resolve(process.argv[3]);
const here=fileURLToPath(new URL('./',import.meta.url));
const loader=join(here,'test-phase1-writer-loader.mjs'),setup=join(here,'test-phase1-sibling-child-setup.mjs');
const hash=b=>createHash('sha256').update(b).digest('hex'),canary='INERT_PHASE1_PRIVATE_CANARY';
const b=mkdtempSync(join(tmpdir(),'phase1-sibling-candidate-'));
const env={PATH:process.env.PATH,QS_PHASE1_RUNTIME:runtime,QS_PHASE1_SOURCE_ROOT:root};
const rows=[];
async function test(id,f){
 try{rows.push({id,status:'pass',observed:await f()});}
 catch(e){rows.push({id,status:'fail',reason:e?.code??e?.name??'failure'});}
}
const run=(script,args=[],extra={})=>{
 const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',loader,'--import',setup,join(root,'scripts',script),...args],
   {cwd:b,env:{...env,...extra},timeout:90000,maxBuffer:16*1024*1024});
 assert(!p.error&&p.status!==null,'process failed');
 return{exit:p.status,stdout:p.stdout,stderr:p.stderr,stdoutSha256:hash(p.stdout),stderrSha256:hash(p.stderr)};
};
const receipt=p=>({exit:p.exit,stdoutSha256:p.stdoutSha256,stderrSha256:p.stderrSha256});
const regular=f=>{const s=lstatSync(f);assert(s.isFile()&&!s.isSymbolicLink());return s;};
const fileMode=f=>regular(f).mode&0o777;
const noLeak=p=>{assert(!p.stdout.toString().includes(canary)&&!p.stderr.toString().includes(canary)&&!p.stderr.toString().includes(b));};
const output=(id)=>join(b,id+'.json');
try{
 writeFileSync(join(b,'fixture-marker'),'owned fixture',{flag:'wx',mode:0o600});
 const before=output(canary+'-before'),after=output(canary+'-after');
 writeFileSync(before,JSON.stringify(restrictedReport()),{flag:'wx',mode:0o600});
 writeFileSync(after,JSON.stringify(restrictedReport(1)),{flag:'wx',mode:0o600});
 const c=(args=[],extra={})=>run('compare-reports.ts',[before,after,...args],extra);
 const folder=join(b,'source');mkdirSync(folder,{mode:0o700});
 const filename=canary+'.js';writeFileSync(join(folder,filename),fixtureSource,{flag:'wx',mode:0o600});
 const inv=(args=[],extra={})=>run('recovery-inventory.mjs',['--root',folder,'--file',filename,...args],extra);
 const pq=(args=[],extra={})=>run('pq-inventory.ts',['scan',folder,'--format','json',...args],extra);
 const files=()=>new Set(readdirSync(b));
 const originalComparison=c();
 await test('10-01-compare-create',()=>{
  const target=output('comparison'),res=c(['--output',target]);
  assert.equal(originalComparison.exit,0);assert.equal(res.exit,0);assert.equal(res.stdout.length,0);
  const bytes=readFileSync(target);assert(bytes.equals(originalComparison.stdout));
  assert.equal(JSON.parse(bytes.toString()).mode,'aggregate');noLeak(res);noLeak(originalComparison);
  const retry=c(['--output',target]);assert.equal(retry.exit,2);assert(bytes.equals(readFileSync(target)));
  return{...receipt(res),retry:receipt(retry),completeBytes:bytes.length,stdoutEqualsFile:true,preserved:true};
 });
 await test('10-02-compare-collision',()=>{
  const target=output('collided'),prior=files();
  const res=c(['--output',target],{QS_PHASE1_TEST_COLLISION_ROOT:b});
  assert.equal(res.exit,0);
  const appeared=[...files()].filter(n=>!prior.has(n));
  const sentinels=appeared.filter(n=>n!=='collided.json');
  assert.equal(sentinels.length,1);
  const sentinel=join(b,sentinels[0]);assert.equal(readFileSync(sentinel,'utf8'),'inert injected collision sentinel');
  assert(readFileSync(target).equals(originalComparison.stdout));
  noLeak(res);
  return{...receipt(res),onePreexistingSentinelIntact:true,newOutputComplete:true,ownedTemporaryArtifactsRemaining:0};
 });
 await test('10-03-compare-private-modes',()=>{
  const outcomes=[];
  for(const mask of ['000','022','077']){
   const target=output('mode-'+mask),res=c(['--output',target],{QS_PHASE1_TEST_UMASK:mask});
   assert.equal(res.exit,0);assert.equal(fileMode(target),0o600);assert(readFileSync(target).equals(originalComparison.stdout));
   outcomes.push({umask:mask,mode:fileMode(target),...receipt(res)});
  }
  return outcomes;
 });
 // Import only isolated writer, never migrate-staging.ts and never any staging command.
 const {writeStagingReport}=await import(pathToFileURL(join(root,'src/lib/phase1-staging-report-writer.ts')).href);
 await test('10-04-staging-offline-create',async()=>{
  const target=output('staging'),report=syntheticStagingReport();
  await writeStagingReport(target,report);
  assert.equal(fileMode(target)&0o077,0);
  assert(readFileSync(target).equals(Buffer.from(JSON.stringify(report,null,2)+'\n')));
  const invalid=output('staging-invalid');await assert.rejects(writeStagingReport(invalid,{schemaVersion:'invalid'}));
  assert(!existsSync(invalid));
  return {validatedOffline:true,noProbeNoMigration:true,serializedBytes:readFileSync(target).length,mode:fileMode(target),invalidRefused:true};
 });
 await test('10-05-staging-create-only',async()=>{
  const target=output('staging-existing'),original=Buffer.from('existing inert report');
  writeFileSync(target,original,{flag:'wx',mode:0o400});await assert.rejects(writeStagingReport(target,syntheticStagingReport()));
  assert(readFileSync(target).equals(original));assert.equal(fileMode(target),0o400);
  const fresh=output('staging-race');
  const results=await Promise.allSettled([writeStagingReport(fresh,syntheticStagingReport()),writeStagingReport(fresh,{...syntheticStagingReport(),scope:'second invented report'})]);
  assert.equal(results.filter(x=>x.status==='fulfilled').length,1);const parsed=JSON.parse(readFileSync(fresh,'utf8'));assert(['serialization test only','second invented report'].includes(parsed.scope));
  return{existingPreserved:true,restrictiveModePreserved:true,concurrentWinners:1,concurrentComplete:true,noProbeNoMigration:true};
 });
 await test('10-06-inventory-output-review',()=>{
  const target=output('inventory-local'),res=inv(['--output',target]),stdout=inv();
  assert.equal(res.exit,0);assert.equal(stdout.exit,0);assert.equal(res.stdout.length,0);assert.equal(fileMode(target),0o600);
  const bytes=readFileSync(target);assert(bytes.equals(stdout.stdout));const doc=JSON.parse(bytes);
  assert.equal(doc.scope,'local-source-only');assert.equal(doc.files.length,1);assert(doc.files[0].facts.length>0);
  const retry=inv(['--output',target]);assert.equal(retry.exit,2);assert(bytes.equals(readFileSync(target)));noLeak(retry);
  return{...receipt(res),mode:fileMode(target),facts:doc.files[0].facts.length,retry:receipt(retry),exactReportBytes:true};
 });
 await test('10-07-inventory-restricted',()=>{
  const target=output('inventory-redacted'),res=inv(['--redact','--output',target]),stdout=inv(['--redact']);
  assert.equal(res.exit,0);assert.equal(stdout.exit,0);
  const bytes=readFileSync(target);assert(bytes.equals(stdout.stdout));const doc=JSON.parse(bytes);
  assert.equal(doc.scope,'restricted-source-only');assert(!bytes.toString().includes(canary));assert(!bytes.toString().includes(b));assert.equal(fileMode(target),0o600);noLeak(res);noLeak(stdout);
  return{...receipt(res),restrictedScope:true,redactedCanary:true,stdoutEqualsFile:true,mode:fileMode(target)};
 });
 await test('10-08-other-pq-writer',()=>{
  const target=output('pq'),res=pq(['--output',target]),stdout=pq();
  assert([0,2].includes(res.exit));assert.equal(res.exit,stdout.exit);const bytes=readFileSync(target);
  assert(bytes.equals(res.stdout));assert(bytes.equals(stdout.stdout));assert.equal(fileMode(target),0o600);
  const doc=JSON.parse(bytes);assert(Array.isArray(doc.receipts));
  const retry=pq(['--output',target]);assert.equal(retry.exit,1);assert(bytes.equals(readFileSync(target)));
  const inside=join(folder,'must-not-create.json'),deny=pq(['--output',inside]);assert.equal(deny.exit,1);assert(!existsSync(inside));noLeak(res);noLeak(retry);noLeak(deny);
  return{...receipt(res),coverage:res.exit===2?'partial':'bounded',coverageReceipts:doc.receipts.map(x=>({language:x.language,status:x.status,reasons:x.reasons,observed:x.observed})),mode:fileMode(target),retry:receipt(retry),insideDenied:true,stdoutEqualsFile:true};
 });
 await test('10-09-parent-symlink-policy',()=>{
  const real=join(b,'parent-real'),deep=join(real,'deep');mkdirSync(real);mkdirSync(deep);
  const alias=join(b,'parent-alias');symlinkSync(real,alias,'dir');
  const a=c(['--output',join(alias,'deep','compare.json')]),d=inv(['--output',join(alias,'deep','inventory.json')]),e=pq(['--output',join(alias,'deep','pq.json')]);
  assert.equal(a.exit,2);assert.equal(d.exit,2);assert.equal(e.exit,1);assert.deepEqual(readdirSync(deep),[]);
  for(const p of [a,d,e])noLeak(p);
  return{compare:receipt(a),inventory:receipt(d),pq:receipt(e),noFilesPublished:true,ancestorSymlinkRefused:true};
 });
 await test('10-10-destination-symlink-policy',async()=>{
  const target=output('symlink-target'),bytes=Buffer.from('inert sentinel');writeFileSync(target,bytes,{flag:'wx',mode:0o400});
  const link=output('symlink-output');symlinkSync(target,link,'file');
  const a=c(['--output',link]),d=inv(['--output',link]),e=pq(['--output',link]);
  assert.equal(a.exit,2);assert.equal(d.exit,2);assert.equal(e.exit,1);await assert.rejects(writeStagingReport(link,syntheticStagingReport()));
  assert(lstatSync(link).isSymbolicLink());assert.equal(readlinkSync(link),target);assert(readFileSync(target).equals(bytes));assert.equal(fileMode(target),0o400);
  for(const p of [a,d,e])noLeak(p);
  return{compare:receipt(a),inventory:receipt(d),pq:receipt(e),stagingRefused:true,linkAndOriginalPreserved:true};
 });
 await test('10-11-temp-name-isolation',async()=>{
  // Simultaneously launch independent comparators; both must publish complete
  // distinct outputs with no newly leaked temp names. Never inspect user paths.
  const beforeNames=files();
  const paths=[output('parallel-a'),output('parallel-b')];
  const promises=paths.map((path,i)=>new Promise((res,rej)=>{
   import('node:child_process').then(({spawn})=>{
    const child=spawn(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',loader,'--import',setup,join(root,'scripts','compare-reports.ts'),before,after,'--output',path],{cwd:b,env:{...env,QS_PHASE1_TEST_OBSERVER_ROOT:b,QS_PHASE1_TEST_OBSERVER_ID:i===0?'a':'b'},stdio:['ignore','pipe','pipe']});
    const timer=setTimeout(()=>{child.kill('SIGKILL');rej(Error('timeout'))},60000);
    child.once('error',e=>{clearTimeout(timer);rej(e)});
    child.stdout.resume();child.stderr.resume();
    child.once('close',code=>{clearTimeout(timer);res(code)});
   },rej);
  }));
  const result=await Promise.all(promises);assert.deepEqual(result,[0,0]);
  assert(paths.every(path=>readFileSync(path).equals(originalComparison.stdout)));
  const observations=['a','b'].map(id=>JSON.parse(readFileSync(join(b,'observer-'+id+'.json'),'utf8')));
  assert(observations.every(x=>x.randomNameShape&&x.mode===0o600));
  assert.notEqual(observations[0].temporaryNameHash,observations[1].temporaryNameHash);
  const names=[...files()].filter(n=>!beforeNames.has(n)).sort();assert.deepEqual(names,['observer-a.json','observer-b.json','parallel-a.json','parallel-b.json']);
  return{parallelExits:result,completeBoth:true,newTempArtifacts:0,distinctTemporaryNames:true,observations};
 });
 await test('10-12-redacted-error-diagnostics',async()=>{
  const missing=join(b,canary,'out.json');
  const a=c(['--output',missing]),d=inv(['--output',missing]),e=pq(['--output',missing]);
  assert.equal(a.exit,2);assert.equal(d.exit,2);assert.equal(e.exit,1);
  for(const p of [a,d,e]){assert.equal(p.stdout.length,0);noLeak(p);}
  await assert.rejects(writeStagingReport(missing,syntheticStagingReport()),error=>!String(error).includes(canary)&&!String(error).includes(b));assert(!existsSync(missing));
  const staging=readFileSync(join(root,'scripts/migrate-staging.ts'),'utf8');
  assert(staging.includes('await writeStagingReport(output, report);')&&!staging.includes('Report saved to " + output'));
  assert(/main\(\)\.catch\(\(\) => \{ console.error\("Staging migration refused/.test(staging));
  return{compare:receipt(a),inventory:receipt(d),pq:receipt(e),stagingOfflineErrorSanitized:true,stagingEntryCatchStaticVerified:true,noLeak:true};
 });
 await test('compare-policy-diff-output',()=>{
  const target=output('policy-diff'),res=c(['--policy-diff','--output',target]),stdout=c(['--policy-diff']);
  assert.equal(res.exit,0);assert.equal(stdout.exit,0);const bytes=readFileSync(target);
  assert(bytes.equals(stdout.stdout));assert.equal(res.stdout.length,0);assert.equal(fileMode(target),0o600);noLeak(res);noLeak(stdout);
  return{...receipt(res),bytes:bytes.length,mode:fileMode(target),stdoutEqualsFile:true};
 });
 console.log(JSON.stringify({tests:rows,pass:rows.filter(r=>r.status==='pass').length,fail:rows.filter(r=>r.status==='fail').length,scope:'native Node type strip / actual supplied Ajv & TS; staging helper only'}));
 process.exitCode=rows.some(r=>r.status==='fail')?1:0;
}finally{rmSync(b,{recursive:true,force:true});}

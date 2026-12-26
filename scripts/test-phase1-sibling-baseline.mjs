// Baseline observations only: exact writer extraction into injected model for collision,
// real reusable CLI on disposable inputs, and staging serialization statement only.
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,writeFileSync,statSync,readdirSync,mkdirSync,rmSync,existsSync} from 'node:fs';
import {writeFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {dirname,join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {stripTypeScriptTypes} from 'node:module';
import vm from 'node:vm';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {restrictedReport,syntheticStagingReport,fixtureSource} from './test-phase1-sibling-fixtures.mjs';
const root=resolve(process.argv[2]),runtime=resolve(process.argv[3]);
const loader=fileURLToPath(new URL('./test-phase1-writer-loader.mjs',import.meta.url));
const canary='INERT_PHASE1_PRIVATE_CANARY';
const hash=b=>createHash('sha256').update(b).digest('hex');
const rows=[];
const row=(id,observed)=>rows.push({id,observed});
const env={PATH:process.env.PATH,QS_PHASE1_RUNTIME:runtime,QS_PHASE1_SOURCE_ROOT:root};
const b=mkdtempSync(join(tmpdir(),'phase1-sibling-baseline-'));
const run=(script,args=[])=>{
 const p=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',loader,join(root,'scripts',script),...args],{cwd:b,env,timeout:60000,maxBuffer:16*1024*1024});
 assert(!p.error&&p.status!==null);
 return {exit:p.status,stdout:p.stdout,stderr:p.stderr,stdoutSha256:hash(p.stdout),stderrSha256:hash(p.stderr)};
};
const receipt=p=>({exit:p.exit,stdoutSha256:p.stdoutSha256,stderrSha256:p.stderrSha256});
const mode=f=>statSync(f).mode&0o777;
try{
 assert.equal(process.umask(),0o022,'invoke this isolated baseline under 022');
 const compareSrc=readFileSync(join(root,'scripts/compare-reports.ts'),'utf8');
 const fn=compareSrc.slice(compareSrc.indexOf('async function writeNew('),compareSrc.indexOf('async function main()'));
 assert(fn.includes('await writeFile(')&&fn.includes('finally')&&fn.includes('await unlink(temp)'));
 const modelPath='/synthetic/temporary',sentinel=Buffer.from('inert ownership sentinel'),old=Buffer.from('old output');
 const fs=new Map([[modelPath,sentinel],['/synthetic/out',old]]);
 const calls=[];
 const sandbox={join:()=>modelPath,dirname:()=>'/synthetic',randomUUID:()=> 'collision',
  writeFile:async(p)=>{calls.push('open-exclusive');assert.equal(p,modelPath);throw Object.assign(Error('injected collision'),{code:'EEXIST'})},
  link:async()=>{calls.push('link');throw Error('unexpected link')},
  unlink:async(p)=>{calls.push('unlink');fs.delete(p)},
 };
 const writer=vm.runInNewContext(stripTypeScriptTypes(fn,{mode:'strip'})+'\nwriteNew',sandbox);
 await assert.rejects(writer('/synthetic/out','new'));
 row('compare-collision-model',{injectedOnly:true,actualFunctionSha256:hash(fn),sentinelSurvived:fs.has(modelPath),oldOutputSurvived:fs.get('/synthetic/out')===old,calls});
 const before=join(b,canary+'-before.json'),after=join(b,canary+'-after.json'),out=join(b,'comparison.json');
 writeFileSync(before,JSON.stringify(restrictedReport()));writeFileSync(after,JSON.stringify(restrictedReport(1)));
 const ok=run('compare-reports.ts',[before,after,'--output',out]);
 row('compare-create',{...receipt(ok),written:existsSync(out),mode:existsSync(out)?mode(out):null});
 if(existsSync(out)){
  const bytes=readFileSync(out),again=run('compare-reports.ts',[before,after,'--output',out]);
  row('compare-create-only',{...receipt(again),preserved:bytes.equals(readFileSync(out)),tempCount:readdirSync(b).filter(n=>n.startsWith('.qs-compare-')).length});
 }
 const folder=join(b,'project');mkdirSync(folder,{mode:0o700});
 const filename=canary+'.js';writeFileSync(join(folder,filename),fixtureSource);
 const inventory=join(b,'inventory.json'),inv=run('recovery-inventory.mjs',['--root',folder,'--file',filename,'--redact','--output',inventory]);
 const bytes=existsSync(inventory)?readFileSync(inventory):null;
 row('inventory-output',{...receipt(inv),written:!!bytes,mode:bytes?mode(inventory):null,noCanary:bytes?!bytes.toString().includes(canary):null});
 const pq=join(b,'pq.json'),pqRun=run('pq-inventory.ts',['scan',folder,'--format','json','--output',pq]);
 row('pq-output',{...receipt(pqRun),written:existsSync(pq),mode:existsSync(pq)?mode(pq):null});
 const stagingSrc=readFileSync(join(root,'scripts/migrate-staging.ts'),'utf8');
 const selected=stagingSrc.split(/\r?\n/).filter(s=>/assertContract\("staging", report\)|await writeFile\(output, JSON.stringify\(report/.test(s));
 assert.equal(selected.length,2);
 // Only these two offline statements execute. Staging main is never imported.
 const {assertContract}=await import(pathToFileURL(join(root,'src/lib/report-contracts.ts')).href);
 const offline=vm.runInNewContext('(async(output,report)=>{'+selected.join('\n')+'})',{assertContract,writeFile});
 const staging=join(b,'staging.json'),s=syntheticStagingReport();
 await offline(staging,s);const original=readFileSync(staging);
 await assert.rejects(offline(staging,{...s,scope:'other'}));
 row('staging-offline',{exactStatementsSha256:hash(selected.join('\n')),equal:original.equals(Buffer.from(JSON.stringify(s,null,2)+'\n')),mode:mode(staging),createOnly:original.equals(readFileSync(staging)),noProbeOrMigration:true});
 row('error-source-static',{stagingOuterRawError:/catch\(error => \{ console.error\(error instanceof Error \? error.message/.test(stagingSrc),stagingSuccessLogsPath:stagingSrc.includes('Report saved to " + output')});
 console.log(JSON.stringify({phase:'baseline',rows}));
}finally{rmSync(b,{recursive:true,force:true});}

// Repeated fresh-process, finite paired native workload measurement.
// The direct web route has a historical NextResponse shim; the CLI uses the
// existing native TS-strip test resolver with actual supplied parser/schema kit.
import {spawn} from 'node:child_process';
import {mkdirSync,mkdtempSync,writeFileSync,readFileSync,rmSync,statSync,existsSync} from 'node:fs';
import {tmpdir,loadavg,availableParallelism,platform} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {restrictedReport} from './test-phase1-sibling-fixtures.mjs';
const base=resolve(process.argv[2]),candidate=resolve(process.argv[3]),runtime=resolve(process.argv[4]),out=resolve(process.argv[5]);
const samples=Number(process.argv[6]??3),only=process.argv[7]??'all';
assert(Number.isInteger(samples)&&samples>=2&&samples<=5);
const workloadKinds=['body','parallel','project','report'];
assert(only==='all'||workloadKinds.includes(only));
const here=fileURLToPath(new URL('./',import.meta.url)),writerLoader=join(here,'test-phase1-writer-loader.mjs'),uploadLoader=join(here,'test-phase1-upload-register.mjs'),probe=join(here,'phase1-measure-exit.mjs');
const b=mkdtempSync(join(tmpdir(),'phase1-paired-measure-'));
const hash=x=>createHash('sha256').update(x).digest('hex');
const measure=[];
const commonEnv={PATH:process.env.PATH};
const maxBytes=16*1024*1024;
function child(command,args,env){
 const start=performance.now(),loadBefore=loadavg();
 return new Promise((resolve,reject)=>{
  let finished=false,exceeded=false;
  const proc=spawn(command,args,{cwd:b,env,stdio:['ignore','pipe','pipe','pipe'],shell:false,windowsHide:true});
  const streams=[[],[],[]];const sizes=[0,0,0];const timer=setTimeout(()=>proc.kill('SIGKILL'),120000);
  [proc.stdout,proc.stderr,proc.stdio[3]].forEach((s,i)=>s.on('data',x=>{sizes[i]+=x.length;if(sizes[i]>maxBytes){exceeded=true;proc.kill('SIGKILL');return;}streams[i].push(x);}));
  proc.once('error',e=>{if(finished)return;finished=true;clearTimeout(timer);reject(e)});
  proc.once('close',(exit,signal)=>{
   if(finished)return;finished=true;clearTimeout(timer);
   if(exceeded||signal||exit===null)return reject(Error('bounded child refused'));
   const [stdout,stderr,probe]=streams.map(a=>Buffer.concat(a));let peak=null;
   try{peak=JSON.parse(probe.toString());}catch{}
   resolve({exit,wallMs:performance.now()-start,loadBefore,stdout,stderr,stdoutSha256:hash(stdout),stderrSha256:hash(stderr),peak});
  });
 });
}
try{
 const project=join(b,'project');mkdirSync(project,{mode:0o700});
 for(let i=0;i<10;i++)writeFileSync(join(project,'input-'+i+'.js'),"import {createHash} from 'node:crypto';\ncreateHash('sha256');\n",{flag:'wx',mode:0o600});
 const reportA=join(b,'before.json'),reportB=join(b,'after.json');
 writeFileSync(reportA,JSON.stringify(restrictedReport()),{flag:'wx',mode:0o600});writeFileSync(reportB,JSON.stringify(restrictedReport(1)),{flag:'wx',mode:0o600});
 async function run(phase,root,kind,index){
  const env={...commonEnv,QS_PHASE1_RUNTIME:runtime,QS_PHASE1_SOURCE_ROOT:root,PHASE1_TYPESCRIPT:join(runtime,'node_modules/typescript/lib/typescript.js'),PHASE1_SOURCE_ROOT:root};
  let args,artifact;
  const common=['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--disable-warning=ExperimentalWarning','--import',probe];
  if(kind==='body'||kind==='parallel')args=[...common,'--import',uploadLoader,join(here,'phase1-measure-route.mjs'),root,kind];
  else if(kind==='project')args=[...common,'--import',writerLoader,join(root,'scripts/cli.ts'),project,'--format','json'];
  else{
   artifact=join(b,'report-'+phase+'-'+index+'.json');
   args=[...common,'--import',writerLoader,join(root,'scripts/compare-reports.ts'),reportA,reportB,'--output',artifact];
  }
  const r=await child(process.execPath,args,env);
  assert(r.peak&&r.peak.node===process.version&&Number.isInteger(r.peak.maxRSSKiB)&&r.peak.maxRSSKiB>0);
  let observed;
  if(kind==='body'||kind==='parallel'){
   assert.equal(r.exit,0);observed=JSON.parse(r.stdout.toString());
   assert.equal(observed.afterStatus,200);assert.equal(observed.activeAfter,0);
   assert.equal(observed.all.length,kind==='parallel'?6:1);
   if(phase==='baseline')assert(observed.all.every(x=>x.status===400&&x.sent===observed.payloadBytes+observed.framingBytes&&!x.cancelled)&&observed.parseCallsOversize===observed.count);
   else{
    assert(observed.all.every(x=>[413,503].includes(x.status)&&x.cancelled));
    const overflow=observed.all.filter(x=>x.status===413),busy=observed.all.filter(x=>x.status===503);
    assert.equal(overflow.length,kind==='parallel'?2:1);
    assert.equal(busy.length,kind==='parallel'?4:0);
    const limit=4*1024*1024+256*1024+64*1024;
    assert(overflow.every(x=>x.sent>limit&&x.sent<=limit+observed.chunkBytes));
    assert(busy.every(x=>x.sent===0));
    assert.equal(observed.parseCallsOversize,0);
   }
  }else if(kind==='project'){
   assert.equal(r.exit,0);const doc=JSON.parse(r.stdout);assert(doc.summary.totalFilesScanned===10);
   observed={files:doc.summary.totalFilesScanned,findings:doc.summary.totalFindings,incomplete:doc.summary.incomplete,reportBytes:r.stdout.length};
  }else{
   assert.equal(r.exit,0);assert.equal(r.stdout.length,0);assert(existsSync(artifact));const bytes=readFileSync(artifact),doc=JSON.parse(bytes);
   observed={outputBytes:bytes.length,outputSha256:hash(bytes),mode:statSync(artifact).mode&0o777,comparisonMode:doc.mode,observationDelta:doc.observationDelta};
  }
  measure.push({kind,phase,index,exit:r.exit,wallMs:r.wallMs,stdoutSha256:r.stdoutSha256,stderrSha256:r.stderrSha256,peak:r.peak,loadBefore:r.loadBefore,observed});
 }
 // Interleave A/B then B/A; no concurrent measurement children.
 for(const kind of workloadKinds.filter(k=>only==='all'||k===only))
  for(let i=0;i<samples;i++)
   for(const phase of i%2===0?['baseline','candidate']:['candidate','baseline'])await run(phase,phase==='baseline'?base:candidate,kind,i);
 const median=x=>{const y=x.slice().sort((a,b)=>a-b),n=y.length;return n%2?y[n>>1]:(y[n/2-1]+y[n/2])/2};
 const stats=x=>({median:median(x),min:Math.min(...x),max:Math.max(...x)});
 const summaries=[];
 for(const kind of workloadKinds.filter(k=>only==='all'||k===only)){
  const a=measure.filter(r=>r.kind===kind&&r.phase==='baseline'),z=measure.filter(r=>r.kind===kind&&r.phase==='candidate');
  const exact=kind==='report'?new Set(a.concat(z).map(r=>r.observed.outputSha256)).size===1:kind==='project'?new Set(a.concat(z).map(r=>JSON.stringify([r.observed.files,r.observed.findings,r.observed.incomplete]))).size===1:true;
  assert(exact);
  summaries.push({id:kind,status:'pass',samplesPerPhase:samples,baseline:{wallMs:stats(a.map(r=>r.wallMs)),rssKiB:stats(a.map(r=>r.peak.maxRSSKiB))},
   candidate:{wallMs:stats(z.map(r=>r.wallMs)),rssKiB:stats(z.map(r=>r.peak.maxRSSKiB))},
   outputSemanticControl:exact});
 }
 const report={method:'process.resourceUsage().maxRSS KiB high-water; parent wall time incl startup/parse/serialization; AB alternating BA; no cache acceptance',runtime:process.version,platform:platform(),availableParallelism:availableParallelism(),samplesPerPhase:samples,fixture:{bodyPayloadBytes:6*1024*1024,chunkBytes:64*1024,parallelRequests:6,smallProjectFiles:10,smallProjectFileBytes:Buffer.byteLength("import {createHash} from 'node:crypto';\ncreateHash('sha256');\n"),compareInputBytes:statSync(reportA).size+statSync(reportB).size},
  limitations:['direct route, not installed Next stack or ingress buffering','baseline NextResponse shim; scanner not substituted','native Node type-strip + actual supplied parser/validator, not installed tsx','peak includes runtime and imports; process-level measure, not exact heap bound','loadavg was recorded but no machine-exclusive reservation; timing noisy','oversized invalid-key stream tests parsing/rejection, not valid extreme scanner output','candidate different refusal code is intended security change, no equal-work performance claim'],summaries,measure};
 writeFileSync(out,JSON.stringify(report)+'\n',{flag:'wx',mode:0o600});console.log(JSON.stringify({samples:measure.length,summaries,reportSha256:hash(readFileSync(out))}));
}finally{rmSync(b,{recursive:true,force:true});}

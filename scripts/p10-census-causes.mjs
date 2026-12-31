// Re-execute only previously incomplete field commands for *reason* evidence.
// Actual original static CLI invocations; no scanned source execution. Never
// export raw report paths, source spans, values, caller or private identity.
import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';import {spawnSync} from 'node:child_process';
const [root,manifest,shards,runs,out,only]=process.argv.slice(2);if(!out)throw Error('usage: scanner manifest shard-root merged-runs output group');
const R=path.resolve(root),M=JSON.parse(fs.readFileSync(manifest,'utf8')),rows=JSON.parse(fs.readFileSync(runs,'utf8'));
const sha=b=>createHash('sha256').update(b).digest('hex'),by=new Map(M.map(x=>[x.id,x]));
const safeTag=x=>typeof x==='string'&&/^[a-z][a-z0-9-]{0,95}$/.test(x)?x:'opaque-'+sha(String(x)).slice(0,20);
const counter=x=>Object.fromEntries(Object.entries(x??{}).filter(([k,v])=>typeof v==='number'&&Number.isFinite(v)&&v>=0).map(([k,v])=>[safeTag(k),v]));
const count=x=>Array.isArray(x)?x.length:typeof x==='number'?x:null;
const flag=x=>typeof x==='boolean'?x:null;
const Aes=new Set(['aes-conflicting-contexts','aes-unsupported-constructor-arguments','aes-receiver-escape-or-mutation','aes-unsupported-method-arguments','aes-unsupported-context-method','web-crypto-aes-limit','web-crypto-aes-unsupported']);
function extract(eList,kind,mode,report){
 if(kind!=='ordinary'){
  const files=[];
  for(const e of eList){
   const id='cfgfile-'+sha(JSON.stringify([e.relativePath,e.sha256])).slice(0,40);
   const f=(report.files??[]).find(x=>kind==='configuration'?x.id===id:x.path===e.relativePath);
   if(!f||(kind==='configuration'?f.sourceSha256:f.sha256)!==e.sha256){files.push({fileId:e.id,reason:'report-file-identity-unavailable',facts:null});continue;}
   files.push({fileId:e.id,status:safeTag(f.status),reasons:(f.reasons??[]).map(safeTag),facts:count(f.facts)});
  }
  const actualReasons=[...new Set(files.flatMap(f=>f.reasons??[f.reason]))].sort();
  const bounded=kind==='optional'?'project-cross-file-authority-bounded':'project-bounded';
  const first=actualReasons.find(x=>['native-typescript-parser-unavailable-or-failed','parser-or-analysis-limit','source-worker-contract-rejected','unsupported-language','syntax-error'].includes(x))??actualReasons.find(x=>x==='privileged-binding-unverified')??actualReasons.find(x=>x!==bounded&&x!=='declaration-only'&&x!=='declaration-only-no-execution')??actualReasons.find(x=>x===bounded)??'incomplete-reason-withheld';
  return {files,firstDecisiveReportedReason:first,allReportedReasons:actualReasons,deliberateProjectBound:mode==='project'&&actualReasons.includes(bounded),sourceScope:report.scope,sourceAuthority:report.authenticatedAuthority??null};
 }
 const syn=report.syntaxAnalysis?.files??[],files=[],scope=[];
 for(const [i,f] of syn.entries()){
  const e=eList.find(x=>x.relativePath===f.path||mode==='isolated'&&path.posix.basename(x.relativePath)===f.path);
  const flow=f.flow??{},p=flow.project??{};
  const skipped=counter(flow.skippedCalls),projectSkipped=counter(p.aggregate?.skippedCalls);
  const reasons=[];
  if(f.status!=='parsed')reasons.push('syntax-'+safeTag(f.status));
  if(flow.limitReached)reasons.push('flow-limit-reached');
  if(p.incomplete)reasons.push('graph-context-incomplete');
  if([...Aes].some(k=>(skipped[k]??0)>0||(projectSkipped[k]??0)>0))reasons.push('js-aes-incomplete');
  const isu=Array.isArray(p.issues)?p.issues.map(x=>safeTag(x.reason??'issue')):[];
  files.push({fileId:e?.id??null,opaqueReportOrdinal:e?null:i+1,status:safeTag(f.status),limitReached:flag(flow.limitReached),projectIncomplete:flag(p.incomplete),projectIssueCount:count(p.issues),projectIssueReasons:isu,projectModules:count(p.modules),skippedCalls:skipped,projectSkippedCalls:projectSkipped,reportedReasons:reasons});
  scope.push(...reasons);
 }
 const errors=count(report.coverage?.errors),skips=count(report.coverage?.skipped),long=count(report.coverage?.longLines);
 if(errors>0)scope.push('coverage-errors');if(long>0)scope.push('omitted-long-lines');
 if(report.summary?.totalFilesScanned===0)scope.push('no-input-admitted');
 const unique=[...new Set(scope)].sort();
 const first=['coverage-errors','no-input-admitted','omitted-long-lines',...unique.filter(x=>x.startsWith('syntax-')),'flow-limit-reached','js-aes-incomplete','graph-context-incomplete'].find(k=>unique.includes(k))??'incomplete-reason-withheld';
 return {files,firstDecisiveReportedReason:first,allReportedReasons:unique,summaryIncomplete:flag(report.summary?.incomplete),filesScanned:report.summary?.totalFilesScanned??null,errors,skipped:skips,longLines:long,privacyLimit:'withheld path/flow fields not inferred or reidentified; report ordinal if exact mapping unavailable'};
}
fs.mkdirSync(path.resolve(out),{mode:0o700});
let completed=0,failed=0;
for(const r of rows){
 if(r.exit===0&&r.accepted)continue;const eList=r.files.map(x=>by.get(x));
 if(eList.some(x=>!x)||new Set(eList.map(x=>x.group)).size!==1)throw Error('invalid run mapping');
 const group=eList[0].group;if(only&&group!==only)continue;
 const stage=path.resolve(shards,group,(r.mode==='project'?'stage-'+group:'isolated-'+eList[0].id));
 for(const e of eList){const raw=fs.readFileSync(path.resolve(stage,e.relativePath));if(sha(raw)!==e.sha256)throw Error('stage/source mismatch');}
 const args=r.kind==='ordinary'?['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',stage,'--format','json']:['scripts/recovery-inventory.mjs','--root',stage,'--mode',r.mode,...eList.flatMap(e=>['--file',e.relativePath]),...(r.kind==='configuration'?['--config-proof']:[])];
 const p=spawnSync(process.execPath,args,{cwd:R,env:{...process.env,QS_PHASE1_RUNTIME:R,QS_PHASE1_SOURCE_ROOT:R},encoding:'utf8',timeout:90000,maxBuffer:24*1024*1024});
 let report=null;try{report=JSON.parse(p.stdout||'');}catch{}
 const accepted=[0,2].includes(p.status)&&!p.stderr&&!!report;
 const result={id:r.id,kind:r.kind,mode:r.mode,inputFiles:r.files,originalExit:r.exit,diagnosticExit:p.status,accepted,exitEquivalent:p.status===r.exit,error:p.error?.code??null,stdoutSha256:sha(p.stdout||''),stderrSha256:sha(p.stderr||''),...(report?extract(eList,r.kind,r.mode,report):{firstDecisiveReportedReason:'unaccepted-command'})};
 fs.writeFileSync(path.join(out,r.id+'.json'),JSON.stringify(result),{flag:'wx',mode:0o600});
 if(accepted&&result.exitEquivalent)completed++;else failed++;
}
console.log(JSON.stringify({diagnosticRuns:completed+failed,exitEquivalent:completed,failed}));
if(failed)process.exitCode=1;

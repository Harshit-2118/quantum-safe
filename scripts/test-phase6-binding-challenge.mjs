// Phase6 synthetic first-look binding matrix. Targets are inert strings.
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
import {scanText} from '../src/lib/scanner.ts';
import {scanRecoveryJavaScript} from '../src/lib/recovery-javascript.mjs';
const args=process.argv.slice(2), options={};
for(let i=0;i<args.length;i+=2){assert(['--out','--only'].includes(args[i])&&args[i+1]);options[args[i]]=args[i+1]}
const fixtureBytes=readFileSync(new URL('../tests/xxl/phase6-binding-challenge.json',import.meta.url));
const fixtureSha256=createHash('sha256').update(fixtureBytes).digest('hex');
const {seed,cases}=JSON.parse(fixtureBytes);
const selected=options['--only']?new Set(options['--only'].split(',')):null;
const sha=s=>createHash('sha256').update(s).digest('hex');
const results=[];
for(const c of cases){
 if(selected&&!selected.has(c.id))continue;
 for(const [path,src] of Object.entries(c.files))assert.equal(sha(src),c.hashes[path]);
 const src=c.files[c.path], expected=c.expected;
 assert.equal(src.slice(expected.start,expected.end).endsWith('("sha512")'),true);
 const inFiles=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 let row={id:c.id,subject:c.subject,positive:c.positive,fixtureSha256,seed,expected,mode:'adapter',primary:'ordinary',sourceHashes:c.hashes};
 try{
 const r=annotateJavaScriptProject(inFiles);
 const f=r.files.find(x=>x.path===c.path);
 const anchored=(f.boundSourceSites||[]).filter(a=>a.line===expected.line&&a.column===expected.column).map(a=>{
   const x=f.findings[a.ordinal-1];return {family:x.rule.name,origin:x.dataFlow?.resolvedCallee,operation:x.dataFlow?.operation??(x.dataFlow?.resolvedCallee==='node:crypto.createHash'?'digest':null),line:a.line,column:a.column};
 });
 const exact=anchored.filter(x=>x.family===expected.family&&x.origin===expected.origin&&x.operation===expected.operation);
 const unsupported= ['03-07','03-08','03-21','03-22'].includes(c.id);
 const actual=f.status==='parsed'&&!f.flowSummary?.limitReached&&(!r.issues.some(x=>x.reason==='project-analysis-error'));
 row.ordinary={status:f.status,issues:r.issues.map(x=>x.reason),limit:!!f.flowSummary?.limitReached,anchored,exact:exact.length,
  outcome:unsupported?'partial':!actual?'partial':c.positive?(exact.length===1?'pass':'partial'):(anchored.length===0?'pass':'fail'),
  geometry:'public bound anchor only; source expectation includes end offset but ordinary binder does not expose it'};
 if(Object.keys(c.files).length===1){
 const language=c.path.endsWith('.js')?'javascript':c.path.endsWith('.tsx')?'tsx':'typescript';
 const opt=scanRecoveryJavaScript(src,language);
 const facts=opt.facts.filter(x=>x.start===expected.start).map(x=>({family:x.family,operation:x.operation,origin:x.provider,start:x.start,end:x.end,anchorStart:x.anchorStart,anchorEnd:x.anchorEnd,evidenceTier:x.evidenceTier}));
 const matched=facts.filter(x=>x.family===expected.family&&x.operation===expected.operation&&x.origin==='node:crypto'&&x.end===expected.end);
 row.optional={status:opt.status,reasons:opt.reasons,facts,exact:matched.length,outcome:opt.status!=='parsed'?'partial':c.positive?(matched.length===1?'pass':'partial'):(facts.length===0?'pass':'fail')};
 }else row.optional={status:'not-run',reason:'isolated optional source-only worker does not establish this multi-file obligation'};
 }catch(e){row.ordinary={outcome:'partial',status:'runner-exception',reason:String(e?.message??e).slice(0,180)};}
 results.push(row);
}
assert.equal(results.length, selected?.size??cases.length);
const summary={fixtureSha256,mode:'supplied parser kit / native Node TS adapter; ordinary and optional lanes separate',runtime:process.version,count:results.length,ordinary:{},optional:{}};
for(const row of results)for(const lane of ['ordinary','optional']){let k=row[lane]?.outcome??'not-run';summary[lane][k]=(summary[lane][k]||0)+1}
if(options['--out'])writeFileSync(options['--out'],results.map(x=>JSON.stringify(x)).join('\n')+'\n');
console.log(JSON.stringify(summary));
process.exitCode=results.every(r=>r.ordinary.outcome==='pass')?0:2;

// Independent source-only fixture challenge. None of the input programs is executed.
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootPath,fixtureFile,outPath,...filters]=process.argv.slice(2);
if(!rootPath||!fixtureFile||!outPath)throw Error('usage root fixture out [case ids]');
const root=resolve(rootPath),imp=path=>import(pathToFileURL(resolve(root,'src/lib',path)).href);
const {scanText}=await imp('scanner.ts'),
 {annotateJavaScriptProject}=await imp('javascript-project.ts'),
 {annotateScalableJavaScriptProject}=await imp('javascript-scale-project.ts'),
 {scanRecoveryJavaScript}=await imp('recovery-javascript.mjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const fixture=readFileSync(fixtureFile);
const bundle=JSON.parse(fixture);
const ids=new Set(filters), cases=bundle.cases.filter(c=>!ids.size||ids.has(c.id));
if(ids.size!==0&&ids.size!==cases.length)throw Error('unknown cases');
const rows=[];
for(const c of cases){
 const row={id:c.id,group:c.group,lang:c.lang,lane:c.lane,kind:c.kind,fixtureSha256:sha(fixture),
  caseSha256:sha(JSON.stringify(c)),mode:'supplied parser kit / native Node scanner adapter',site:c.site,wanted:c.wanted};
 try {
   for(const [p,s] of Object.entries(c.files))if(sha(s)!==c.hashes[p])throw Error('fixture hash mismatch');
   if(c.lane==='source'){
     const text=c.files[c.target], r=scanRecoveryJavaScript(text,c.lang==='ts'?'typescript':'javascript');
     const facts=r.facts.map(f=>({provider:f.provider,operation:f.operation,family:f.family,role:f.role,evidenceTier:f.evidenceTier,uncertainty:f.uncertainty,start:f.start,end:f.end,anchorStart:f.anchorStart,anchorEnd:f.anchorEnd}));
     // Overlap ensures wrong span cannot hide unsafe target attribution.
     const target=facts.filter(f=>f.start<c.site.end&&f.end>c.site.start);
     const exact=target.filter(f=>c.wanted&&Object.entries(c.wanted).every(([k,v])=>f[k]===v)
        &&f.start===c.site.start&&f.end===c.site.end&&f.anchorStart===c.site.anchorStart&&f.anchorEnd===c.site.anchorEnd
        &&f.uncertainty==='provider-runtime-unverified');
     row.actual={status:r.status,reasons:r.reasons,target,exact:exact.length,siblingFacts:facts.length-target.length};
     if(r.status==='rejected'||r.reasons.includes('syntax-error')||r.reasons.includes('parser-or-analysis-limit')||r.reasons.includes('node-cap'))row.state='partial';
     else if(c.wanted)row.state=(exact.length===1&&target.length===1)?(r.status==='parsed'||c.kind==='uncertainty'?'pass':'partial'):'fail';
     else if(target.length)row.state='fail';
     else if(c.kind==='negative'&&r.status!=='parsed')row.state='partial';
     else row.state='pass';
   }else{
     const inputs=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
     const result=c.lane==='scale'?annotateScalableJavaScriptProject(inputs,false):annotateJavaScriptProject(inputs);
     const f=result.files.find(x=>x.path===c.target);
     const findings=(f?.findings??[]).flatMap((x,index)=>{
        const a=f.boundSourceSites?.find(a=>a.ordinal===index+1);
        if(!x.dataFlow?.resolvedCallee)return [];
        return [{family:x.rule.name,origin:x.dataFlow.resolvedCallee,operation:x.dataFlow.operation??(x.dataFlow.resolvedCallee==='node:crypto.createHash'?'digest':null),line:a?.line??null,column:a?.column??null}];
     });
     const target=findings.filter(x=>x.line===c.site.line||x.line===null);
     const exact=target.filter(x=>c.wanted&&Object.entries(c.wanted).every(([k,v])=>x[k]===v)&&x.line===c.site.line&&x.column===c.site.column);
     const status=f?.status??'missing';
     const incomplete=!!(f?.flowSummary?.project?.incomplete||result.scope?.incomplete||result.coverage?.incomplete);
     const limitReached=!!f?.flowSummary?.limitReached;
     row.actual={status,incomplete,limitReached,target,exact:exact.length,siblingFacts:findings.length-target.length,analysisPresent:!!f?.flowSummary,issues:result.issues?.map(x=>x.reason)??[],graphAnalyzed:result.scope?.graphAnalyzed??result.coverage?.graphAnalyzed??null};
     if(!f||!f.flowSummary||status==='project-error'||limitReached||status!=='parsed')row.state='partial';
     else if(c.wanted)row.state=(exact.length===1&&target.length===1&&!incomplete)?'pass':'fail';
     else if(target.length)row.state='fail';
     else if(c.kind==='negative'&&incomplete)row.state='partial';
     else row.state='pass'; // parsed abstention includes missing provider or unresolved branch
   }
 }catch(e){row.actual={error:e?.name??'Error'};row.state='partial'}
 rows.push(row);
}
// A negative must have an observed functioning matched positive for its exact subject and language.
for(const r of rows){
 if(r.kind==='negative'&&r.state==='pass'&&!ids.size&&!rows.some(x=>x.group===r.group&&x.lang===r.lang&&x.kind==='positive'&&x.state==='pass')){
   r.state='partial';r.reason='no functioning exact positive twin';
 }
}
writeFileSync(outPath,rows.map(x=>JSON.stringify(x)).join('\n')+'\n');
const aggregate={runtime:process.version,fixtureSha256:sha(fixture),cases:rows.length,counts:{},byLane:{},byLanguage:{},byKind:{}};
for(const r of rows){
 aggregate.counts[r.state]=(aggregate.counts[r.state]??0)+1;
 for(const [key,field] of [['lane','byLane'],['lang','byLanguage'],['kind','byKind']]){
   const k=r[key]+'/'+r.state;aggregate[field][k]=(aggregate[field][k]??0)+1;
 }
}
console.log(JSON.stringify(aggregate));
process.exitCode=rows.every(r=>r.state==='pass')?0:2;

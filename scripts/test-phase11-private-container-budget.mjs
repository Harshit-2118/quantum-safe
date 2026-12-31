// Saturated inert source regression: rejected private candidates must never
// consume the preexisting closed-container admission cache. No fixture run.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const rows=[];
for(const [id,n] of [['under-old-cap',24],['saturated-old-cap',132]]){
 const lines=["import {createHash as h} from 'node:crypto';",
  "function fallback(){return {method(){return this}}}",
  "const recognized={run:h};",
  "/*old*/recognized.run('sha512');",
  "/*sentinel*/h('sha256');"];
 for(let i=0;i<n;i++)lines.push(`const options${i}={run:h,unused:fallback}; foreign(options${i}); const chosen${i}=options${i}.run; /*rejected*/chosen${i}('sha512');`);
 const source=lines.join('\n'),path='budget.js';
 const digest=createHash('sha256').update(JSON.stringify({path,source})).digest('hex');
 for(const mode of ['isolated','project']){
  const input={path,source,findings:scanText(source,path)};
  const r=mode==='isolated'?annotateSource(source,path,input.findings):annotateJavaScriptProject([input]);
  const f=mode==='isolated'?r:r.files[0];
  const sites=(f.boundSourceSites||[]).map(a=>({at:a,f:f.findings[a.ordinal-1]})).filter(x=>x.f.dataFlow?.resolvedCallee==='node:crypto.createHash');
  const old=sites.filter(x=>x.at.line===4&&x.at.column===8&&x.f.rule.name==='SHA-512').length;
  const witness=sites.filter(x=>x.at.line===5&&x.at.column===13&&x.f.rule.name==='SHA-256').length;
  const rejected=sites.filter(x=>x.at.line>5).length;
  const obs={old,witness,rejected,status:f.status,limit:!!f.flowSummary?.limitReached,skips:f.flowSummary?.skippedCalls};
  rows.push({id:id+'-'+mode,state:old===1&&witness===1&&rejected===0&&!obs.limit&&f.status==='parsed'?'pass':'fail',fixtureSha256:digest,expected:{old:1,witness:1,rejected:0,limit:false},observed:obs});
 }
}
const pass=rows.filter(r=>r.state==='pass').length;console.log(JSON.stringify({suite:'phase11-private-container-budget',count:rows.length,pass,fail:rows.length-pass,rows}));process.exitCode=pass===rows.length?0:1;

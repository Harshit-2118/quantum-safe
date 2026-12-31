// Same existing 128-table capacity applies across the old and new proof
// lanes. Inert source only; earlier supported tables keep priority.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const rows=[];
const specimens=[['old-below',127,0],['old-exact',128,0],['old-above',129,0],['mixed-room',120,4],['mixed-edge',124,6],['mixed-no-room',128,3],['direct-fresh-edge',124,6,'fresh'],['direct-factory-no-room',128,3,'factory'],['mixed-table-direct-edge',124,6,'combined']];
for(const [id,oldCount,newCount,kind='table'] of specimens){
 const lines=["import {createHash as h} from 'node:crypto';","function fallback(){return {method(){return this}}}","/*witness*/h('sha256');"];
 for(let i=0;i<oldCount;i++)lines.push(`const b${i}={run:h};/*old*/b${i}.run('sha512');`);
 for(let i=0;i<newCount;i++){
  const shape=kind==='combined'?['table','fresh','factory'][i%3]:kind;
  if(shape==='factory')lines.push(`function maker${i}(){return {run:h,alternate:fallback};} function wrap${i}(){const {run:chosen}=maker${i}();return /*new*/chosen('sha512');} wrap${i}();`);
  else if(shape==='fresh')lines.push(`function wrap${i}(){const {run:chosen}={run:h,alternate:fallback};return /*new*/chosen('sha512');} wrap${i}();`);
  else lines.push(`function wrap${i}(){const p={run:h,alternate:fallback};const chosen=p.run;return /*new*/chosen('sha512');} wrap${i}();`);
 }
 const source=lines.join('\n'),path='budget.js',digest=createHash('sha256').update(JSON.stringify({path,source})).digest('hex');
 const expected={old:Math.min(oldCount,128),new:Math.min(newCount,Math.max(0,128-oldCount)),sentinel:1};
 for(const mode of ['isolated','project']){
  const input={path,source,findings:scanText(source,path)},r=mode==='isolated'?annotateSource(source,path,input.findings):annotateJavaScriptProject([input]);
  const f=mode==='isolated'?r:r.files[0];
  const sites=(f.boundSourceSites||[]).map(a=>({at:a,f:f.findings[a.ordinal-1]})).filter(x=>x.f.dataFlow?.resolvedCallee==='node:crypto.createHash');
  const count=(marker,family)=>sites.filter(x=>lines[x.at.line-1]?.slice(0,x.at.column-1).endsWith(marker)&&x.f.rule.name===family).length;
  const obs={old:count('/*old*/','SHA-512'),new:count('/*new*/','SHA-512'),sentinel:count('/*witness*/','SHA-256'),bound:sites.length,status:f.status,limit:!!f.flowSummary?.limitReached};
  rows.push({id:id+'-'+mode,state:obs.old===expected.old&&obs.new===expected.new&&obs.sentinel===1&&obs.bound===obs.old+obs.new+1&&!obs.limit?'pass':'fail',fixtureSha256:digest,expected,observed:obs});
 }
}
const pass=rows.filter(x=>x.state==='pass').length;console.log(JSON.stringify({suite:'phase11-private-cap-reservation',count:rows.length,pass,fail:rows.length-pass,rows}));process.exitCode=pass===rows.length?0:1;

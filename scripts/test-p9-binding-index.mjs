/* Native flow budget parity: closed independent literal containers, no target execution. */
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
const root=resolve(process.env.QS_PHASE1_SOURCE_ROOT||'.');
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const rows=[];
const cases=[];
for(const lang of ['js','ts']){
 const prefix="import {createHash as h} from 'node:crypto';\n";
 const load=Array.from({length:380},(_,i)=>'const pad'+i+'='+i+';').join('\n')+'\n';
 const boxes=Array.from({length:70},(_,i)=>'const box'+i+"={op:h};\nbox"+i+".op('sha256');").join('\n')+'\n';
 const lines=Array.from({length:70},(_,i)=>384+i*2);
 cases.push({id:'closed-registry-fanout-'+lang,files:{['entry.'+lang]:prefix+load+boxes},want:70});
 cases.push({id:'unrelated-node-budget-'+lang,files:{['entry.'+lang]:prefix+boxes,['noise.'+lang]:load},want:70});
 const mutated=boxes.replace("box35.op('sha256');","box35.op=foreign;box35.op('sha256');");
 cases.push({id:'single-registry-mutation-'+lang,files:{['entry.'+lang]:prefix+load+mutated},want:69});
}
const only=process.argv[2]?new Set(process.argv[2].split(',')):null;
for(const c of cases){
 if(only&&!only.has(c.id))continue;
 const result=annotateJavaScriptProject(Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
 const hits=result.files.flatMap(f=>f.findings.flatMap((x,i)=>x.dataFlow?.resolvedCallee==='node:crypto.createHash'?[
  {family:x.rule.name,anchor:f.boundSourceSites?.find(a=>a.ordinal===i+1),conditional:x.dataFlow.conditional}]:[]));
 const limit=result.files.some(f=>f.flowSummary?.limitReached),unique=new Set(hits.map(h=>h.anchor?.line));
 const ok=hits.length===c.want&&unique.size===c.want&&hits.every(h=>h.anchor?.line&&h.family==='SHA-256'&&h.conditional===false)&&!limit&&!result.issues.length;
 rows.push({id:c.id,state:ok?'pass':'fail',native:hits.length,expected:c.want,unique:unique.size,limit,issues:result.issues.map(x=>x.reason),fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex')});
}
if(only&&rows.length!==only.size)throw Error('unknown case');
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.every(r=>r.state==='pass')?0:1;

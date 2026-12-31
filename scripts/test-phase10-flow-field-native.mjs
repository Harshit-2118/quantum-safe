// Source-only native parity on the approved immutable field input manifest.
// No source is imported or executed. Private offsets, paths and raw text are
// used solely to calculate deterministic observation digests, never exported.
import {readFileSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const [rootArg,manifestArg,pinnedArg]=process.argv.slice(2);
const root=resolve(rootArg),inputRoot=resolve(pinnedArg);
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const sha=x=>createHash('sha256').update(x).digest('hex'),digest=x=>sha(JSON.stringify(x));
const manifest=JSON.parse(readFileSync(manifestArg));if(manifest.length!==25||new Set(manifest.map(x=>x.id)).size!==25)throw Error('manifest');
const entries=manifest.map(e=>{
 if(!/^[A-Z0-9-]+$/.test(e.id))throw Error('id');
 const suffix=e.path.endsWith('.d.ts')?'.d.ts':e.path.endsWith('.ts')?'.ts':e.path.endsWith('.js')?'.js':null;
 if(!suffix)throw Error('extension');
 const bytes=readFileSync(join(inputRoot,e.id+suffix));if(sha(bytes)!==e.sha256)throw Error('changed input');
 const path=e.source==='original-snapshot'?e.path:e.path.replace(/^expansion\/[^/]+\//,'');
 if(path.split('/').some(p=>!p||p==='.'||p==='..')||path.includes('\\'))throw Error('path');
 return {...e,path,source:bytes.toString('utf8')};
});
const count=(xs,fn)=>Object.fromEntries([...new Set(xs.map(fn))].sort().map(k=>[k,xs.filter(x=>fn(x)===k).length]));
function row(e,f,mode,issues=[]){
 const native=f.findings.filter(x=>!!x.dataFlow);
 const exact={native:f.findings.filter(x=>!!x.dataFlow),anchors:f.boundSourceSites??[],callers:f.boundCallerSites??[]};
 return {id:e.id,mode,fixtureSha256:e.sha256,status:f.status,anchors:exact.anchors.length,native:native.length,
  callerLinks:exact.callers.reduce((n,c)=>n+c.callers.length,0),nativeDigest:digest(exact),
  observationKinds:count(native,x=>[x.dataFlow.resolvedCallee,x.rule.name,x.dataFlow.operation??'unclassified',x.assessment].join('|')),
  issueReasons:count(issues,x=>x.reason),limitReached:!!f.flowSummary?.limitReached};
}
const rows=[];
for(const e of entries){const r=annotateSource(e.source,e.path,scanText(e.source,e.path));rows.push(row(e,r,'isolated'));}
for(const unit of [...new Set(entries.map(x=>x.unit))]){
 const cohort=entries.filter(x=>x.unit===unit);
 const r=annotateJavaScriptProject(cohort.map(e=>({path:e.path,source:e.source,findings:scanText(e.source,e.path)})));
 for(const e of cohort){const f=r.files.find(x=>x.path===e.path);if(!f)throw Error('lost file');rows.push(row(e,f,'project',r.issues));}
}
console.log(JSON.stringify({suite:'phase10-native-field-parity',count:rows.length,rows}));

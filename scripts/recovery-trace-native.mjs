// Direct native-stage audit of the allowlisted input, independent of scoring.
// No target source execution; only aggregate counts and opaque file IDs.
import fs from 'node:fs';import path from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const [root,checkout,python,mode='project',only]=process.argv.slice(2);
const sha=b=>createHash('sha256').update(b).digest('hex');
const uri=p=>pathToFileURL(path.join(path.resolve(checkout),p)).href;
globalThis.__dirname=path.join(path.resolve(checkout),'src/lib');
const {scanTextWithCoverage}=await import(uri('src/lib/scanner.ts'));
const {annotatePython,annotatePythonProject}=await import(uri('src/lib/python-source-context.ts'));
const {annotateSource}=await import(uri('src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(uri('src/lib/javascript-project.ts'));
const rows=JSON.parse(fs.readFileSync(path.join(root,'expansion.json'),'utf8'));
const grouped=new Map();
if(only&&mode!=='isolated')throw Error('single file allowed only in isolated mode');
for (const f of rows) {
  if(only&&f.id!==only)continue;
  const bytes=fs.readFileSync(path.join(root,f.path));if(sha(bytes)!==f.sha256)throw Error('identity');
  const source=bytes.toString('utf8'),rel=f.path.split('/').slice(2).join('/'),scan=scanTextWithCoverage(source,rel,4096);
  const key=mode==='isolated'?f.id:f.repo;
  if(!grouped.has(key))grouped.set(key,[]);
  grouped.get(key).push({...f,source,rel,scan});
}
const reasons=xs=>{const out={};for(const x of xs??[]){const k=/^[\w-]{1,80}$/.test(x.reason)?x.reason:'unclassified';out[k]=(out[k]??0)+1;}return out};
function emit(f,r,project){
 const sums=r.flowSummary??{},p=sums.project??{},issues=project?.issues??project?.summary?.issues??p.issues??[];
 const bound=r.findings.filter(q=>q.dataFlow!=null);
 return {file:f.id,mode,status:r.status,lexical:f.scan.findings.length,inventory:r.findings.length,structuredNative:bound.length,textNative:r.findings.length-bound.length,
 anchorCount:r.boundSourceSites?.length??0,lexicalLimited:!!(f.scan.omittedLines||f.scan.findingLimitReached||f.scan.regexErrors),projectIssueCounts:reasons(issues),limitReached:!!(sums.limitReached||p.aggregate?.limitReached||project?.summary?.limitReached),projectIncomplete:!!p.incomplete,
 resolvedCalls:sums.resolvedCalls??null,unresolvedCalls:sums.unresolvedCalls??null,
 analysisSteps:sums.analysisSteps??p.aggregate?.analysisSteps??null,
 boundPoints:bound.map(q=>({line:q.line,column:q.column??1}))};
}
for(const fs of grouped.values()){
  const py=fs[0].path.endsWith('.py');
  const inputs=fs.map(f=>({path:f.rel,source:f.source,findings:f.scan.findings}));
  if(mode==='isolated'){
    const f=fs[0],r=py?await annotatePython(f.source,python,f.scan.findings,f.rel):annotateSource(f.source,f.rel,f.scan.findings);
    console.log(JSON.stringify(emit(f,r,null)));
  }else{
    const r=py?await annotatePythonProject(inputs,python):annotateJavaScriptProject(inputs);
    for(const f of fs){const row=r.files.find(x=>x.path===f.rel);if(!row)throw Error('missing membership');console.log(JSON.stringify(emit(f,row,r)));}
  }
}

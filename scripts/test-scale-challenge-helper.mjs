// Synthetic-only independent direct API observation; never import target project text.
import {scanText} from '../src/lib/scanner.ts';
import {annotatePythonScaleProject} from '../src/lib/python-source-context.ts';
import {annotateScalableJavaScriptProject} from '../src/lib/javascript-scale-project.ts';
import {readFileSync,lstatSync} from 'node:fs';
const info=lstatSync(process.argv[2]);
if(!info.isFile()||info.size>4*1024*1024)throw new Error('invalid-synthetic-input');
const bytes=readFileSync(process.argv[2]);
if(bytes.length>4*1024*1024) throw new Error('synthetic-input-too-large');
const req=JSON.parse(bytes.toString('utf8'));
if(req.version!==1||!Array.isArray(req.runs)||req.runs.length>4)throw new Error('invalid-synthetic-request');
const out=[];
for(const run of req.runs){
  if(!Array.isArray(run.files)||run.files.length>1001)throw new Error('invalid-synthetic-files');
  const files=run.files.map(({path,source})=>{
    if(typeof path!=='string'||path.startsWith('/')||path.includes('..')||path.includes('\\')||typeof source!=='string')throw new Error('invalid-synthetic-source');
    return {path,source,findings:scanText(source,path)};
  });
  const result=run.language==='python' ? await annotatePythonScaleProject(files,req.python,false) : await annotateScalableJavaScriptProject(files,false);
  const scope=result.scope;
  const state=f=>f.scaleState??(scope?.graphPaths?.includes(f.path)?'graph-analyzed':scope?.graphPartialPaths?.includes(f.path)?'graph-partial':scope?.fallbackPaths?.includes(f.path)?'file-only':scope?.unavailablePaths?.includes(f.path)?'unavailable':null);
  const items=result.files.map(f=>({path:f.path,status:f.status,scaleState:state(f),scaleReason:f.scaleReason??null,
     bound:(f.findings??[]).filter(z=>z.dataFlow?.resolvedCallee).map(z=>({line:z.line,column:z.column,
       family:z.rule?.name==='SHA-512'?'SHA-512':z.dataFlow?.algorithm==='SHA-512'?'SHA-512':'other',
       method:typeof z.dataFlow.method==='string'&&/^[a-z-]{1,80}$/.test(z.dataFlow.method)?z.dataFlow.method:null,
       provider:z.dataFlow.resolvedCallee.startsWith('hashlib.')?'hashlib':
          /^(?:node:)?crypto\./.test(z.dataFlow.resolvedCallee)?'node:crypto':null}))}));
  out.push({id:run.id,files:items,summaryModules:result.summary?.modules??null,coverage:result.coverage??null});
}
process.stdout.write(JSON.stringify({version:1,runs:out}));

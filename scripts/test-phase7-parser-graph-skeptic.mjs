// Independent exact path ambiguity test. The historical closure assertion
// still fails because it demanded all files parse; this checks the new valid
// safety obligation, never treats malformed JS as analyzable source.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootArg='.',...only]=process.argv.slice(2),root=resolve(rootArg),sel=new Set(only);
const load=rel=>import(pathToFileURL(resolve(root,'src/lib',rel)));
const {scanText}=await load('scanner.ts'),{annotateJavaScriptProject:ordinary}=await load('javascript-project.ts'),{annotateScalableJavaScriptProject:scale}=await load('javascript-scale-project.ts');
const rows=[];
for(const kind of ['cjs','esm'])for(const mode of ['ordinary','scale'])for(const variant of ['source-only','invalid-exact','both-valid','invalid-counterpart','exact-only']){
 const id=kind+'-'+mode+'-'+variant;if(sel.size&&!sel.has(id))continue;
 const cjs=kind==='cjs',entry=cjs?'a.cjs':'a.ts',emitted=cjs?'helper.cjs':'helper.js',source=cjs?'helper.cts':'helper.ts';
 const exact=cjs?'const c=require("node:crypto");\nmodule.exports.run=(a)=>c.createHash(a);':'import {createHash} from "node:crypto";\nexport const run=(a)=>createHash(a);';
 const typed=cjs?'const c=require("node:crypto");\nmodule.exports.run=(a:string)=>c.createHash(a);':'import {createHash} from "node:crypto";\nexport const run=(a:string)=>createHash(a);';
 const wrongTS='const = ;';
 const files={[entry]:cjs?'const {run}=require("./helper.cjs");\nrun("sha256");':'import {run} from "./helper.js";\nrun("sha256");'};
 if(variant!=='source-only')files[emitted]=variant==='invalid-exact'?typed:exact;
 if(variant!=='exact-only')files[source]=variant==='invalid-counterpart'?wrongTS:typed;
 if(mode==='scale')for(let i=0;i<65-Object.keys(files).length;i++)files['zpad'+i+(cjs?'.cjs':'.ts')]=cjs?'const x=0;':'export const p=0;';
 let observed;
 try{
  const r=(mode==='scale'?scale:ordinary)(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const matches=[];
  for(const f of r.files)for(const [n,x] of f.findings.entries()){
   const cf=f.boundCallerSites?.find(v=>v.ordinal===n+1);
   if(x.dataFlow?.resolvedCallee==='node:crypto.createHash'&&x.rule.name==='SHA-256'&&
     (x.dataFlow.callChains?.some(chain=>chain.some(edge=>edge.path===entry))||cf?.callers?.some(c=>c.path===entry)))
    matches.push({path:f.path,line:x.line});
  }
  const statuses=Object.fromEntries(r.files.filter(x=>[entry,emitted,source].includes(x.path)).map(x=>[x.path,x.status]));
  observed={matches,statuses,issues:[...new Set(r.issues.map(x=>x.reason))]};
  const expected=variant==='source-only'||variant==='exact-only';
  const parseOk=variant==='invalid-exact'?statuses[emitted]!=='parsed':variant==='invalid-counterpart'?statuses[source]!=='parsed':true;
  const state=parseOk&&(expected?matches.length===1:matches.length===0)?'pass':'fail';
  rows.push({id,kind:expected?'positive':'uncertainty',state,observed});
 }catch(e){rows.push({id,state:'fail',observed:{error:e?.name??'Error'}})}
}
if(sel.size&&sel.size!==rows.length)throw Error('unknown case');
for(const row of rows)console.log(JSON.stringify(row));process.exitCode=rows.length&&rows.every(r=>r.state==='pass')?0:1;

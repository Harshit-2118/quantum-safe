/** Exact approved-source operation/caller replay. No raw third-party source in output. */
import {fileURLToPath,pathToFileURL} from 'node:url';import {join,resolve} from 'node:path';import {readFileSync} from 'node:fs';import {createHash} from 'node:crypto';import {deepStrictEqual} from 'node:assert';
const root=resolve(process.env.XXL_CLASSICAL_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const get=n=>import(pathToFileURL(join(root,'src/lib',n)).href);const {scanText}=await get('scanner.ts'),{annotateJavaScriptProject}=await get('javascript-project.ts');let project;try{({projectAdvancedClassical:project}=await get('advanced-classical.ts'));}catch{}
const rows=[],files={};
for(const n of ['cookie-signature','oauth-sign']){
 const path=n+'.js',source=readFileSync(join(root,'tests/real-sources',n,path),'utf8');const hash=createHash('sha256').update(source).digest('hex');
 const a=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}]).files[0],site=new Map(a.boundSourceSites.map(s=>[s.ordinal,s])),caller=new Map(a.boundCallerSites.map(s=>[s.ordinal,s]));
 files[n]={sha256:hash,status:a.status,facts:a.findings.flatMap((f,i)=>{
  if(f.dataFlow?.resolvedCallee!=='node:crypto.createHmac')return [];const s=site.get(i+1),c=caller.get(i+1),p=project&&project(f);
  return [{rawFamily:f.dataFlow.algorithm,family:p?.detail.family??null,role:p?.detail.role??null,line:s?.line,column:s?.column,conditional:f.dataFlow.conditional,callers:c?.callers.map(v=>({line:v.line,column:v.column}))??[]}];})};
}
const cases=[
 ['XXL-APPROVED-COOKIE','cookie-signature','HMAC-SHA256',{line:19,column:22,conditional:false,callers:[]}],
 ['XXL-APPROVED-OAUTH-SHA1','oauth-sign','HMAC-SHA1',{line:4,column:10,conditional:true,callers:[{line:86,column:10}]}],
 ['XXL-APPROVED-OAUTH-SHA256','oauth-sign','HMAC-SHA256',{line:4,column:10,conditional:true,callers:[{line:96,column:10}]}]
];
for(const [id,n,family,expected] of cases){const x=files[n];if(!project){rows.push({id,state:'skip',expected,actual:{native:x.facts,sha256:x.sha256}});continue;}const relevant=x.facts.filter(v=>v.family===family&&v.role==='mac');let observed=relevant.length===1?{line:relevant[0].line,column:relevant[0].column,conditional:relevant[0].conditional,callers:relevant[0].callers}:null;let state='pass';try{deepStrictEqual(observed,expected);if(x.status!=='parsed')throw Error('parse');}catch{state='fail';}rows.push({id,state,expected,actual:observed,sourceDigest:x.sha256,rawFamilies:relevant.map(v=>v.rawFamily)});}
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(r=>r.state===s).length]));console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:counts.skip?2:0;

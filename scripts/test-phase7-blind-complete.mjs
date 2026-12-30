// Post-first-look independent full-claim audit of sealed synthetic cases.
// Existing first-look runner and judgments remain unchanged.
import {readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,outPath]=process.argv.slice(2);
const root=resolve(rootPath),imp=path=>import(pathToFileURL(resolve(root,'src/lib',path)).href);
const {scanText}=await imp('scanner.ts'),{annotateJavaScriptProject}=await imp('javascript-project.ts'),{annotateScalableJavaScriptProject}=await imp('javascript-scale-project.ts'),{scanRecoveryJavaScript}=await imp('recovery-javascript.mjs');
const sha=x=>createHash('sha256').update(x).digest('hex');
const fixture=JSON.parse(readFileSync(fixturePath)), cases=fixture.cases;
const groups=new Map();
for(const c of cases)if(c.id.endsWith('-p2'))groups.set(c.group+'/'+c.lang,c);
const generic=new Set(['Digest API','HMAC','Signature API','Cipher API','Key API','KDF API']);
function loc(s,index){const p=s.slice(0,index);return [p.split('\n').length,p.split('\n').at(-1).length+1]}
function cp(s,i){return [...s.slice(0,i)].length}
const rows=[];
for(const c of cases){
 for(const [path,source] of Object.entries(c.files))if(sha(source)!==c.hashes[path])throw Error('fixture hash error');
 const source=c.files[c.target], expected=[];
 if(c.wanted)expected.push({tag:'target',path:c.target,...c.site,...c.wanted});
 // This finite allowlist is an independent reviewer statement for synthetic
 // positive siblings intentionally written into the presealed contrast fixtures.
 // No statement is created from scanner outputs.
 if(c.lane==='source'){
  if(c.id.endsWith('-n2')){
    const control=groups.get(c.group+'/'+c.lang),want=control.wanted;
    const m=/\b(real|sut\.[A-Za-z]+)\([^\n;]*\);/g;
    for(const hit of source.matchAll(m)){
      const text=hit[0].slice(0,-1),start=cp(source,hit.index),end=start+[...text].length;
      if(end<=c.site.start)expected.push({tag:'sibling',path:c.target,start,end,...want});
    }
  }
  if(c.group==='SAFE-01-detachment'&&c.kind==='negative'){
    const text="r.digest('SHA-256',payload)",i=source.indexOf(text);
    expected.push({tag:'sibling',path:c.target,start:cp(source,i),end:cp(source,i+text.length),provider:'webcrypto',family:'SHA-256',operation:'digest',role:'digest',evidenceTier:'source-only'});
  }
 }else{
   // All ordinary challenge operations are Node createHash calls. Only
   // explicitly written sibling invocations with independently known import
   // routes are permitted by construction.
   for(const [path,s] of Object.entries(c.files)){
     const m=/\b(?:provider\.createHash|sibling|trusted|crypto\.createHash|require\('node:crypto'\)\.createHash)\('(sha256|sha384)'\)/g;
     for(const hit of s.matchAll(m)){
       const [line,column]=loc(s,hit.index);
       if(path===c.target&&line===c.site.line&&column===c.site.column)continue;
       // Siblings exist only in hard-negative twins. Any new extra anchor
       // elsewhere is unexpected and reviewed, not silently accepted.
       if(c.kind!=='negative')continue;
       expected.push({tag:'sibling',path,line,column,family:hit[1]==='sha256'?'SHA-256':'SHA-384',origin:'node:crypto.createHash',operation:'digest'});
     }
   }
 }
 let observed=[], status;
 try{
  if(c.lane==='source'){
   const r=scanRecoveryJavaScript(source,c.lang==='ts'?'typescript':'javascript');status=r.status;
   observed=r.facts.map(f=>({path:c.target,start:f.start,end:f.end,anchorStart:f.anchorStart,anchorEnd:f.anchorEnd,provider:f.provider,family:f.family,operation:f.operation,role:f.role,evidenceTier:f.evidenceTier}));
  }else{
   const input=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
   const r=c.lane==='scale'?annotateScalableJavaScriptProject(input,false):annotateJavaScriptProject(input);
   status=r.files.find(x=>x.path===c.target)?.status;
   for(const f of r.files)for(const [i,x] of f.findings.entries()){
    if(!x.dataFlow?.resolvedCallee)continue;
    const anchor=f.boundSourceSites?.find(a=>a.ordinal===i+1);
    observed.push({path:f.path,line:anchor?.line??null,column:anchor?.column??null,origin:x.dataFlow.resolvedCallee,family:x.rule.name,operation:x.dataFlow.operation??(x.dataFlow.resolvedCallee==='node:crypto.createHash'?'digest':null)});
   }
  }
 }catch(e){rows.push({id:c.id,status:'exception',observed:0,issues:[{kind:'runner-exception',error:e.name}]});continue}
 const issues=[],seen=new Map();
 for(const fact of observed){
   const anchorMatches=expected.filter(e=>e.path===fact.path&&(c.lane==='source'?e.start===fact.start&&e.end===fact.end:e.line===fact.line&&e.column===fact.column));
   const semantic=anchorMatches.filter(e=>['provider','origin','operation','role','evidenceTier'].every(k=>e[k]===undefined||fact[k]===e[k])&&(e.family===fact.family||c.lane==='source'&&generic.has(fact.family)));
   if(semantic.length===1){
    const key=JSON.stringify(semantic[0]);seen.set(key,1+(seen.get(key)??0));
    if(seen.get(key)>1)issues.push({kind:'duplicate-claim',fact});
   }else{
     issues.push({kind:anchorMatches.length?'wrong-owner-or-family':'unexpected-anchor',fact});
   }
 }
 rows.push({id:c.id,status,observed:observed.length,allowed:expected.length,issues});
}
writeFileSync(outPath,rows.map(x=>JSON.stringify(x)).join('\n')+'\n');
const bad=rows.filter(r=>r.issues.length);
console.log(JSON.stringify({cases:rows.length,totalClaims:rows.reduce((n,r)=>n+r.observed,0),issueCases:bad.length,issues:bad.map(r=>({id:r.id,issues:r.issues}))}));
process.exitCode=bad.length?1:0;

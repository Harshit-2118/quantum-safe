// First-party source probes; supplied exact bytes only. No source execution.
import {readFileSync} from 'node:fs';import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const [rootArg,manifestArg,labelArg,...selected]=process.argv.slice(2);const root=resolve(rootArg),set=new Set(selected);
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateSource}=await import(pathToFileURL(root+'/src/lib/source-context.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const {scanRecoveryJavaScript}=await import(pathToFileURL(root+'/src/lib/recovery-javascript.mjs'));
const sha=b=>createHash('sha256').update(b).digest('hex');
const entries=JSON.parse(readFileSync(manifestArg)).filter(x=>x.stratum==='first-party-typescript').map(x=>{
 const bytes=readFileSync(x.localPath);if(sha(bytes)!==x.sha256)throw Error('source identity');
 return {...x,source:bytes.toString('utf8')};
});
const labels=JSON.parse(readFileSync(labelArg)).filter(x=>x.state==='positive'&&x.mode.includes('ordinary')&&x.fileId.startsWith('OWN-'));
const id=e=>e.id;
const asInput=e=>({path:e.relativePath,source:e.source,findings:scanText(e.source,e.relativePath)});
const direct=e=>annotateSource(e.source,e.relativePath,scanText(e.source,e.relativePath));
const positions=(source,line,col)=>{const starts=[0];for(const m of source.matchAll(/\r\n|[\r\n\u2028\u2029]/g))starts.push(m.index+m[0].length);return starts[line-1]+col-1;};
const good=(entry,result,l)=>!!result&&(result.boundSourceSites??[]).filter(a=>{
 const f=result.findings[a.ordinal-1];
 return positions(entry.source,a.line,a.column)===l.start&&f.rule.name===l.family&&f.dataFlow?.resolvedCallee==='node:crypto.createHash'&&f.dataFlow?.algorithmStatus!=='unresolved-key-type';
}).length===1;
const allProject=annotateJavaScriptProject(entries.map(asInput)),byFile=new Map(allProject.files.map(x=>[x.path,x]));
const directResults=new Map(entries.map(e=>[e.id,direct(e)])),rows=[];
const add=(i,exp,test,partial=false)=>{
 if(set.size&&!set.has(i))return;
 let ok=false,observed;try{observed=test();ok=observed.ok;}catch(e){observed={ok:false,error:e.name};}
 rows.push({id:i,expected:exp,observed,state:ok?partial?'partial':'pass':'fail',...(partial?{reason:'source scope or runtime owner remains incomplete; no protection inference'}:{})});
};
const map=[['OWN-TS-01',1,0],['OWN-TS-03',5,0],['OWN-TS-04',9,0],['OWN-TS-05',13,0],['OWN-TS-06',17,0],['OWN-TS-06',21,1]];
for(const [file,n,ix] of map){
 const e=entries.find(x=>id(x)===file),l=labels.filter(x=>x.fileId.split('.')[0]===file).sort((a,b)=>a.start-b.start)[ix];
 if(!e||!l)throw Error('missing presealed row');
 const key=k=>'02-'+String(k).padStart(2,'0');
 add(key(n),'exact native first-party isolated bound digest constructor',()=>({ok:good(e,directResults.get(e.id),l),status:directResults.get(e.id).status}));
 add(key(n+1),'same exact source with public module request changed to foreign does not assert bound Node crypto; original positive witness',()=>{
  const other={...e,source:e.source.replace('"node:crypto"','"noncrypto-x"')},d=direct(other);
  return {ok:other.source!==e.source&&good(e,directResults.get(e.id),l)&&!(d.boundSourceSites??[]).some(a=>d.findings[a.ordinal-1].dataFlow?.resolvedCallee==='node:crypto.createHash'),status:d.status};
 });
 add(key(n+2),'exact original source-relative admitted project mode matches same independent digest label without treating other modes as new sites',()=>({ok:good(e,byFile.get(e.relativePath),l),status:byFile.get(e.relativePath)?.status}));
 add(key(n+3),'limited original source-relative project does not claim complete graph when dependencies withheld',()=>({ok:allProject.issues.length>0&&byFile.get(e.relativePath)?.flowSummary?.project?.incomplete===true,issues:allProject.issues.length,status:byFile.get(e.relativePath)?.status}),true);
}
const random=entries.find(e=>e.id==='OWN-TS-02');
add('02-25','unqualified global random identifier has no proved runtime provider in first-party source',()=>{const r=scanRecoveryJavaScript(random.source,'typescript');return {ok:!r.facts.some(f=>f.operation==='randomness'&&f.provider==='node:crypto'),status:r.status,randomFacts:r.facts.filter(f=>f.operation==='randomness').length};},true);
const P="import {randomUUID as mint} from 'node:crypto';mint();";
add('02-26','foreign randomUUID twin withheld while qualified native source-only random site retained',()=>{const a=scanRecoveryJavaScript(P,'typescript'),b=scanRecoveryJavaScript(P.replace('node:crypto','fictional-owner'),'typescript');return {ok:a.facts.some(f=>f.operation==='randomness'&&f.provider==='node:crypto')&&!b.facts.some(f=>f.operation==='randomness'&&f.provider==='node:crypto'),negativeStatus:b.status};});
add('02-27','distinct CJS randomUUID owner produces same source-only role',()=>{const s="const c=require('node:crypto');c.randomUUID();";const a=scanRecoveryJavaScript(s,'javascript');return {ok:a.facts.some(f=>f.operation==='randomness'&&f.role==='generation'&&f.provider==='node:crypto'),status:a.status};});
add('02-28','opaque random generator does not establish a definite public owner',()=>{const r=scanRecoveryJavaScript("const mint=flag?require('node:crypto').randomUUID:external;mint();",'javascript');return {ok:!r.facts.some(f=>f.operation==='randomness'&&f.provider==='node:crypto'),status:r.status};},true);
const pos="import {createHash as h} from 'node:crypto'; h('sha256');";
const N="import {createHash as h} from 'node:crypto'; function run(h){h('sha512');} h('sha256');";
function native(s){return direct({relativePath:'probe.ts',source:s}).findings.filter(f=>f.dataFlow?.resolvedCallee==='node:crypto.createHash').map(f=>f.rule.name);}
add('02-29','nested shadowed parameter cannot acquire imported hash authority',()=>{const a=native(N);return {ok:a.includes('SHA-256')&&!a.includes('SHA-512'),count:a.length};});
add('02-30','foreign named import does not qualify digest but same native positive is retained independently',()=>({ok:native(pos).includes('SHA-256')&&!native(pos.replace('node:crypto','foreign')).length}));
add('02-31','different supported CJS lexical name with nested local shadow preserves only positive',()=>{const a=native("const {createHash:h}=require('node:crypto'); function local(h){h('sha512');} h('sha256');");return {ok:a.includes('SHA-256')&&!a.includes('SHA-512'),count:a.length};});
add('02-32','unresolved selector does not create exact hash family; admitted sibling remains',()=>{const a=native("import {createHash as h} from 'node:crypto';h(which);h('sha256');");return {ok:a.filter(x=>x==='SHA-256').length===1&&!a.includes('SHA-512'),count:a.length};},true);
if(!rows.length||set.size&&rows.length!==set.size)throw Error('unknown ids');
console.log(JSON.stringify({rows,counts:Object.fromEntries(['pass','fail','partial'].map(k=>[k,rows.filter(x=>x.state===k).length]))}));
process.exitCode=rows.some(x=>x.state==='fail')?1:0;

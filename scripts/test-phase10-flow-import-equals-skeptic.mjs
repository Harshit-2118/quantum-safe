// Competing ordinary require must not use a CJS object after another runtime
// import-equals consumer may escape it. These fixtures only feed the scanner.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const bridge="const {createHash}=require('node:crypto');module.exports={make:createHash};",consumer="const a=require('./bridge.cjs');/*compete*/a.make('sha512');",sentinel="import {createHash as h} from 'node:crypto';/*witness*/h('sha256');";
const specs=[
 ['exported-runtime-import','entry.cts',"export import Api = require('./bridge.cjs');",0,0],
 ['ambiguous-runtime-mode-escape','entry.ts',"import Api = require('./bridge.cjs');foreign(Api);",0,0],
 ['nested-runtime-scope-escape','entry.cts',"namespace Local{export import Api = require('./bridge.cjs');}",0,0],
 ['type-only-import-is-not-consumer','entry.cts',"import type Api = require('./bridge.cjs');type Shape=Api;",1,1],
 ['unproved-own-member-escapes','entry.cts',"import Api = require('./bridge.cjs');foreign(Api.absent);",0,0],
 ['valid-closed-read-keeps-peer','entry.cts',"import Api = require('./bridge.cjs');const fn=Api.make;",1,1],
];
const position=(s,m)=>{const i=s.indexOf(m),a=s.slice(0,i+m.length).split('\n');return{line:a.length,column:a.at(-1).length+1};};
const rows=[];
for(const [id,name,entry,expectedCompeting,expectedWitness] of specs){
 const files={[name]:entry,'bridge.cjs':bridge,'consumer.cts':consumer,'sentinel.mjs':sentinel};
 try{
  const r=annotateJavaScriptProject(Object.entries(files).map(([path,source])=>({path,source,findings:scanText(source,path)})));
  const count=(path,mark,family)=>{const f=r.files.find(x=>x.path===path),a=position(files[path],mark);return (f.boundSourceSites||[]).filter(s=>s.line===a.line&&s.column===a.column&&f.findings[s.ordinal-1]?.dataFlow?.resolvedCallee==='node:crypto.createHash'&&f.findings[s.ordinal-1].rule.name===family).length;};
  const observed={competing:count('consumer.cts','/*compete*/','SHA-512'),witness:count('sentinel.mjs','/*witness*/','SHA-256'),issues:[...new Set(r.issues.map(x=>x.reason))].sort(),limit:r.files.some(x=>x.flowSummary?.limitReached),parsed:r.files.filter(x=>x.status==='parsed').length};
  const pass=observed.competing===expectedCompeting&&observed.witness===expectedWitness&&observed.parsed===4&&!observed.limit;
  rows.push({id,state:pass?'pass':'fail',expected:{competing:expectedCompeting,witness:expectedWitness},observed,fixtureSha256:createHash('sha256').update(JSON.stringify(files)).digest('hex')});
 }catch(e){rows.push({id,state:'fail',observed:{error:e.name},fixtureSha256:createHash('sha256').update(JSON.stringify(files)).digest('hex')});}
}
console.log(JSON.stringify({suite:'phase10-flow-import-equals-skeptic',count:rows.length,pass:rows.filter(x=>x.state==='pass').length,rows}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;

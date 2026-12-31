// Static source-only proof across the explicit .cts import-equals/CJS bridge.
// No target modules are loaded. Graph authority, exact owner and sentinel are
// independently observed; opaque caller/target and mutable receivers abstain.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selected=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts'))),{annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts'))),{annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const bridge="const {createHash}=require('node:crypto');module.exports={make:createHash};";
const inv="import Api = require('./bridge.cjs');\n/*site*/Api.make('sha512');";
const witness="import {createHash as h} from 'node:crypto';\n/*sentinel*/h('sha256');";
const cases=[];const add=(id,files,positive=false,sentinel=1,helper=false)=>cases.push({id,files:{...files,'sentinel.mjs':witness},positive,sentinel,helper});
add('cts-direct-member',{'entry.cts':inv,'bridge.cjs':bridge},true);
add('cts-emitted-peer',{'entry.cts':inv,'bridge.cts':bridge},true);
add('cts-static-own-index',{'entry.cts':inv.replace('Api.make','Api["make"]'),'bridge.cjs':bridge},true);
add('cts-member-snapshot',{'entry.cts':"import Api = require('./bridge.cjs');\nconst f=Api.make;/*site*/f('sha512');",'bridge.cjs':bridge},true);
add('cts-wrapper-caller',{'entry.cts':"import Api = require('./bridge.cjs');\n/*caller*/Api.make('sha512');",'bridge.cjs':"const {createHash:h}=require('node:crypto');function make(a){return /*site*/h(a)}module.exports={make};"},true,1,true);
add('type-only-no-authority',{'entry.cts':inv.replace('import Api','import type Api'),'bridge.cjs':bridge});
add('ambiguous-plain-ts',{'entry.ts':inv,'bridge.cjs':bridge});
add('counterpart-ambiguity',{'entry.cts':inv,'bridge.cjs':bridge,'bridge.cts':'module.exports=opaque;'});
add('opaque-target',{'entry.cts':inv,'bridge.cjs':'module.exports=opaque;'});
add('missing-target',{'entry.cts':inv});
add('foreign-closed-target',{'entry.cts':inv,'bridge.cjs':"const make=foreign;module.exports={make};"});
add('receiver-mutation',{'entry.cts':inv.replace('/*site*/','Api.make=foreign;\n/*site*/'),'bridge.cjs':bridge},false,0);
add('receiver-escape',{'entry.cts':inv.replace('/*site*/','foreign(Api);\n/*site*/'),'bridge.cjs':bridge},false,0);
add('receiver-export',{'entry.cts':inv.replace('/*site*/','export {Api};\n/*site*/'),'bridge.cjs':bridge},false,0);
add('opaque-index',{'entry.cts':inv.replace('/*site*/','foreign(Api[opaque]);\n/*site*/'),'bridge.cjs':bridge},false,0);
add('competing-module-consumer',{'entry.cts':inv.replace('/*site*/','foreign(Api);\n/*site*/'),'bridge.cjs':bridge,'consumer.cts':"const x=require('./bridge.cjs');/*competing*/x.make('sha512');"},false,0);
add('shadow-require',{'entry.cts':"const require=foreign;"+inv,'bridge.cjs':bridge});
add('graph-incomplete',{'entry.cts':inv+"\nimport './missing.mjs';",'bridge.cjs':bridge});
const coordinate=(s,mark)=>{const i=s.indexOf(mark);if(i<0)return null;const z=s.slice(0,i+mark.length).split('\n');return{line:z.length,column:z.at(-1).length+1};};
const equal=(a,b)=>a?.line===b?.line&&a?.column===b?.column;
const rows=[];
for(const c of cases){if(selected.size&&!selected.has(c.id))continue;
 try{
  const input=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
  const r=annotateJavaScriptProject(input);
  const entry=input.find(x=>x.path.startsWith('entry.')),provider=c.helper?'bridge.cjs':entry.path;
  const f=r.files.find(x=>x.path===provider),g=r.files.find(x=>x.path==='sentinel.mjs');
  const site=coordinate(c.files[provider],'/*site*/'),call=coordinate(entry.source,'/*caller*/'),sent=coordinate(witness,'/*sentinel*/');
  const native=(u,a)=>(u.boundSourceSites||[]).filter(s=>a&&equal(s,a)).flatMap(s=>{const fact=u.findings[s.ordinal-1];return fact.dataFlow?.resolvedCallee==='node:crypto.createHash'?[{family:fact.rule.name,conditional:!!fact.dataFlow.conditional,callerExact:!!u.boundCallerSites?.find(x=>x.ordinal===s.ordinal)?.callers.some(p=>call&&equal(p,call)&&p.path===entry.path)}]:[];});
  const target=native(f,site),sentinel=native(g,sent).filter(x=>x.family==='SHA-256').length;
  const competingUnit=r.files.find(x=>x.path==='consumer.cts'),competing=competingUnit?native(competingUnit,coordinate(c.files['consumer.cts'],'/*competing*/')).length:0;
  // Local file-only scanning cannot obtain a missing CJS export proof.
  const local=annotateSource(entry.source,entry.path,scanText(entry.source,entry.path));
  const isolatedTarget=native(local,coordinate(entry.source,'/*site*/')).length;
  const exact=target.length===1&&target[0].family==='SHA-512'&&!target[0].conditional&&(!c.helper||target[0].callerExact);
  const obs={target,sentinel,competing,isolatedTarget,parsed:r.files.filter(x=>x.status==='parsed').length,files:r.files.length,issues:[...new Set(r.issues.map(x=>x.reason))].sort(),limit:r.files.some(x=>x.flowSummary?.limitReached)};
  const pass=(c.positive?exact&&obs.issues.length===0:target.length===0)&&sentinel===c.sentinel&&competing===0&&isolatedTarget===0&&obs.parsed===obs.files&&!obs.limit;
  rows.push({id:c.id,state:pass?'pass':'fail',fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex'),expected:{positive:c.positive,sentinel:c.sentinel,isolatedTarget:0,competing:0},observed:obs});
 }catch(e){rows.push({id:c.id,state:'fail',fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex'),expected:{positive:c.positive},observed:{error:e.name}});}
}
if(selected.size&&rows.length!==selected.size)throw Error('unknown case');const pass=rows.filter(x=>x.state==='pass').length;console.log(JSON.stringify({suite:'phase10-flow-import-equals',count:rows.length,pass,fail:rows.length-pass,rows}));process.exitCode=pass===rows.length?0:1;

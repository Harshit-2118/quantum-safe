// Native scanner inspection of inert, synthetic lexical binding cases.
// No target program execution; every negative retains a distinct hash witness.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),only=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const cases=[];
const inert='function fallback(){ return {method(){return this}}; }';
const add=(id,lang,body,positive,{top=false,common=false,caller=false}={})=>{
  const pre=common?"const {createHash:h}=require('node:crypto');\n":"import {createHash as h} from 'node:crypto';\n";
  const wrapper=top?body:'function run(){'+body+'}\n/*caller*/run();';
  cases.push({id,idBase:id,lang,file:'entry.'+lang,source:pre+inert+'\n'+wrapper+'\n/*sentinel*/h("sha256");',positive,caller:caller&&!top});
};
for(const lang of ['js','ts']){
  const addCase=(id,body,positive,options)=>add(id+'-'+lang,lang,body,positive,options);
  const table='const providers={active:h,alternate:fallback};';
  const use='const selected=providers.active;return /*site*/selected("sha512");';
  addCase('method-local-table',table+use,true,{caller:true});
  addCase('local-key-table',table+'const selector="active";const selected=providers[selector];return /*site*/selected("sha512");',true,{caller:true});
  addCase('shorthand-local-table','const active=h;const providers={active,alternate:fallback};'+use,true,{caller:true});
  addCase('direct-call-table',table+'return /*site*/providers.active("sha512");',true,{caller:true});
  addCase('top-level-fallback-table',table+'const selected=providers.active;/*site*/selected("sha512");',true,{top:true});
  addCase('wrong-branch','const providers={active:fallback,alternate:h};'+use,false);
  addCase('foreign-fallback-selected',table+'const selected=providers.alternate;return /*site*/selected("sha512");',false);
  addCase('getter-table','const providers={get active(){return h},alternate:fallback};'+use,false);
  addCase('replaced-field',table+'providers.active=fallback;'+use,false);
  addCase('destructured-write',table+'({active:providers.active}=foreign);'+use,false);
  addCase('escaped-table',table+'foreign(providers);'+use,false);
  addCase('forwarded-table-alias',table+'const alias=providers;foreign(alias);'+use,false);
  addCase('computed-key',table+'const selector=globalThis.input;const selected=providers[selector];return /*site*/selected("sha512");',false);
  addCase('mutable-key',table+'let selector="active";selector=globalThis.input;const selected=providers[selector];return /*site*/selected("sha512");',false);
  addCase('unknown-duplicate','const providers={active:h,alternate:fallback,active:fallback};'+use,false);
  addCase('spread-table','const providers={active:h,...foreign,alternate:fallback};'+use,false);
  addCase('proto-table','const providers={__proto__:foreign,active:h,alternate:fallback};'+use,false);
  addCase('later-module-alias','const providers={active:future,alternate:fallback};const future=h;'+use,false);
  addCase('nested-capture',table+'const selected=()=>providers.active;return /*site*/selected()("sha512");',false);
  addCase('mutated-sibling',table+'providers.alternate=()=>null;'+use,false);
  addCase('unjustified-fallback','const providers={active:h,alternate:foreign()};'+use,false);
  addCase('foreign-provider-alias','const active=globalThis.provider;const providers={active,alternate:fallback};'+use,false);
  // Shadowed lexical condition and different binding alternatives.
  addCase('shadowed-import','const h=fallback;'+table+use,false);
  addCase('parameter-shadow','const providers={active:h,alternate:fallback};const selected=providers.active;{const selected=fallback;return /*site*/selected("sha512");}',false);
}
add('commonjs-local-table','cjs','const providers={active:h,alternate:fallback};const selected=providers.active;return /*site*/selected("sha512");',true,{common:true,caller:true});
add('commonjs-route-write','cjs','const providers={active:h,alternate:fallback};providers.active=fallback;const selected=providers.active;return /*site*/selected("sha512");',false,{common:true});
const coord=(s,m)=>{const i=s.indexOf(m);if(i<0)throw Error('absent private marker');const lines=s.slice(0,i+m.length).split('\n');return {line:lines.length,column:lines.at(-1).length+1};};
const eq=(a,b)=>a?.line===b?.line&&a?.column===b?.column;
const rows=[];
for(const c of cases){if(only.size&&!only.has(c.id))continue;
 for(const mode of ['isolated','project']){
  try{
   const input={path:c.file,source:c.source,findings:scanText(c.source,c.file)};
   const r=mode==='isolated'?annotateSource(c.source,c.file,input.findings):annotateJavaScriptProject([input]);
   const f=mode==='isolated'?r:r.files[0],site=coord(c.source,'/*site*/'),witness=coord(c.source,'/*sentinel*/'),caller=c.caller?coord(c.source,'/*caller*/'):null;
   const sites=(f.boundSourceSites||[]).flatMap(a=>{const v=f.findings[a.ordinal-1];return v.dataFlow?.resolvedCallee==='node:crypto.createHash'?[{at:a,family:v.rule.name,conditional:!!v.dataFlow.conditional,caller:(f.boundCallerSites||[]).find(x=>x.ordinal===a.ordinal)?.callers||[]}]:[]});
   const target=sites.filter(x=>eq(x.at,site)),sentinel=sites.filter(x=>eq(x.at,witness)&&x.family==='SHA-256');
   const obs={target:target.map(x=>({family:x.family,conditional:x.conditional,callerExact:caller?x.caller.some(a=>eq(a,caller)):null,callerCount:x.caller.length})),sentinel:sentinel.length,status:f.status,limit:!!f.flowSummary?.limitReached};
   const success=c.positive?target.length===1&&target[0].family==='SHA-512'&&!target[0].conditional&&(!caller||target[0].caller.some(a=>eq(a,caller))):target.length===0;
   rows.push({id:c.id+'-'+mode,state:success&&sentinel.length===1&&!obs.limit&&obs.status==='parsed'?'pass':'fail',fixtureSha256:sha({path:c.file,source:c.source}),expected:{target:c.positive,caller:c.caller,sentinel:1},observed:obs});
  }catch(e){rows.push({id:c.id+'-'+mode,state:'fail',fixtureSha256:sha({path:c.file,source:c.source}),expected:{target:c.positive},observed:{error:e.name}});}
 }
}
if(only.size&&rows.length!==only.size*2)throw Error('missing case');
const pass=rows.filter(r=>r.state==='pass').length;
console.log(JSON.stringify({suite:'phase11-private-callable-tables',count:rows.length,pass,fail:rows.length-pass,rows}));
process.exitCode=pass===rows.length?0:1;

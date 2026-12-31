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
 const use='return /*site*/selected("sha512");';
 addCase('table-destructure',table+'const {active:selected}=providers;'+use,true,{caller:true});
 addCase('table-computed-destructure',table+'const key="active";const {[key]:selected}=providers;'+use,true,{caller:true});
 addCase('fresh-destructure','const {active:selected}={active:h,alternate:fallback};'+use,true,{caller:true});
 addCase('fresh-computed-destructure','const key="active";const {[key]:selected}={active:h,alternate:fallback};'+use,true,{caller:true});
 addCase('fresh-destructure-shorthand','const active=h;const {active:selected}={active,alternate:fallback};'+use,true,{caller:true});
 addCase('table-destructure-direct-top',table+'const {active:selected}=providers;/*site*/selected("sha512");',true,{top:true});
 addCase('multi-property-destructure','const options={operate:h,algorithm:"sha512",alternate:fallback};const {operate:selected,algorithm}=options;return /*site*/selected(algorithm);',true,{caller:true});
 addCase('multi-field-fresh-destructure','const {operate:selected,algorithm}={operate:h,algorithm:"sha512",alternate:fallback};return /*site*/selected(algorithm);',true,{caller:true});
 addCase('multi-property-foreign-algorithm','const options={operate:h,algorithm:foreign,alternate:fallback};const {operate:selected,algorithm}=options;return /*site*/selected(algorithm);',false);
 addCase('multi-property-unknown-key','const options={operate:h,algorithm:"sha512",alternate:fallback};const {operate:selected,missing:algorithm}=options;return /*site*/selected(algorithm);',false);
 addCase('multi-property-write','const options={operate:h,algorithm:"sha512",alternate:fallback};options.operate=fallback;const {operate:selected,algorithm}=options;return /*site*/selected(algorithm);',false);
 addCase('wrong-field-destructure',table+'const {alternate:selected}=providers;'+use,false);
 addCase('dynamic-destructure',table+'const key=globalThis.flag;const {[key]:selected}=providers;'+use,false);
 addCase('default-destructure',table+'const {active:selected=fallback}=providers;'+use,false);
 addCase('rest-destructure',table+'const {...other}=providers;const selected=other.active;'+use,false);
 addCase('escape-destructure',table+'foreign(providers);const {active:selected}=providers;'+use,false);
 addCase('mutable-destructure',table+'providers.active=fallback;const {active:selected}=providers;'+use,false);
 addCase('computed-mutable-destructure',table+'let key="active";key=foreign;const {[key]:selected}=providers;'+use,false);
 addCase('fresh-getter-destructure','const {active:selected}={get active(){return h},alternate:fallback};'+use,false);
 addCase('fresh-overwrite-destructure','const {active:selected}={active:h,alternate:fallback,active:fallback};'+use,false);
 addCase('fresh-spread-destructure','const {active:selected}={active:h,...foreign,alternate:fallback};'+use,false);
 addCase('fresh-missing-destructure','const {missing:selected}={active:h,alternate:fallback};'+use,false);
 addCase('fresh-opaque-field-destructure','const {active:selected}={active:h,alternate:foreign()};'+use,false);
 addCase('fresh-proto-destructure','const {active:selected}={active:h,__proto__:foreign};'+use,false);
 addCase('snapshot-agreement','const snapshot=h;const selected=globalThis.flag?snapshot:snapshot;'+use,true,{caller:true});
 addCase('snapshot-agreement-opaque-condition','const snapshot=h;const selected=opaque()?snapshot:snapshot;'+use,true,{caller:true});
 addCase('snapshot-agreement-local-flag','const alias=h;const flag=globalThis.flag;const selected=flag?alias:alias;'+use,true,{caller:true});
 addCase('snapshot-agreement-foreign-alternative','const snapshot=h;const selected=globalThis.flag?snapshot:fallback;'+use,false);
 addCase('snapshot-agreement-different-bindings','const a=h,b=h;const selected=globalThis.flag?a:b;'+use,false);
 addCase('snapshot-agreement-var','let snapshot=h;const selected=globalThis.flag?snapshot:snapshot;'+use,false);
 addCase('snapshot-agreement-written','const snapshot=h;snapshot=fallback;const selected=globalThis.flag?snapshot:snapshot;'+use,false);
 addCase('live-import-opaque-condition','const selected=globalThis.flag?h:h;'+use,false);
 addCase('foreign-snapshot-agreement','const snapshot=fallback;const selected=globalThis.flag?snapshot:snapshot;'+use,false);
 addCase('later-snapshot-agreement','const selected=globalThis.flag?snapshot:snapshot;const snapshot=h;'+use,false);
 addCase('snapshot-agreement-shadow','const snapshot=h;{const snapshot=fallback;const selected=globalThis.flag?snapshot:snapshot;'+use+'}',false);
}
add('commonjs-snapshot-agreement','cjs','const selected=globalThis.flag?h:h;return /*site*/selected("sha512");',true,{common:true,caller:true});
add('commonjs-snapshot-written','cjs','const snapshot=h;snapshot=fallback;const selected=globalThis.flag?snapshot:snapshot;return /*site*/selected("sha512");',false,{common:true});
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
console.log(JSON.stringify({suite:'phase11-private-snapshots',count:rows.length,pass,fail:rows.length-pass,rows}));
process.exitCode=pass===rows.length?0:1;

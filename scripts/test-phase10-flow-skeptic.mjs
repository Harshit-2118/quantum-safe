// Inert local-wrapper and erased-overload test cases. Never execute fixture code.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'), only=new Set(process.argv.slice(3));
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateSource}=await import(pathToFileURL(join(root,'src/lib/source-context.ts')));
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const imports="import {createHash as h} from 'node:crypto';\n";
const sentinel="\n/*sentinel*/h('sha256');";
const cases=[];
const add=(id,lang,code,positive,opts={})=>cases.push({id,file:'app.'+lang,source:imports+code+sentinel,positive,...opts});
// Post-cycle skeptical controls; independently predeclared before this suite's
// baseline/candidate runs. Distinct mutation targets and attempted escapes.
const h="/*site*/h(o.config.digest)";
add('nested-declared-opaque-neighbor','js',`const other=opaque;function run(o){return ${h}}\n/*caller*/run({config:{digest:'sha512'},other});`,true);
add('nested-callable-ordinary-ts-erasure','ts',`function run(o:{config:{run:Function,digest:string}}){return /*site*/o.config.run(o.config.digest)}\n/*caller*/run({config:{run:h,digest:'sha512'}} as const);`,true);
add('nested-pattern-inner-wrapper','js',`function inner(call,digest){return /*site*/call(digest)}\nfunction outer({config:{call,digest}}){return inner(call,digest)}\n/*caller*/outer({config:{call:h,digest:'sha512'}});`,true);
add('nested-destructuring-target-write','js',`function run(o){({p:o.config.digest}=other);return ${h}}\n/*caller*/run({config:{digest:'sha512'}});`,false);
add('nested-asserted-target-write','ts',`function run(o:{config:{digest:string}}){(o.config.digest as any)=other;return ${h}}\n/*caller*/run({config:{digest:'sha512'}});`,false);
add('nested-returned-subobject','ts',`function run(o:{config:{digest:string}}){foreign(o.config);return ${h}}\n/*caller*/run({config:{digest:'sha512'}});`,false);
add('nested-selected-pattern-subobject','js',"function run({config}){foreign(config);return /*site*/h(config.digest)}\n/*caller*/run({config:{digest:'sha512'}});",false);
add('nested-duplicate-key','js',`function run(o){return ${h}}\n/*caller*/run({config:{digest:'sha256',digest:'sha512'}});`,false);
add('nested-effectful-sibling','js',`function run(o){return ${h}}\n/*caller*/run({config:{digest:'sha512',value:foreign()}});`,false);
add('nested-missing-own-path','js',`function run(o){foreign(o.missing);return ${h}}\n/*caller*/run({config:{digest:'sha512'}});`,false);
add('nested-existing-object-alias','js',`const child={digest:'sha512'};function run(o){return ${h}}\n/*caller*/run({config:child});`,false);
add('nested-optional-receiver','js',"function run(o){return /*site*/h(o.config?.digest)}\n/*caller*/run({config:{digest:'sha512'}});",false);
add('nested-escaped-path-through-closure','js',`function run(o){const leak=()=>foreign(o.config);return ${h}}\n/*caller*/run({config:{digest:'sha512'}});`,false);
add('overload-hoisted-mts','mts',"/*caller*/make('sha512');\nfunction make(a:'sha512'):unknown;\nfunction make(a:string){return /*site*/h(a);}",true);
add('overload-async-mts','mts',"async function make(a:'sha512'):Promise<unknown>;\nasync function make(a:string){return /*site*/h(a);}\n/*caller*/make('sha512');",false);
add('overload-mismatched-modifiers','ts',"export function make(a:'sha512'):unknown;\nfunction make(a:string){return /*site*/h(a);}\n/*caller*/make('sha512');",false);
const coord=(s,m)=>{const at=s.indexOf(m);if(at<0)return null;const lines=s.slice(0,at+m.length).split('\n');return {line:lines.length,column:lines.at(-1).length+1};};
const equalCoord=(a,b)=>a?.line===b?.line&&a?.column===b?.column;
const rows=[];
for(const c of cases){
 if(only.size&&!only.has(c.id))continue;
 for(const mode of ['isolated','project']){
  try{
   const input={path:c.file,source:c.source,findings:scanText(c.source,c.file)};
   const r=mode==='isolated'?annotateSource(c.source,c.file,input.findings):annotateJavaScriptProject([input]);
   const f=mode==='isolated'?r:r.files[0];
   const site=coord(c.source,'/*site*/'),call=coord(c.source,'/*caller*/'),witness=coord(c.source,'/*sentinel*/');
   const sourceSites=(f.boundSourceSites||[]).flatMap(a=>{const finding=f.findings[a.ordinal-1];if(finding.dataFlow?.resolvedCallee!=='node:crypto.createHash')return [];return [{anchor:a,family:finding.rule.name,conditional:!!finding.dataFlow.conditional,caller:(f.boundCallerSites||[]).find(x=>x.ordinal===a.ordinal)?.callers||[]}];});
   const atTarget=sourceSites.filter(x=>site&&equalCoord(x.anchor,site));const atWitness=sourceSites.filter(x=>equalCoord(x.anchor,witness)&&x.family==='SHA-256');
   const target=atTarget.map(x=>({family:x.family,conditional:x.conditional,callerExact:x.caller.some(a=>equalCoord(a,call)&&(mode==='isolated'||a.path===c.file))}));
   const exact=target.length===1&&target[0].family==='SHA-512'&&target[0].callerExact&&!target[0].conditional;
   const obs={target,witness:atWitness.length,status:f.status,issues:(mode==='project'?r.issues:[]).map(i=>i.reason),limit:!!f.flowSummary?.limitReached};
   const state=(c.positive?exact:target.length===0)&&atWitness.length===1&&!obs.limit&&f.status==='parsed'?'pass':'fail';
   rows.push({id:c.id+'-'+mode,state,fixtureSha256:digest({path:c.file,source:c.source}),expected:{exact:c.positive,callerLinked:c.positive,sentinel:1},observed:obs});
  }catch(e){rows.push({id:c.id+'-'+mode,state:'fail',fixtureSha256:digest({path:c.file,source:c.source}),expected:{exact:c.positive},observed:{error:e.name}});}
 }
}
if(only.size&&rows.length!==only.size*2)throw Error('unknown case');
const pass=rows.filter(r=>r.state==='pass').length;
console.log(JSON.stringify({suite:'phase10-native-flow-skeptic',count:rows.length,pass,fail:rows.length-pass,rows}));process.exitCode=pass===rows.length?0:1;

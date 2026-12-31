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
// Contiguous local TypeScript overloads: all declarations erased apart from
// one actual body. The literal argument is a per-caller proof, not a type.
const sig="function make(a:'sha512'):unknown;\nfunction make(a:'sha256'):unknown;\n";
const impl="function make(a:string){return /*site*/h(a);}\n";
const call="/*caller*/make('sha512');";
add('overload-local-mts','mts',sig+impl+call,true);
add('overload-local-cts','cts',sig+impl+call,true);
add('overload-local-ordinary-ts','ts',sig+impl+call,true);
add('overload-export-same-module','ts',sig.replaceAll('function','export function')+impl.replace('function','export function')+call,true);
add('overload-local-block','ts','{\n'+sig+impl+call+'\n}',false); // unsupported scope retained
add('overload-local-noncontiguous','ts',sig+'const neighbor=12;\n'+impl+call,false);
add('overload-local-two-bodies','ts',sig+impl+'function make(a:string){return a}\n'+call,false);
add('overload-local-ambient','ts',sig.replace('function','declare function')+impl+call,false);
add('overload-local-after-body','ts',impl+sig+call,false);
add('overload-local-foreign-shadow','ts',sig+impl+'{const make=foreign;/*caller*/make(\'sha512\');}',false);
add('overload-local-write','ts',sig+impl+'make=foreign;\n'+call,false);
add('overload-local-closure-write','ts',sig+impl+'const poison=()=>{make=foreign};\n'+call,false);
add('overload-local-merge','ts',sig+impl+'namespace make {export const flag=1;}\n'+call,false);
add('overload-local-no-body','ts',sig+call,false,{noSite:true});
// Each case uses distinct source operation anchor and unrelated valid sentinel;
// JS and TS use syntactically valid language-specific signatures.
for(const lang of ['js','ts']){
  const p=lang==='ts'?'o: {config:{digest:string}}':'o';
  const mk=(id,body,argument,positive,signature=p)=>add(id+'-'+lang,lang,`function run(${signature}){${body}}\n/*caller*/run(${argument});`,positive);
  mk('nested-record-read','return /*site*/h(o.config.digest);','{config:{digest:"sha512"}}',true);
  mk('nested-record-brackets','return /*site*/h(o["config"]["digest"]);','{config:{digest:"sha512"}}',true);
  mk('nested-record-three-level','return /*site*/h(o.config.layer.digest);','{config:{layer:{digest:"sha512"}}}',true,lang==='ts'?'o:{config:{layer:{digest:string}}}':'o');
  mk('nested-record-callable','return /*site*/o.config.run(o.config.digest);','{config:{run:h,digest:"sha512"}}',true,lang==='ts'?'o:{config:{run:Function,digest:string}}':'o');
  mk('nested-record-unknown-sibling','return /*site*/h(o.config.digest);','{config:{digest:"sha512",payload:opaque}}',true);
  mk('nested-record-renamed-pattern','return /*site*/h(a);','{config:{digest:"sha512"}}',true,lang==='ts'?'{config:{digest:a}}:{config:{digest:string}}':'{config:{digest:a}}');
  mk('nested-callback-pattern','return /*site*/call(digest);','{config:{run:h,digest:"sha512"}}',true,lang==='ts'?'{config:{run:call,digest}}:{config:{run:Function,digest:string}}':'{config:{run:call,digest}}');
  mk('nested-record-write','o.config.digest=opaque;return /*site*/h(o.config.digest);','{config:{digest:"sha512"}}',false);
  mk('nested-record-replace','o.config=opaque;return /*site*/h(o.config.digest);','{config:{digest:"sha512"}}',false);
  mk('nested-record-escape','foreign(o.config);return /*site*/h(o.config.digest);','{config:{digest:"sha512"}}',false);
  mk('nested-record-alias-escape','const child=o.config;foreign(child);return /*site*/h(o.config.digest);','{config:{digest:"sha512"}}',false);
  mk('nested-record-capture','const later=()=>/*site*/h(o.config.digest);return later();','{config:{digest:"sha512"}}',false);
  mk('nested-record-getter','return /*site*/h(o.config.digest);','{config:{get digest(){return "sha512"}}}',false);
  mk('nested-record-dynamic-key','return /*site*/h(o.config[opaque]);','{config:{digest:"sha512"}}',false);
  mk('nested-record-unknown-spread','return /*site*/h(o.config.digest);','{config:{digest:"sha512",...opaque}}',false);
  mk('nested-pattern-missing-property','return /*site*/h(a);','{config:{other:"sha512"}}',false,lang==='ts'?'{config:{digest:a}}:{config:{digest:string}}':'{config:{digest:a}}');
  mk('nested-pattern-default','return /*site*/h(a);','{config:{}}',false,lang==='ts'?'{config:{digest:a="sha512"}}:{config:{digest?:string}}':'{config:{digest:a="sha512"}}');
  mk('nested-pattern-rest','return /*site*/h(rest.digest);','{config:{digest:"sha512"}}',false,lang==='ts'?'{config:{...rest}}:{config:{digest:string}}':'{config:{...rest}}');
  mk('nested-record-foreign-callable','return /*site*/o.config.run(o.config.digest);','{config:{run:foreign,digest:"sha512"}}',false,lang==='ts'?'o:{config:{run:Function,digest:string}}':'o');
  mk('nested-record-proto','return /*site*/h(o.config.digest);','{config:{__proto__:{digest:"sha512"}}}',false);
}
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
console.log(JSON.stringify({suite:'phase10-native-flow',count:rows.length,pass,fail:rows.length-pass,rows}));process.exitCode=pass===rows.length?0:1;

/* Inert sources, native scanner, no execution of the examples. */
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {createHash} from 'node:crypto';
const root=resolve(process.env.QS_PHASE1_SOURCE_ROOT||'.');
const {scanText}=await import(pathToFileURL(root+'/src/lib/scanner.ts'));
const {annotateJavaScriptProject}=await import(pathToFileURL(root+'/src/lib/javascript-project.ts'));
const cases=[];
const add=(id,lang,body,expect)=>cases.push({id:id+'-'+lang,files:{['entry.'+lang]:body},expect});
for(const lang of ['js','ts']){
 const h="import {createHmac as h,createHash as q} from 'node:crypto';\n";
 const direct="{op:h,other:'ignored'}";
 const pair="const dig={short:'sha256',long:'sha512'};\nconst api="+direct+";\n";
 const good="api.op(dig.short,key);\nq('sha512');";
 const rows=(lines)=>lines.map(([line,family,callee='node:crypto.createHmac',conditional=false])=>({line,family,callee,conditional}));
 add('plain-registry',lang,h+pair+good,rows([[4,'HMAC-SHA256'],[5,'SHA-512','node:crypto.createHash']]));
 add('plain-bracket',lang,h+pair+"api['op'](dig['long'],key);\nq('sha256');",rows([[4,'HMAC-SHA512'],[5,'SHA-256','node:crypto.createHash']]));
 add('frozen-callable-registry',lang,h+"const dig=Object.freeze({short:'sha256'});\nconst api=Object.freeze({op:h});\n"+good,rows([[4,'HMAC-SHA256'],[5,'SHA-512','node:crypto.createHash']]));
 add('literal-selector-only',lang,h+"const dig={short:'sha256'};\nh(dig.short,key);\nq('sha512');",rows([[3,'HMAC-SHA256'],[4,'SHA-512','node:crypto.createHash']]));
 add('selector-alias-chain',lang,h+"const dig={short:'sha256'};\nconst d=dig;const selected=d;\nh(selected.short,key);\nq('sha512');",rows([[4,'HMAC-SHA256'],[5,'SHA-512','node:crypto.createHash']]));
 add('selector-alias-mutated',lang,h+"const dig={short:'sha256'};\nconst d=dig;d.short='sha512';\nh(dig.short,key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('own-free-function-capture',lang,h+"const api={op:h};\nconst seal=api.op;\nseal('sha256',key);\nq('sha512');",rows([[4,'HMAC-SHA256'],[5,'SHA-512','node:crypto.createHash']]));
 add('own-free-function-mutated',lang,h+"const api={op:h};\napi.op=opaque;const seal=api.op;\nseal('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('unknown-property',lang,h+pair+"api.op(dig[x],key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('mutation',lang,h+pair+"dig.short='sha512';\n"+good,rows([[6,'SHA-512','node:crypto.createHash']]));
 add('container-escape',lang,h+pair+"foreign(api);\n"+good,rows([[6,'SHA-512','node:crypto.createHash']]));
 add('getter',lang,h+"const dig={get short(){return 'sha256'}};\nconst api="+direct+";\n"+good,rows([[5,'SHA-512','node:crypto.createHash']]));
 add('mixed-mutable-object',lang,h+"const dig={short:'sha256',other:opaque};\nconst api="+direct+";\n"+good,rows([[5,'SHA-512','node:crypto.createHash']]));
 add('shadow-freeze',lang,h+"const Object={freeze:x=>opaque};\nconst api=Object.freeze({op:h});\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('freeze-overwrite',lang,h+"Object.freeze=opaque;\nconst api=Object.freeze({op:h});\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('freeze-namespace-alias',lang,h+"const O=Object;mutate(O);\nconst api=Object.freeze({op:h});\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('freeze-global-alias',lang,h+"const g=globalThis;mutate(g);\nconst api=Object.freeze({op:h});\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('stable-mutable-snapshot',lang,h+"let op=h;\nconst first=op;\nop=q;\nconst second=op;\nfirst('sha256',key);\nsecond('sha512');",rows([[6,'HMAC-SHA256'],[7,'SHA-512','node:crypto.createHash']]));
 add('mutable-snapshot-unknown-join',lang,h+"let op=h;\nif(flag)op=q;\nconst snapshot=op;\nsnapshot('sha256',key);\nq('sha512');",rows([[6,'SHA-512','node:crypto.createHash']]));
 add('mutable-snapshot-condition',lang,h+"let op=h;\nif(flag)op=h;\nconst snapshot=op;\nsnapshot('sha256',key);\nq('sha512');",rows([[5,'HMAC-SHA256'],[6,'SHA-512','node:crypto.createHash']]));
 add('local-service-wrapper',lang,h+"const sign=(a,k)=>h(a,k);\nconst api={sign};\napi.sign('sha256',key);\nq('sha512');",rows([[2,'HMAC-SHA256'],[5,'SHA-512','node:crypto.createHash']]));
 add('local-service-function-decl',lang,h+"function sign(a,k){return h(a,k)}\nconst api={seal:sign};\napi.seal('sha512',key);\nq('sha256');",rows([[2,'HMAC-SHA512'],[5,'SHA-256','node:crypto.createHash']]));
 add('local-service-literal-arrow',lang,h+"const api={sign:(a,k)=>h(a,k)};\napi.sign('sha256',key);\nq('sha512');",rows([[2,'HMAC-SHA256'],[4,'SHA-512','node:crypto.createHash']]));
 add('local-service-unknown-escape',lang,h+"const sign=(a,k)=>h(a,k);\nconst api={sign};\nforeign(api);\napi.sign('sha256',key);\nq('sha512');",rows([[6,'SHA-512','node:crypto.createHash']]));
 add('local-service-unknown-mutation',lang,h+"const sign=(a,k)=>h(a,k);\nconst api={sign};\napi.sign=opaque;\napi.sign('sha256',key);\nq('sha512');",rows([[6,'SHA-512','node:crypto.createHash']]));
 add('local-service-receiver',lang,h+"function sign(a,k){return this.op(a,k)}\nconst api={sign,op:h};\napi.sign('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('receiver-mutates-sibling',lang,h+"const api={op:h,change:function(){this.op=foreign}};\napi.change();\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('receiver-mutates-default-param',lang,h+"const api={op:h,change:function(a=(this.op=foreign)){}};\napi.change();\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('receiver-mutates-via-arrow',lang,h+"const api={op:h,change:function(){return ()=>this.op=foreign}};\napi.change()();\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('alias-field-assignment',lang,h+"const api={op:h};\nconst alias=api;alias.op=foreign;\napi.op('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
 add('local-service-detach',lang,h+"const sign=(a,k)=>h(a,k);\nconst api={sign};\nconst detached=api.sign;\ndetached('sha256',key);\nq('sha512');",rows([[6,'SHA-512','node:crypto.createHash']]));
 add('local-service-foreign',lang,h+"const sign=foreign;\nconst api={sign};\napi.sign('sha256',key);\nq('sha512');",rows([[5,'SHA-512','node:crypto.createHash']]));
}
for(const lang of ['mjs','mts']){
 const barrel='barrel.'+lang,entry='entry.'+lang;
 const header="import * as all from './"+barrel+"';\n";
 const suffix="all.engine.createHash('sha256');";
 for(const [name,part] of [
  ['dynamic-binding-mutation',"const selected=all[opaque];selected.createHash=foreign;\n"],
  ['dynamic-destructure-mutation',"const {[opaque]:selected}=all;selected.createHash=foreign;\n"],
  ['nested-default-escape',"const {engine=unknown}=all;foreign(engine);\n"],
  ['namespace-rest-escape',"const {...rest}=all;foreign(rest);\n"],
 ]){
  cases.push({id:name+'-'+lang,files:{[entry]:header+part+suffix,[barrel]:"export * as engine from 'node:crypto';"},expect:[],expectedIssues:["module-namespace-mutation-or-escape"]});
 }
}
const only=process.argv[2]?new Set(process.argv[2].split(',')):null;
const rows=[];
for(const c of cases){
 if(only&&!only.has(c.id))continue;
 const files=Object.entries(c.files).map(([path,source])=>({path,source,findings:scanText(source,path)}));
 const result=annotateJavaScriptProject(files);
 const hits=result.files.flatMap(f=>f.findings.flatMap((x,i)=>{
  if(!['node:crypto.createHmac','node:crypto.createHash'].includes(x.dataFlow?.resolvedCallee))return[];
  const anchor=f.boundSourceSites?.find(a=>a.ordinal===i+1);
  return[{line:anchor?.line??null,family:x.rule.name,callee:x.dataFlow.resolvedCallee,conditional:x.dataFlow.conditional}];
 })).sort((a,b)=>a.line-b.line||a.family.localeCompare(b.family));
 const observedIssues=result.issues.map(x=>x.reason);
 const ok=JSON.stringify(hits)===JSON.stringify(c.expect)&&JSON.stringify(observedIssues)===JSON.stringify(c.expectedIssues||[])&&!result.files[0].flowSummary?.limitReached;
 rows.push({id:c.id,state:ok?'pass':'fail',expected:c.expect,actual:hits,expectedIssues:c.expectedIssues||[],issues:observedIssues,limit:Boolean(result.files[0].flowSummary?.limitReached),fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex')});
}
if(only&&rows.length!==only.size)throw Error('unknown case');
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.every(r=>r.state==='pass')?0:1;

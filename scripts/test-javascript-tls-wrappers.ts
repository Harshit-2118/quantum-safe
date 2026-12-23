import assert from 'node:assert/strict';
import { analyzeJavaScriptTls, type JavaScriptTlsObservation } from '../src/lib/javascript-tls';

const tls="import * as tls from 'node:tls';\n";
const https="import https from 'node:https';\n";
const canary='LOCAL_TLS_WRAPPER_CANARY_471';
type Check={ setting:string; value:string; call?:number; providerLine?:number; column?:number; consumer?:string };
type Fixture=[id:string,title:string,source:string,checks:Check[],invoked:number,limited?:true,path?:string];
const at=(value:string,call?:number,providerLine?:number,setting='trust-chain'):Check=>({setting,value,call,providerLine});
const fixtures:Fixture[]=[
 ['TLS-NW01','two callers do not share wrapper policies',tls+'function open(ok:boolean){ return tls.connect({rejectUnauthorized:ok}); }\nopen(false);\nopen(true);',[at('unknown',undefined,2),at('disabled',3,2),at('enabled',4,2)],2],
 ['TLS-NW02','immutable arrow and invocation alias',tls+'const start=(ok:boolean)=>tls.connect({rejectUnauthorized:ok});\nconst open=start;\nopen(false);',[at('disabled',4,2)],1],
 ['TLS-NW03','immutable default and explicit override',tls+'function open(ok=true){tls.connect({rejectUnauthorized:ok});}\nopen();\nopen(false);',[at('enabled',3),at('disabled',4)],2],
 ['TLS-NW04','explicit undefined uses a safe default',tls+'const open=(ok=false)=>tls.connect({rejectUnauthorized:ok});\nopen(undefined);',[at('disabled',3)],1],
 ['TLS-NW05','null is not an omitted default',tls+'const open=(ok=false)=>tls.connect({rejectUnauthorized:ok});\nopen(null);',[at('unknown',3)],1],
 ['TLS-NW06','nested calls use outermost coordinates',tls+'function inner(x:boolean){tls.connect({rejectUnauthorized:x});}\nfunction outer(v:boolean){inner(v);}\nouter(false);',[at('disabled',4,2)],1],
 ['TLS-NW07','separate fresh factory states refine the direct provider sites',tls+'const make=(ok:boolean)=>({rejectUnauthorized:ok});\ntls.connect(make(false));\ntls.connect(make(true));',[at('disabled',undefined,3),at('enabled',undefined,4)],0],
 ['TLS-NW08','linear factory local declarations and ordered override',tls+'function make(ok:boolean){const base={rejectUnauthorized:ok}; const copy={...base,rejectUnauthorized:true}; return copy;}\ntls.connect(make(false));',[at('enabled',undefined,3)],0],
 ['TLS-NW09','unknown spread before an explicit override leaves that setting known',tls+'const make=(x:object)=>({...x,rejectUnauthorized:false});\ntls.connect(make(input));',[at('disabled',undefined,3),at('unknown',undefined,3,'ca-source')],0],
 ['TLS-NW10','late opaque spread dominates earlier literal',tls+'const make=(x:object)=>({rejectUnauthorized:false,...x});\ntls.connect(make(input));',[at('unknown',undefined,3)],0],
 ['TLS-NW11','destructured immutable parameter plus default',tls+'function open({verify=true}:{verify?:boolean}){tls.connect({rejectUnauthorized:verify});}\nopen({verify:false});\nopen({});',[at('disabled',3),at('enabled',4)],2],
 ['TLS-NW12','destructured local alias over a fresh argument',tls+'function open(opts:object){const {verify:ok}=opts; const yes=ok; tls.connect({rejectUnauthorized:yes});}\nopen({verify:false});',[at('disabled',3)],1],
 ['TLS-NW13','static local property write through the same fresh alias',tls+'function open(ok:boolean){const opts={rejectUnauthorized:ok}; const a=opts; a.rejectUnauthorized=true; tls.connect(opts);}\nopen(false);',[at('enabled',3)],1],
 ['TLS-NW14','computed property using immutable string binding',tls+'const open=(k:string,ok:boolean)=>tls.connect({[k]:ok});\nopen("rejectUnauthorized",false);',[at('disabled',3)],1],
 ['TLS-NW15','dynamic property taints an earlier policy',tls+'const open=(k:string)=>tls.connect({rejectUnauthorized:false,[k]:true});\nopen(input);',[at('unknown',3)],1],
 ['TLS-NW16','local non-native method binding is not attributed',tls+'const api={open(x:boolean){return x;}};\napi.open(false);',[],0],
 ['TLS-NW17','options getter remains unknown and never executes',tls+'const make=()=>({get rejectUnauthorized(){return false;}});\ntls.connect(make());',[at('unknown',undefined,3)],0],
 ['TLS-NW18','proxy options remain unknown',tls+'const make=(x:boolean)=>new Proxy({rejectUnauthorized:x},{});\ntls.connect(make(false));',[at('unknown',undefined,3)],0],
 ['TLS-NW19','non-immutable helper binding is not followed',tls+'let open=(x:boolean)=>tls.connect({rejectUnauthorized:x});\nopen=other;\nopen(false);',[at('unknown',undefined,2)],0],
 ['TLS-NW20','module mutation suppresses provider attribution',tls+'tls.connect=foreign;\nconst open=(x:boolean)=>tls.connect({rejectUnauthorized:x});\nopen(false);',[],0],
 ['TLS-NW21','type-only imports are not runtime provider provenance',"import type * as tls from 'node:tls';\nconst open=(x:boolean)=>tls.connect({rejectUnauthorized:x});\nopen(false);",[],0],
 ['TLS-NW22','JSDoc imports are not runtime bindings',"/** @import * as tls from 'node:tls' */\nconst open=(x)=>tls.connect({rejectUnauthorized:x});\nopen(false);",[],0,undefined,'fixture.js'],
 ['TLS-NW23','foreign package lookalike remains unattributed',"import * as tls from 'third-party-tls';\nconst open=(x:boolean)=>tls.connect({rejectUnauthorized:x});\nopen(false);",[],0],
 ['TLS-NW24','native Agent overrides a request policy only when selected',https+'const chosen=new https.Agent({rejectUnauthorized:false});\nfunction send(ok:boolean){return https.request({agent:chosen,rejectUnauthorized:ok});}\nsend(true);',[{...at('disabled',4,3),consumer:'node.https.request'},at('supplied',4,3,'agent')],1],
 ['TLS-NW25','uncalled generic declaration survives without an invocation',tls+'function never(x:boolean){tls.connect({rejectUnauthorized:x});}',[at('unknown',undefined,2)],0],
 ['TLS-NW26','several native calls keep provider locations within one root',tls+'function start(ok:boolean){\n tls.connect({rejectUnauthorized:ok});\n tls.connect({rejectUnauthorized:!ok});\n}\nstart(false);',[at('disabled',6,3),at('enabled',6,4)],2],
 ['TLS-NW27','conditional factory return is honest unknown',tls+'function make(ok:boolean){if(ok)return {rejectUnauthorized:false}; return {}; }\ntls.connect(make(true));',[at('unknown',undefined,3)],0],
 ['TLS-NW28','return from mutually recursive chain is bounded partial',tls+'function a(x:boolean){return b(x)}\nfunction b(x:boolean){return a(x)}\ntls.connect(a(false));',[at('unknown',undefined,4)],0,true],
 ['TLS-NW29','escaping local options become unknown',tls+'function run(x:boolean){const opts={rejectUnauthorized:x}; mutate(opts); tls.connect(opts);}\nrun(false);',[at('unknown',3)],1],
 ['TLS-NW30','custom hostname callback and secret fields stay closed',tls+`function run(x:string){tls.connect({servername:x,ca:x,checkServerIdentity:()=>null});}\nrun('${canary}');`,[at('present',3,2,'server-hostname'),at('custom',3,2,'ca-source'),at('custom',3,2,'hostname-check')],1],
 ['TLS-NW31','provider method alias is distinct from local receiver',tls+'const call=tls.connect;\nfunction run(x:boolean){call({rejectUnauthorized:x});}\nrun(false);',[at('disabled',4,3)],1],
 ['TLS-NW32','optional helper call is not bound',tls+'const call=(x:boolean)=>tls.connect({rejectUnauthorized:x});\ncall?.(false);',[at('unknown',undefined,2)],0],
 ['TLS-NW33','rest/spread call is unsupported without constructing a context',tls+'const run=(...xs:boolean[])=>tls.connect({rejectUnauthorized:xs[0]});\nrun(...values);',[at('unknown',undefined,2)],0],
 ['TLS-NW34','Unicode and CRLF preserve exact call and provider coordinates',tls.replace(/\n/g,'\r\n')+"const foo='😀'; const open=(v:boolean)=>tls.connect({rejectUnauthorized:v});\r\nconst x='😀'; open(false);",[{...at('disabled',3,2),column:15}],1],
 ['TLS-NW35','invalid syntax still marks partial',tls+'function run( { tls.connect({});',[],0,true],
 ['TLS-NW36','unknown Agent never inherits request-specific disabled policy',https+'function send(agent:object){https.get({agent,rejectUnauthorized:false});}\nsend(external);',[at('unknown',3,2),at('unknown',3,2,'agent')],1],
 ['TLS-NW38','stored parameterized factory result has no modeled cross-statement lifetime',tls+'const factory=(x:boolean)=>({rejectUnauthorized:x});\nconst related=factory(false);\ntls.connect(related);',[at('unknown',undefined,4)],0],
 ['TLS-NW39','stored factory escape cannot recover source options',tls+'const factory=(x:boolean)=>({rejectUnauthorized:x});\nconst related=factory(false); mutate(related);\ntls.connect(related);',[at('unknown',undefined,4)],0],
 ['TLS-NW40','unsupported conditional effects cannot preserve stale options',tls+'function make(x:boolean){const o={rejectUnauthorized:x}; flag && mutate(o); return o;}\ntls.connect(make(false));',[at('unknown',undefined,3)],0],
 ['TLS-NW41','unsupported property delete and increment taint aliases',tls+'function a(x:boolean){const o={rejectUnauthorized:x}; delete o.rejectUnauthorized; tls.connect(o); }\nfunction b(x:boolean){const o={rejectUnauthorized:x}; o.other++; tls.connect(o); }\na(false); b(false);',[at('unknown',4,2),at('unknown',4,3)],2],
 ['TLS-NW42','opaque accessor before spread cannot fix trust-chain',tls+'function make(x:boolean){const o={rejectUnauthorized:x,get effect(){return 0;}}; return {...o};}\ntls.connect(make(false));',[at('unknown',undefined,3)],0],
 ['TLS-NW43','unsafe default that could mutate another argument is not evaluated',tls+'function start(o:object, unused=external(o)){tls.connect(o); }\nstart({rejectUnauthorized:false});',[at('unknown',undefined,2)],0],
 ['TLS-NW44','shared arguments alias one contextual record',tls+'const o={rejectUnauthorized:false};\nfunction start(a:object,b:object){mutate(a); tls.connect(b); }\nstart(o,o);',[at('unknown',4,3)],1],
 ['TLS-NW45','passing provider to an opaque helper blocks attribution',tls+'function replace(n:object){n.connect=external;}\nreplace(tls); tls.connect({rejectUnauthorized:false});',[],0],
 ['TLS-NW46','one caller reaching one site twice with contradictory policies joins unknown',tls+'function leaf(x:boolean){tls.connect({rejectUnauthorized:x});}\nfunction root(){leaf(false);leaf(true);}\nroot();',[at('unknown',4,2)],1],
 ['TLS-NW47','escaped instance cannot retain context-specific native Agent authority',https+'function run(x:boolean){const a=new https.Agent({rejectUnauthorized:x}); mutate(a); https.get({agent:a});}\nrun(false);',[at('unknown',3,2,'agent'),at('unknown',3,2)],2],
 ['TLS-NW48','two callers through nested wrappers retain mapped providers and distinct policy',tls+'function leaf(x:boolean){tls.connect({rejectUnauthorized:x});}\nfunction root(x:boolean){leaf(x);leaf(x);}\nroot(false); root(true);',[at('disabled',4,2),at('enabled',4,2)],2],
 ['TLS-NW49','later local initialization provides no known option before the declaration',tls+'function start(){tls.connect({rejectUnauthorized:local}); const local=false;}\nstart();',[at('unknown',3,2)],1],
 ['TLS-NW50','unsupported helper body may mutate options before caller resumes',https+'function mutate(o:object){if(flag)o.rejectUnauthorized=true;}\nfunction make(x:boolean){const o={rejectUnauthorized:x}; mutate(o); return o;}\nhttps.get("https://example.invalid",make(false));',[at('unknown',undefined,4)],0],
 ['TLS-NW51','foreign call can mutate aliases nested inside an array and object',tls+'function make(x:boolean){const o={rejectUnauthorized:x}; const held=[{nested:o}]; mutate(held); return o;}\ntls.connect(make(false));',[at('unknown',undefined,3)],0],
 ['TLS-NW52','unsupported parameter binding cannot retain caller-owned policy',tls+'function mutate([o]:any[]){o.rejectUnauthorized=true;}\nfunction make(x:boolean){const o={rejectUnauthorized:x}; mutate([o]); return o;}\ntls.connect(make(false));',[at('unknown',undefined,4)],0],
 ['TLS-NW53','array spread can escape values constructed before a native consumer',tls+'function run(x:boolean){const o={rejectUnauthorized:x}; const packed=[o,...injected]; mutate(packed); tls.connect(o); }\nrun(false);',[at('unknown',3,2)],1],
 ['TLS-NW54','opaque call through a source-backed array omits the entire reached context',tls+'const o={rejectUnauthorized:false}; const holder=[o];\nfunction run(){opaque(holder); tls.connect(o); }\nrun();',[],0],
 ['TLS-NW55','an untracked nested array property on a source-backed object cannot hide alias escape',tls+'const o={rejectUnauthorized:false}; const holder={nested:[o]};\nfunction run(){opaque(holder); tls.connect(o); }\nrun();',[],0],




];

const run=(source:string,path='fixture.ts')=>analyzeJavaScriptTls([{path,source}]);
const setting=(o:JavaScriptTlsObservation,name:string)=>o.settings.find(s=>s.name===name)?.value;
for(const [id,title,source,checks,count,isLimited,path] of fixtures) {
  const r=run(source,path);
  assert.equal(r.limited,Boolean(isLimited),id+' limited state');
  assert.equal(r.observations.filter(o=>o.invocation).length,count,id+' invocation count');
  assert.ok(!JSON.stringify(r).includes(canary),id+' privacy canary');
  assert.deepEqual(r,run(source,path),id+' deterministic repeat');
  for(const check of checks){
    const found=r.observations.find(o=>o.invocation?.line===check.call&&
      (check.providerLine===undefined||o.line===check.providerLine)&&
      (check.consumer===undefined||o.consumer===check.consumer)&&setting(o,check.setting)===check.value);
    assert.ok(found,id+' '+check.setting+' '+check.value+' provider '+(check.providerLine??'*')+' invocation '+(check.call??'none'));
    if(check.column)assert.equal(found.invocation?.column,check.column,id+' UTF-16 column');
    if(found.invocation)assert.deepEqual(Object.keys(found.invocation).sort(),['column','line'],id+' closed invocation keys');
  }
  if(['TLS-NW16','TLS-NW20','TLS-NW21','TLS-NW22','TLS-NW23','TLS-NW35','TLS-NW45'].includes(id))assert.equal(r.observations.length,0,id+' no false attribution');
  console.log(id+' '+title);
}
const one={path:'a.ts',source:tls+'const start=(x:boolean)=>tls.connect({rejectUnauthorized:x}); start(false);'};
const two={path:'b.ts',source:'start(true);'};
const both=analyzeJavaScriptTls([one,two]),reverse=analyzeJavaScriptTls([two,one]);
assert.deepEqual(both,reverse);
assert.equal(both.observations.filter(o=>o.invocation).length,1);
assert.ok(both.observations.every(o=>o.file==='a.ts'));
console.log('TLS-NW37 same-file bindings are not shared or affected by input order');
console.log('55 Node TLS wrapper behavior cases passed');

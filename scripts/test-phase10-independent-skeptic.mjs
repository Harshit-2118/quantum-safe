// Independently predeclared source-only controls. Never execute any fixture.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.'),selection=new Set(process.argv.slice(3));
const scan=(await import(pathToFileURL(join(root,'src/lib/recovery-javascript.mjs')))).scanRecoveryJavaScript;
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')));
const {annotateJavaScriptProject:project}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')));
const {annotateScalableJavaScriptProject:scaled}=await import(pathToFileURL(join(root,'src/lib/javascript-scale-project.ts')));
const sha=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex'),rows=[];
const l="import {subtle as engine,hash as independentlyKnown} from 'node:crypto';";
const ctl="independentlyKnown('sha384',bytes);";
const digest=['webcrypto','SHA-256','digest','digest','call','source-only'];
const hmac=['webcrypto','HMAC','mac','mac-signing','call','source-only'];
const nodeDigest=['node:crypto','SHA-512','digest','digest','call','source-only'];
const config=['node:crypto','SHA-512','digest','digest-configuration','configuration','source-only'];
const keys=['provider','family','operation','role','origin','evidenceTier'];
function fact(f){return keys.map(k=>f[k])}
function optional(id,program,target,expected,options={}){if(selection.size&&!selection.has(id))return;
 const source=(options.header??l)+ctl+program; const offset=source.indexOf('/*site*/')+8; if(source.slice(offset,offset+target.length)!==target)throw Error('bad target '+id);
 const start=[...source.slice(0,offset)].length,end=start+[...target].length;let observed,overlap,control,status;
 try{const r=scan(source,options.lang??'javascript');status=r.status;observed=r.facts.filter(f=>f.start===start&&f.end===end).map(fact);overlap=r.facts.filter(f=>f.start<end&&f.end>start).map(fact);control=r.facts.filter(f=>f.family==='SHA-384'&&f.role==='digest'&&f.provider==='node:crypto').length;
 const ok=control===1&&status!=='rejected'&&(expected.length?JSON.stringify(observed)===JSON.stringify(expected):overlap.length===0);
 rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha([source,options]),expect:expected,observed,overlap,control,status});}
 catch(e){rows.push({id,state:'fail',fixtureSha256:sha([source,options]),error:e.name});}
}
for(const [ext,lang] of [['js','javascript'],['ts','typescript']]){
 const o=(name,source,target,want,opts={})=>optional(ext+'-'+name,source,target,want,{lang,...opts});
 o('optional-bound-method','const receiver=engine;/*site*/receiver?.digest(\'SHA-256\',bytes);',"receiver?.digest('SHA-256',bytes)",[digest]);
 o('optional-bound-member','const receiver=engine;/*site*/receiver.digest?.(\'SHA-256\',bytes);',"receiver.digest?.('SHA-256',bytes)",[digest]);
 o('optional-unknown-receiver','const receiver=flag?engine:foreign;/*site*/receiver?.digest(\'SHA-256\',bytes);',"receiver?.digest('SHA-256',bytes)",[]);
 o('optional-detached-member','const receiver=engine.digest;/*site*/receiver?.(\'SHA-256\',bytes);',"receiver?.('SHA-256',bytes)",[]);
 o('optional-receiver-reassigned','let receiver=engine;receiver=foreign;/*site*/receiver?.digest(\'SHA-256\',bytes);',"receiver?.digest('SHA-256',bytes)",[]);
 o('optional-receiver-member-mutated','const receiver=engine;receiver.digest=foreign;/*site*/receiver?.digest(\'SHA-256\',bytes);',"receiver?.digest('SHA-256',bytes)",[]);
 o('same-property-conditional','const methods={engine};const x=flag?methods.engine:methods.engine;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[hmac]);
 o('changed-property-conditional','const methods={engine,other:foreign};const x=flag?methods.engine:methods.other;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[]);
 o('getter-receiver','const methods={get engine(){return foreign}};const x=flag?methods.engine:methods.engine;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[]);
 o('escaped-property','const methods={engine};unknown(methods);const x=flag?methods.engine:methods.engine;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[]);
 o('computed-property-write','const methods={engine};methods[unknown]=foreign;const x=flag?methods.engine:methods.engine;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[]);
 o('reflective-property-write','const methods={engine};Reflect.set(methods,\'engine\',foreign);const x=flag?methods.engine:methods.engine;/*site*/x.sign(\'HMAC\',key,bytes);',"x.sign('HMAC',key,bytes)",[]);
 o('local-literal-wrapper','const f=(x)=>createHash(x).update(bytes).digest();/*site*/f(\'sha512\');',"f('sha512')",[nodeDigest],{header:"import {createHash,hash as independentlyKnown} from 'node:crypto';"});
 o('local-wrapper-nonterminal','const f=(x)=>createHash(x);/*site*/f(\'sha512\');',"f('sha512')",[config],{header:"import {createHash,hash as independentlyKnown} from 'node:crypto';"});
 o('local-wrapper-mixed-algo','const f=(x)=>createHash(x).update(bytes).digest();const x=flag?\'sha512\':runtimeValue;/*site*/f(x);',"f(x)",[],{header:"import {createHash,hash as independentlyKnown} from 'node:crypto';"});
 o('local-wrapper-shadow','const f=(x)=>createHash(x).update(bytes).digest();function other(f){/*site*/f(\'sha512\');}',"f('sha512')",[],{header:"import {createHash,hash as independentlyKnown} from 'node:crypto';"});
}
const sen="import {createHash as anchor} from 'node:crypto'; anchor('sha256');";
function graph(id,files,expect){if(selection.size&&!selection.has(id))return;
 const withControl={...files,'sentinel.mts':sen}; const run=(f)=>{const r=f(Object.entries(withControl).map(([path,source])=>({path,source,findings:scanText(source,path)})));const t=r.files.find(f=>f.path==='entry.cts'||f.path==='entry.mts'||f.path==='entry.d.mts'); const c=r.files.find(f=>f.path==='sentinel.mts');return {incomplete:Boolean(r.scope?.incomplete||t?.flowSummary?.project?.incomplete),issues:[...new Set(r.issues.map(x=>x.reason))].sort(),anchor:t?.boundSourceSites?.length||0,control:c?.boundSourceSites?.length||0,status:t?.status};};
 try{const observations=[run(project),run(scaled)];const ok=observations.every(q=>q.anchor===expect.anchor&&q.incomplete===expect.incomplete&&q.control===1&&(expect.issue?!q.issues.includes(expect.issue)===false:true)); rows.push({id,state:ok?'pass':'fail',fixtureSha256:sha(withControl),expect,observations});}catch(e){rows.push({id,state:'fail',fixtureSha256:sha(withControl),error:e.name});}
}
graph('declaration-overload-legal',{'entry.d.mts':"export declare function lookup(x: 'a'): string; export declare function lookup(x: 'b'): number;"},{anchor:0,incomplete:false});
graph('declaration-overload-nonfunction',{'entry.d.mts':"export declare function lookup(x:'a'):string; export declare const lookup: number;"},{anchor:0,incomplete:true,issue:'duplicate-export'});
graph('typed-import-equals-erased-missing',{'entry.cts':"import type Missing = require('./absent'); export type Record = Missing;"},{anchor:0,incomplete:false});
graph('value-import-equals-missing',{'entry.cts':"import Missing = require('./absent'); export const supplied = Missing;"},{anchor:0,incomplete:true});
graph('closed-replacement-trailing-erased-alias',{'entry.cts':"const {factory}=require('./bridge.cjs');factory('sha512');",'bridge.cts':"const {createHash}=require('node:crypto');module.exports={factory:createHash};type Diagnostic={name:string};"},{anchor:1,incomplete:false});
graph('replacement-trailing-real-write',{'entry.cts':"const {factory}=require('./bridge.cjs');factory('sha512');",'bridge.cts':"const {createHash}=require('node:crypto');module.exports={factory:createHash};module.exports.factory=unknown;"},{anchor:0,incomplete:true});
if(selection.size&&rows.length!==selection.size)throw Error('unknown selection');
console.log(JSON.stringify({suite:'phase10-independent-skeptic',count:rows.length,passed:rows.filter(x=>x.state==='pass').length,rows}));process.exitCode=rows.some(x=>x.state!=='pass')?1:0;

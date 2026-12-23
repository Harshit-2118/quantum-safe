// Independent pure virtual-path authority controls. No parser or target execution.
import assert from 'node:assert/strict';
import {JavaScriptProjectResolver} from '../src/lib/javascript-project-resolver.ts';
const records=[];
const control=(id,fn)=>{try{fn();records.push({id,state:'pass',mode:'native-node-pure-resolver'});}catch(e){records.push({id,state:'fail',mode:'native-node-pure-resolver',reason:e.code==='ERR_ASSERTION'?'expectation-mismatch':'safe-tool-error'});}};
const cases=[
 ['JS04-PURE-WORKSPACE-A',['a/main.ts','a/helper.ts','b/main.ts','b/helper.ts'],'a/main.ts','./helper','resolved','a/helper.ts'],
 ['JS04-PURE-WORKSPACE-B',['a/main.ts','a/helper.ts','b/main.ts','b/helper.ts'],'b/main.ts','./helper','resolved','b/helper.ts'],
 ['JS04-PURE-BARE-PACKAGE',['a/main.ts','a/node_modules/pkg/index.ts','b/node_modules/pkg/index.ts'],'a/main.ts','pkg','external'],
 ['JS04-PURE-PACKAGE-JSON',['main.ts','pkg/package.json','pkg/index.ts'],'main.ts','./pkg/package.json','unsupported'],
 ['JS04-PURE-BUILTIN-SPELLING',['main.ts','crypto.ts'],'main.ts','node:crypto','external'],
 ['JS04-PURE-LOCAL-LOOKALIKE',['main.ts','crypto.ts'],'main.ts','./crypto.ts','resolved','crypto.ts'],
 ['JS04-PURE-MISSING-ANCHOR',['helper.ts'],'main.ts','./helper.ts','missing'],
 ['JS04-PURE-UNADMITTED-PACKAGE',['main.ts'],'main.ts','unrelated','external'],
 ['JS04-PURE-CROSS-ROOT-ESCAPE',['a/main.ts','b/helper.ts'],'a/main.ts','../../b/helper.ts','unsupported'],
 ['JS04-PURE-PACKAGE-ALIAS',['main.ts','pkg.ts'],'main.ts','#pkg','unsupported'],
 ['JS04-PURE-CONTROL-PATH',['main.ts','pkg.ts'],'main.ts','./pkg.ts\u0000','unsupported'],
 ['JS04-PURE-EMITTED-SOURCE-COLLISION',['main.mts','lib.mts','lib.mjs'],'main.mts','./lib.mjs','ambiguous'],
 ['JS04-PURE-DECLARATION-ONLY',['main.ts','lib.d.ts'],'main.ts','./lib.js','missing'],
 ['JS04-PURE-INVALID-UNICODE-SURROGATE',['main.ts','bad\uD800.ts'],'main.ts','./bad\uD800.ts','unsupported'],
];
for(const [id,paths,from,spec,status,path] of cases){
 control(id,()=>assert.deepEqual(new JavaScriptProjectResolver(paths).resolve(from,spec),path?{status,path}:{status}));
}
control('JS04-PURE-ORDER-INVARIANT',()=>{
 const paths=['a/main.mts','a/helper.mts','b/helper.mjs','a/extra.ts'];
 const a=new JavaScriptProjectResolver(paths),b=new JavaScriptProjectResolver([...paths].reverse());
 for(const spec of ['./helper.mjs','./missing.mjs','../b/helper.mjs','node:crypto','../outside/unknown.ts'])assert.deepEqual(a.resolve('a/main.mts',spec),b.resolve('a/main.mts',spec));
});
control('JS04-PURE-CACHE-BUDGET',()=>{
 const resolver=new JavaScriptProjectResolver(['main.mts','helper.mts']);
 const first=resolver.resolve('main.mts','./helper.mjs');assert.equal(first.status,'resolved');
 for(let i=0;i<511;i++)assert.equal(resolver.resolve('main.mts','./missing'+i+'.mjs').status,'missing');
 assert.equal(resolver.resolve('main.mts','./beyond.mjs').status,'budget');
 assert.deepEqual(resolver.resolve('main.mts','./helper.mjs'),first);
});
control('JS04-PURE-AWAITED-ONLY-EXPLICIT',()=>{
 const r=new JavaScriptProjectResolver(['main.mts','helper.mts','helper.cjs']);
 assert.equal(r.resolveAwaitedLiteral('main.mts','./helper.mjs').status,'resolved');
 assert.equal(r.resolveAwaitedLiteral('main.mts','./helper').status,'unsupported');
 assert.equal(r.resolveAwaitedLiteral('main.mts','./helper.cjs').status,'unsupported');
});
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:'fieldproof04-pure-authority-v1',summary,records,nativeParserCredit:0},null,2));
if(summary.fail)process.exitCode=1;

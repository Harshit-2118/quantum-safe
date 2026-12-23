// Pure pathname authority only. No TypeScript parser or target code execution.
import assert from 'node:assert/strict';
import {JavaScriptProjectResolver} from '../src/lib/javascript-project-resolver.ts';
const cases=[
 ['awaited-explicit-mjs',['app.mjs','helper.mjs'],'app.mjs','./helper.mjs','resolved','helper.mjs'],
 ['awaited-emitted-mts',['app.mts','helper.mts'],'app.mts','./helper.mjs','resolved','helper.mts'],
 ['awaited-emitted-ts',['app.ts','helper.ts'],'app.ts','./helper.js','resolved','helper.ts'],
 ['awaited-explicit-ts',['app.ts','helper.ts'],'app.ts','./helper.ts','resolved','helper.ts'],
 ['awaited-parent-local',['nested/app.mts','helper.mts'],'nested/app.mts','../helper.mjs','resolved','helper.mts'],
 ['awaited-missing',['app.mts'],'app.mts','./helper.mjs','missing'],
 ['awaited-conflict',['app.mts','helper.mts','helper.mjs'],'app.mts','./helper.mjs','ambiguous'],
 ['awaited-js-counterpart-conflict',['app.ts','helper.ts','helper.js'],'app.ts','./helper.js','ambiguous'],
 ['awaited-js-tsx-conflict',['app.ts','helper.ts','helper.tsx'],'app.ts','./helper.js','ambiguous'],
 ['awaited-cjs-excluded',['app.mjs','helper.cjs'],'app.mjs','./helper.cjs','unsupported'],
 ['awaited-cts-excluded',['app.mjs','helper.cts'],'app.mjs','./helper.cts','unsupported'],
 ['awaited-tsx-excluded',['app.mjs','helper.tsx'],'app.mjs','./helper.js','unsupported'],
 ['awaited-declaration-excluded',['app.ts','helper.d.ts'],'app.ts','./helper.d.ts','unsupported'],
 ['awaited-bare-package',['app.ts','crypto.ts'],'app.ts','crypto','unsupported'],
 ['awaited-provider-package',['app.ts'],'app.ts','node:crypto','unsupported'],
 ['awaited-path-alias',['app.ts','helper.ts'],'app.ts','@/helper.js','unsupported'],
 ['awaited-extensionless',['app.ts','helper.ts'],'app.ts','./helper','unsupported'],
 ['awaited-directory',['app.ts','lib/index.ts'],'app.ts','./lib','unsupported'],
 ['awaited-absolute',['app.ts','helper.ts'],'app.ts','/helper.ts','unsupported'],
 ['awaited-root-escape',['app.ts','helper.ts'],'app.ts','../helper.ts','unsupported'],
 ['awaited-intermediate-escape',['nested/app.ts','helper.ts'],'nested/app.ts','../../nested/../helper.ts','unsupported'],
 ['awaited-percent',['app.ts','helper.ts'],'app.ts','./he%6cper.ts','unsupported'],
 ['awaited-query',['app.ts','helper.ts'],'app.ts','./helper.ts?query','unsupported'],
 ['awaited-fragment',['app.ts','helper.ts'],'app.ts','./helper.ts#fragment','unsupported'],
 ['awaited-backslash',['app.ts','helper.ts'],'app.ts','.\\helper.ts','unsupported'],
 ['awaited-null',['app.ts','helper.ts'],'app.ts',null,'unsupported'],
 ['awaited-nonstring',['app.ts','helper.ts'],'app.ts',7,'unsupported'],
 ['awaited-missing-source',['helper.ts'],'app.ts','./helper.ts','missing'],
 ['awaited-exact-duplicate-admission',['app.ts','helper.ts','helper.ts'],'app.ts','./helper.ts','ambiguous'],
 ['awaited-case-collision',['app.ts','helper.ts','Helper.ts'],'app.ts','./helper.ts','ambiguous'],
 ['awaited-noncanonical-admission',['app.ts','./helper.ts'],'app.ts','./helper.ts','unsupported'],
 ['awaited-invalid-type-admission',['app.ts','helper.ts',null],'app.ts','./helper.ts','unsupported'],
 ['awaited-too-many-paths',Array.from({length:129},(_,i)=>'f'+i+'.ts'),'f0.ts','./f1.ts','budget'],
];
const records=[];
for(const [id,paths,from,specifier,status,path] of cases){
 const actual=new JavaScriptProjectResolver(paths).resolveAwaitedLiteral(from,specifier);
 assert.deepEqual(actual,path?{status,path}:{status},id);records.push({id:'DEPTH-M2-RES-'+id,state:'pass',fidelity:'pure-bounded-resolver'});
}
// Case collisions and invalid normalized alias admission are fail-closed
// for the unchanged legacy entrypoint too (which has no dynamic-import switch).
for(const [id,paths,status] of [
 ['legacy-case-collision',['main.ts','x.ts','X.ts'],'ambiguous'],
 ['legacy-duplicate-admission',['main.ts','x.ts','x.ts'],'ambiguous'],
 ['legacy-invalid-normalized',['main.ts','x.ts','./x.ts'],'unsupported']
]){
 assert.deepEqual(new JavaScriptProjectResolver(paths).resolve('main.ts','./x.ts'),{status},id);
 records.push({id:'DEPTH-M2-RES-'+id,state:'pass',fidelity:'pure-bounded-resolver'});
}
const cap=new JavaScriptProjectResolver(['main.mts']);
for(let i=0;i<512;i++)assert.equal(cap.resolveAwaitedLiteral('main.mts','./absent'+i+'.mjs').status,'missing');
assert.equal(cap.resolveAwaitedLiteral('main.mts','./last.mjs').status,'budget');
records.push({id:'DEPTH-M2-RES-budget-at-513',state:'pass',fidelity:'pure-bounded-resolver'});
// Oversized admission must be refused before even enumerating array entries.
let oversizedReads=0;
const oversized=new Proxy(new Array(129),{get(target,key,receiver){if(key!=="length")oversizedReads++;return Reflect.get(target,key,receiver);}});
const oversizedResolver=new JavaScriptProjectResolver(oversized);
assert.deepEqual(oversizedResolver.resolveAwaitedLiteral("main.mts","./helper.mjs"),{status:"budget"});
assert.equal(oversizedReads,0,"oversized input must not be enumerated");
records.push({id:"DEPTH-M2-RES-oversized-no-enumeration",state:"pass",fidelity:"pure-bounded-resolver"});
console.log(JSON.stringify({records,summary:{pass:records.length,fail:0,skip:0},nativeParserCredit:0,experimentalIntegrationDefault:'disabled'}));

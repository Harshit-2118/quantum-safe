import assert from 'node:assert/strict';
import {JavaScriptProjectResolver} from '../src/lib/javascript-project-resolver.ts';
import {classifyNodeApi,isNodeAdaptableCallback} from '../src/lib/crypto-api.ts';
const cases=[
 ['mts emitted',['app.mts','dep.mts'],'app.mts','./dep.mjs','resolved','dep.mts'],
 ['cts emitted',['app.cjs','dep.cts'],'app.cjs','./dep.cjs','resolved','dep.cts'],
 ['exact mts',['app.mts','dep.mts'],'app.mts','./dep.mts','resolved','dep.mts'],
 ['exact cjs',['app.cjs','dep.cjs'],'app.cjs','./dep.cjs','resolved','dep.cjs'],
 ['conflicting emitted mts',['app.mts','dep.mjs','dep.mts'],'app.mts','./dep.mjs','ambiguous'],
 ['conflicting emitted cts',['app.cjs','dep.cjs','dep.cts'],'app.cjs','./dep.cjs','ambiguous'],
 ['conflicting emitted js',['app.ts','dep.js','dep.ts'],'app.ts','./dep.js','ambiguous'],
 ['missing cts',['app.cjs','dep.mts'],'app.cjs','./dep.cjs','missing'],
 ['wrong source suffix',['app.mts','dep.cts'],'app.mts','./dep.mjs','missing'],
 ['type declaration only',['app.mts','dep.d.mts'],'app.mts','./dep.mjs','missing'],
 ['directory',['app.ts','lib/index.ts'],'app.ts','./lib','resolved','lib/index.ts'],
 ['ambiguous suffix',['app.ts','dep.ts','dep.js'],'app.ts','./dep','ambiguous'],
 ['explicit root escape',['app.ts','dep.ts'],'app.ts','../root/dep','unsupported'],
 ['intermediate root escape',['lib/app.ts','dep.ts'],'lib/app.ts','../../lib/../dep','unsupported'],
 ['backslash',['app.ts','dep.ts'],'app.ts','.\\dep','unsupported'],
 ['percent',['app.ts','dep.ts'],'app.ts','./dep%2Ets','unsupported'],
 ['external',['app.ts'],'app.ts','node:crypto','external'],
 ['alias',['app.ts'],'app.ts','@/dep','unsupported'],
];
const records=[];
for(const [name,paths,from,specifier,status,path] of cases) {
 const actual=new JavaScriptProjectResolver(paths).resolve(from,specifier);
 assert.deepEqual(actual,path?{status,path}:{status},name);
 records.push({behavior:name,state:'pass',fidelity:'pure-resolver'});
}
for(const c of ['generateKeyPair','scrypt','pbkdf2','hkdf']){assert.equal(isNodeAdaptableCallback(c),true);records.push({behavior:'recognized-callback-'+c,state:'pass',fidelity:'pure-classifier'})}
for(const c of ['generateKeyPairSync','scryptSync','pbkdf2Sync','hkdfSync','sign','verify','createHash','custom','__proto__']){assert.equal(isNodeAdaptableCallback(c),false);records.push({behavior:'rejected-callback-'+c,state:'pass',fidelity:'pure-classifier'})}
for(const c of ['sign','verify','createSign','createVerify']){assert.equal(classifyNodeApi(c,undefined)?.algorithmStatus,'unresolved-key-type');records.push({behavior:'generic-signature-'+c,state:'pass',fidelity:'pure-classifier'})}
console.log(JSON.stringify({records,summary:{pass:records.length,fail:0,skip:0},nativeParserCredit:0}));

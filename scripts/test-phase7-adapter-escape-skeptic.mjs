// Independent internal review of promisify fixed-parameter key generation.
// All sources are inert snippets. No target code/maps/providers are executed.
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]),only=new Set(process.argv.slice(3));
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(join(root,'src/lib/recovery-javascript.mjs')).href);
const i="import {generateKeyPair as raw} from 'node:crypto'; import {promisify as lift} from 'node:util'; ";
const call="g('ed25519')", base=`const g=lift(raw); ${call};`;
const tests=[
 ['adapter-positive',i+base,'positive',call],
 ['adapter-custom-property',i+"raw[lift.custom]=fake;"+base,'negative',call],
 ['adapter-symbol-property',i+"raw[Symbol.for('nodejs.util.promisify.custom')]=fake;"+base,'negative',call],
 ['adapter-escape-direct',i+"unknown(raw);"+base,'negative',call],
 ['adapter-escape-alias',i+"const alias=raw;unknown(alias);"+base,'negative',call],
 ['adapter-escape-object-inline',i+"unknown({raw});"+base,'negative',call],
 ['adapter-escape-object-alias',i+"const carrier={value:raw};unknown(carrier);"+base,'negative',call],
 ['adapter-mutation-callee',i+"function alter(f){f[lift.custom]=evil;}alter(raw);"+base,'negative',call],
 ['direct-call-with-mutable-custom-property',i+"unknown(raw);raw('ed25519',cb);",'positive',"raw('ed25519',cb)"],
 ['adapter-shadowed-import',i+"function f(lift){const g=lift(raw);g('ed25519');}",'negative',call],
 ['adapter-namespace-escape',"const crypto=require('node:crypto');const util=require('node:util');unknown(crypto);const g=util.promisify(crypto.generateKeyPair);g('ed25519');",'negative',call],
 ['adapter-foreign-owner',"import {generateKeyPair as raw} from 'node:crypto'; import {promisify as lift} from 'foreign-util';"+base,'negative',call],
];
const results=[];
for(const [id,source,kind,selector] of tests){if(only.size&&!only.has(id))continue;
 const r=scan(source,'javascript');const site=r.facts.filter(f=>f.operation==='key-generation'&&f.provider==='node:crypto'&&Array.from(source).slice(f.start,f.end).join('')===selector);
 const good=['parsed','partial'].includes(r.status)&&(kind==='positive'?site.length===1&&site[0].family==='Ed25519'&&site[0].evidenceTier==='source-only':site.length===0);
 results.push({id,kind,status:r.status,state:good?'pass':'fail',observed:site.map(x=>[x.provider,x.family,x.operation,x.evidenceTier]),reasons:r.reasons});
}
if(!results.length||only.size&&only.size!==results.length)throw Error('invalid case selection');
console.log(JSON.stringify({suite:'phase7-adapter-escape-skeptic',pass:results.filter(x=>x.state==='pass').length,fail:results.filter(x=>x.state==='fail').length,tests:results}));
if(results.some(x=>x.state!=='pass'))process.exitCode=1;

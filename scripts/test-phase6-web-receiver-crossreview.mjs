// Separate post-exposure independent receiver identity controls.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const p="import {webcrypto as engine} from 'node:crypto';";
const cases=[
 ['property',p+"engine.subtle.digest('SHA-512',data);","engine.subtle.digest('SHA-512',data)",true],
 ['computed',p+"engine['subtle']['digest']('SHA-512',data);","engine['subtle']['digest']('SHA-512',data)",true],
 ['parenthesized',p+"(engine.subtle).digest('SHA-512',data);","(engine.subtle).digest('SHA-512',data)",true],
 ['parenthesized-member',p+"(engine.subtle.digest)('SHA-512',data);","(engine.subtle.digest)('SHA-512',data)",true],
 ['receiver-alias',p+"const selected=engine.subtle;selected.digest('SHA-512',data);","selected.digest('SHA-512',data)",true],
 ['receiver-factory',p+"const selected=()=>engine.subtle;selected().digest('SHA-512',data);","selected().digest('SHA-512',data)",true],
 ['bare-method',p+"const bare=engine.subtle.digest;bare('SHA-512',data);","bare('SHA-512',data)",false],
 ['escaped-bare',p+"const bare=engine.subtle.digest;leak(bare);bare('SHA-512',data);","bare('SHA-512',data)",false],
 ['destructured-method',p+"const {digest:f}=engine.subtle;f('SHA-512',data);","f('SHA-512',data)",false],
 ['wrapper-method',p+"const get=()=>engine.subtle.digest;get()('SHA-512',data);","get()('SHA-512',data)",false],
 ['object-method',p+"const holder={digest:engine.subtle.digest};holder.digest('SHA-512',data);","holder.digest('SHA-512',data)",false],
 ['mutated-receiver',p+"const selected=engine.subtle;selected.digest=alien;selected.digest('SHA-512',data);","selected.digest('SHA-512',data)",false],
 ['provider-shadow',p+"function f(engine){engine.subtle.digest('SHA-512',data)}","engine.subtle.digest('SHA-512',data)",false],
 ['wrong-origin',p.replace('node:crypto','fictional-runtime')+"engine.subtle.digest('SHA-512',data);","engine.subtle.digest('SHA-512',data)",false]
];
const tests=[];
for(const [id,source,call,want] of cases){
 const r=scan(source,'javascript');
 const facts=r.facts.filter(f=>Array.from(source).slice(f.start,f.end).join('')===call);
 const pass=want?facts.length===1&&facts[0].provider==='webcrypto'&&facts[0].operation==='digest'&&facts[0].family==='SHA-512'&&facts[0].role==='digest'&&facts[0].evidenceTier==='source-only':facts.length===0;
 tests.push({id,status:pass?'pass':'fail',count:facts.length,reason:r.reasons,sha256:createHash('sha256').update(source).digest('hex')});
}
console.log(JSON.stringify({tests,pass:tests.filter(x=>x.status==='pass').length,total:tests.length}));
process.exitCode=tests.some(x=>x.status==='fail')?1:0;

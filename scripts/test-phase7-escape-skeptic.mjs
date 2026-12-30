// Post-exposure independent skeptic: potential execution order and escaped
// closures must not launder an admitted receiver through a newly resolved copy.
// Inert strings only; no target execution.
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const [rootArg='.',...only]=process.argv.slice(2),root=resolve(rootArg);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const sha=x=>createHash('sha256').update(x).digest('hex'),rows=[],selected=new Set(only);
const hash='import {createHash} from "node:crypto";const h=createHash("sha384");',
 cp='const c=h.copy();\nc.digest();',web='import {webcrypto as wc} from "node:crypto";const r=wc.subtle;',
 digest='\nr.digest("SHA-384",data);';
const cases=[
 ['copy-async-await',hash+'async function escape(){unknown(h)};await escape();'+cp,'c.digest()',false,'node:crypto'],
 ['copy-async-direct',hash+'async function escape(){unknown(h)};escape();'+cp,'c.digest()',false,'node:crypto'],
 ['copy-opaque-arrow',hash+'unknown(()=>unknown(h));'+cp,'c.digest()',false,'node:crypto'],
 ['copy-opaque-named',hash+'function cb(){unknown(h)};unknown(cb);'+cp,'c.digest()',false,'node:crypto'],
 ['copy-constructor-capture',hash+'new Receiver(()=>unknown(h));'+cp,'c.digest()',false,'node:crypto'],
 ['copy-promise-capture',hash+'await Promise.resolve().then(()=>unknown(h));'+cp,'c.digest()',false,'node:crypto'],
 ['copy-foreach-capture',hash+'[1].forEach(()=>unknown(h));'+cp,'c.digest()',false,'node:crypto'],
 ['copy-conditional-capture',hash+'unknown(flag?()=>unknown(h):()=>0);'+cp,'c.digest()',false,'node:crypto'],
 ['copy-uninvoked-callback',hash+'const cb=()=>unknown(h);'+cp,'c.digest()',true,'node:crypto'],
 ['copy-before-escape',hash+'const c=h.copy();unknown(h);\nc.digest();','c.digest()',true,'node:crypto'],
 ['copy-sync-wrapper',hash+'function cb(){unknown(h)};cb();'+cp,'c.digest()',false,'node:crypto'],
 ['copy-unrelated-callback',hash+'unknown(()=>unknown(other));'+cp,'c.digest()',true,'node:crypto'],
 ['web-async-await',web+'async function escape(){unknown(r)};await escape();'+digest,'r.digest("SHA-384",data)',false,'webcrypto'],
 ['web-async-direct',web+'async function escape(){unknown(r)};escape();'+digest,'r.digest("SHA-384",data)',false,'webcrypto'],
 ['web-uninvoked-async',web+'async function escape(){unknown(r)};'+digest,'r.digest("SHA-384",data)',true,'webcrypto'],
 ['web-generator-next',web+'function* escape(){unknown(r);yield 1};const g=escape();g.next();'+digest,'r.digest("SHA-384",data)',false,'webcrypto'],
 ['web-generator-opaque',web+'function* escape(){unknown(r);yield 1};const g=escape();unknown(g);'+digest,'r.digest("SHA-384",data)',false,'webcrypto'],
 ['web-before-callback',web+digest+'unknown(()=>unknown(r));','r.digest("SHA-384",data)',true,'webcrypto'],
 ['web-unrelated-async',web+'async function escape(){const r=other;unknown(r)};await escape();'+digest,'r.digest("SHA-384",data)',true,'webcrypto']
];
for(const language of ['javascript','typescript'])for(const [name,source,call,positive,provider] of cases){
 const id=name+'-'+language;if(selected.size&&!selected.has(id))continue;
 const r=scan(source,language),start=[...source.slice(0,source.indexOf(call))].length,end=start+[...call].length;
 const at=r.facts.filter(x=>x.start<end&&x.end>start);
 let ok=!r.reasons.some(x=>['syntax-error','node-cap','parser-or-analysis-limit','binding-resolution-cap'].includes(x))&&r.status!=='rejected';
 if(provider==='node:crypto')ok=ok&&r.facts.some(x=>x.provider==='node:crypto'&&x.family==='SHA-384'&&x.role==='digest-configuration');
 if(positive)ok=ok&&at.length===1&&at[0].provider===provider&&at[0].family==='SHA-384'&&at[0].operation==='digest'&&at[0].role==='digest'&&at[0].start===start&&at[0].end===end;
 else ok=ok&&at.length===0;
 rows.push({id,kind:positive?'positive':'uncertainty',fixtureSha256:sha(source),state:ok?'pass':'fail',observed:{status:r.status,reasons:r.reasons,target:at.map(x=>({family:x.family,operation:x.operation,provider:x.provider,role:x.role,start:x.start,end:x.end})),factoryControl:provider==='node:crypto'?r.facts.some(x=>x.role==='digest-configuration'):null}});
}
if(selected.size!==0&&rows.length!==selected.size)throw Error('unknown case selection');
for(const row of rows)console.log(JSON.stringify(row));
process.exitCode=rows.length&&rows.every(x=>x.state==='pass')?0:1;

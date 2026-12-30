// Post-first-look JOSE receiver escape controls, no target execution.
import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const [rootArg='.',...only]=process.argv.slice(2),root=resolve(rootArg);
const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const {analyzeJoseDeclarations}=await import(pathToFileURL(resolve(root,'src/lib/advanced-jose.mjs')));
const sha=x=>createHash('sha256').update(x).digest('hex'),rows=[],selected=new Set(only);
const start="import {SignJWT} from 'jose';const r=new SignJWT(payload).setProtectedHeader({alg:'HS256'});";
const variants=[
 ['none','',true],['callback','unknown(()=>unknown(r));',false],['named-callback','function leak(){unknown(r)};unknown(leak);',false],
 ['async-await','async function leak(){unknown(r)};await leak();',false],['async-direct','async function leak(){unknown(r)};leak();',false],
 ['direct','unknown(r);',false],['uninvoked','const leak=()=>unknown(r);',true],
 ['unrelated','unknown(()=>unknown(other));',true]
];
for(const language of ['javascript','typescript'])for(const [name,mid,wanted] of variants){
 const id='jose-'+name+'-'+language;if(selected.size&&!selected.has(id))continue;
 const source=start+mid+'\nr.sign(key);',r=scan(source,language),a=analyzeJoseDeclarations([{ordinal:1,path:'entry.'+(language==='typescript'?'ts':'js'),source}]);
 const i=source.indexOf('r.sign(key)'),j=i+'r.sign(key)'.length,target=r.facts.filter(f=>f.start<j&&f.end>i);
 const config=r.facts.filter(f=>f.provider==='jose'&&f.operation==='configuration'&&f.role==='signature-configuration').length;
 const advancedSigns=a.rows[0].facts.filter(x=>x.operation==='signing').length;
 const ok=wanted?target.length===1&&target[0].provider==='jose'&&target[0].operation==='signing'&&target[0].start===i&&target[0].end===j:target.length===0;
 const state=ok&&config===2?'pass':ok?'partial':'fail';
 rows.push({id,kind:wanted?'positive':'uncertainty',fixtureSha256:sha(source),state,observed:{status:r.status,reasons:r.reasons,target:target.map(f=>({provider:f.provider,family:f.family,operation:f.operation,start:f.start,end:f.end})),config,advancedSigns}});
}
if(selected.size!==0&&rows.length!==selected.size)throw Error('unknown case');
for(const row of rows)console.log(JSON.stringify(row));
process.exitCode=rows.length&&rows.every(x=>x.state==='pass')?0:1;

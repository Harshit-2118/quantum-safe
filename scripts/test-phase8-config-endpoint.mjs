// Distinct synthetic measuring controls; no target or cryptographic operation executed.
import {createHash} from 'node:crypto';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]??new URL('..',import.meta.url).pathname);
const {scanConfigurationProof:cfg}=await import(pathToFileURL(resolve(root,'src/lib/configproof-analyzer.mjs')));
const {scanRecoveryJavaScript:src}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const C="import {pbkdf2Sync as derive} from 'node:crypto';";
const cp=(s,a,b)=>Array.from(s).slice(a,b).join('');
const selected=process.argv[3]?new Set(process.argv[3].split(',')):null,rows=[];
function check(id,s,expected,fn){
 if(selected&&!selected.has(id))return;
 let x;try{x=fn()}catch(e){x={ok:false,error:e.name}}
 rows.push({id,test:id,expected,observed:JSON.stringify(x),state:x.ok?'pass':'fail',mode:'synthetic',fixtureSha256:createHash('sha256').update(JSON.stringify(s)).digest('hex')});
}
const view=(s,r)=>({status:r.status,reasons:r.reasons,facts:r.facts.map(f=>[f.category,f.completeness,createHash('sha256').update(cp(s,f.configStart,f.configEnd)).digest('hex'),f.relation])});
const named=(s,r,call,category,selector,completeness)=>r.facts.filter(f=>cp(s,f.start,f.end)===call&&f.category===category&&cp(s,f.configStart,f.configEnd)===selector&&f.completeness===completeness);
{
 const call="derive(password,salt,1024,32,'sha512')",s=C+call+';';
 check('28-13',s,'three exact configuration selectors on one native KDF call remain three config facts, not three operations',()=>{const a=cfg(s,'javascript'),b=src(s,'javascript');return {ok:a.status==='parsed'&&a.facts.length===3&&named(s,a,call,'iterations','1024','explicit').length===1&&named(s,a,call,'key-length','32','explicit').length===1&&named(s,a,call,'hash-selector',"'sha512'",'explicit').length===1&&b.facts.length===1&&b.facts[0].operation==='kdf'&&b.facts[0].origin==='call',config:view(s,a),nativeOperationCount:b.facts.length}});
}
{
 const call="derive(p,s,1750,32,'sha512')",bad="fake(p,s,1750,32,'sha512')",s=C+"import {pbkdf2Sync as fake} from 'foreign';"+call+';'+bad+';';
 check('28-14',s,'same selector geometry and values with different provider must not gain independent configuration endpoint credit',()=>{const a=cfg(s,'javascript'),b=src(s,'javascript');return {ok:a.status==='parsed'&&a.facts.length===3&&named(s,a,call,'iterations','1750','explicit').length===1&&!a.facts.some(f=>cp(s,f.start,f.end)===bad)&&b.facts.length===1,config:view(s,a),nativeOperationCount:b.facts.length}});
}
{
 const call="derive(p,s,2500,64,'sha512')",s="import {derive} from './provider.ts';"+call+';',provider="export {pbkdf2Sync as derive} from 'node:crypto';";
 check('28-15',[s,provider],'admitted TS module-aware config endpoint keeps bounded project state and exact selector; isolated source worker does not establish cross-file operation',()=>{const a=cfg(s,'typescript',{mode:'project',modulePath:'entry.ts',moduleSources:new Map([['entry.ts',s],['provider.ts',provider]])}),b=src(s,'typescript');return {ok:a.status==='partial'&&a.reasons.includes('project-bounded')&&a.facts.length===3&&named(s,a,call,'iterations','2500','explicit').length===1&&!b.facts.length,config:view(s,a),isolatedOperationCount:b.facts.length}});
}
{
 const call="derive(password,salt,opaque,32,'sha512')",s=C+call+';';
 check('28-16',s,'unknown iteration source remains uncertain without suppressing known key-length/hash settings or native KDF invocation',()=>{const a=cfg(s,'javascript'),b=src(s,'javascript');return {ok:a.status==='parsed'&&a.facts.length===3&&named(s,a,call,'iterations','opaque','uncertain').length===1&&named(s,a,call,'key-length','32','explicit').length===1&&named(s,a,call,'hash-selector',"'sha512'",'explicit').length===1&&b.facts.length===1&&b.facts[0].operation==='kdf',config:view(s,a),nativeOperationCount:b.facts.length}});
}
if(selected&&selected.size!==rows.length)throw Error('selection mismatch');
console.log(JSON.stringify({tests:rows,counts:Object.fromEntries(['pass','fail'].map(s=>[s,rows.filter(x=>x.state===s).length]))}));
process.exitCode=rows.some(x=>x.state!=='pass')?1:0;

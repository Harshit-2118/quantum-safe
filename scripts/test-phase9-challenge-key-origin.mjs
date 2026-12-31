/** Separately named post-exposure semantic adjudication. Frozen generic-HMAC endpoint unchanged. */
import {readFileSync,writeFileSync} from 'node:fs';import {createHash} from 'node:crypto';import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';
const [rootPath,fixturePath,sealPath,outPath]=process.argv.slice(2),root=resolve(rootPath),sha=x=>createHash('sha256').update(x).digest('hex');
const bytes=readFileSync(fixturePath), seal=JSON.parse(readFileSync(sealPath));if(sha(bytes)!==seal.sha256)throw Error('seal');
const {collectRecoveryFacts}=await import(pathToFileURL(resolve(root,'src/lib/recovery-inventory.mjs')));
const cases=JSON.parse(bytes).filter(c=>c.structure==='key-origin'&&c.role==='HMAC sign');if(cases.length!==16)throw Error('population');
const rows=[];
for(const c of cases){
 const input=Object.entries(c.files).map(([path,source],i)=>{if(sha(source)!==c.hashes[path])throw Error('source digest');return {id:c.id+'-'+i,path,source,group:c.id};});
 const src=c.files[c.target];
 // The source proof is the same lexical immutable derivedKey import in all variants;
 // the final sign dictionary intentionally names a different hash.
 if(!src.includes("const derivedKey=await ")||!src.includes(".subtle.importKey('raw',material,{name:'HMAC',hash:'SHA-256'},false,['sign'])")||!src.includes("{name:'HMAC',hash:'SHA-512'}, derivedKey, data"))throw Error('typed source proof lost');
 for(const mode of ['project','isolated']){
  const r=await collectRecoveryFacts(mode==='project'?input:input.filter(x=>x.path===c.target),{mode}),f=r.files.find(x=>x.path===c.target),facts=f.facts.filter(x=>x.start===c.expected.start&&x.end===c.expected.end);
  const typed={...c.expected,family:'HMAC-SHA256'}, exact=facts.filter(x=>Object.entries(typed).every(([k,v])=>x[k]===v)),generic=facts.filter(x=>Object.entries(c.expected).every(([k,v])=>x[k]===v));
  const contrary=facts.filter(x=>x.family==='HMAC-SHA512'||c.state!=='positive'&&x.provider==='webcrypto'||c.state==='positive'&&!['HMAC','HMAC-SHA256'].includes(x.family));
  rows.push({id:c.id,mode,truth:c.state,typed:exact.length,generic:generic.length,contrary:contrary.length,status:f.status,reportDigest:sha(JSON.stringify(r))});
 }
}
writeFileSync(outPath,rows.map(x=>JSON.stringify(x)).join('\n')+'\n',{flag:'wx'});
const summary=Object.fromEntries(['project','isolated'].map(mode=>{const rr=rows.filter(x=>x.mode===mode);return[mode,{eligible:rr.filter(x=>x.truth==='positive').length,typed:rr.filter(x=>x.truth==='positive'&&x.typed===1).length,generic:rr.filter(x=>x.truth==='positive'&&x.generic===1).length,contrary:rr.reduce((n,x)=>n+x.contrary,0)}]}));
console.log(JSON.stringify(summary));process.exitCode=rows.some(x=>x.contrary)?1:0;

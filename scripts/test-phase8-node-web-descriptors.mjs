// Static test fixtures only. No specimen or crypto operation is executed.
import assert from 'node:assert/strict';
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const p="import {subtle as s} from 'node:crypto';\n",d="const selection={a:{name:'HMAC',hash:'SHA-512'},b:{name:'HMAC',hash:{name:'SHA-384'}},c:{name:'HMAC',hash:'SHA-256'}};\n", calls="s.generateKey(selection.a,false,use);s.generateKey(selection['b'],false,use);s.generateKey(selection.c,false,use);";
const good=['HMAC-SHA512','HMAC-SHA384','HMAC-SHA256'],generic=['Key API','Key API','Key API'];
const rows=[];function test(id,fn){try{const observed=fn();rows.push({id,observed,state:'pass'})}catch(e){rows.push({id,observed:e.message.slice(0,250),state:'fail'})}}
function check(id,src,expected,lang='javascript',opts={}){test(id,()=>{const r=scan(src,lang,opts),f=r.facts.filter(x=>['key-generation','mac'].includes(x.operation));assert.deepEqual(f.map(x=>x.family),expected);assert(f.every(x=>x.provider==='webcrypto'&&x.evidenceTier==='source-only'&&x.uncertainty==='provider-runtime-unverified'));return {families:f.map(x=>x.family),status:r.status};})}
check('table-distinct-descriptors',p+d+calls,good);
check('typed-table-distinct-descriptors',p+d.replace('};','} as const;')+calls,good,'typescript');
check('single-owned-member',p+d+'s.generateKey(selection.b,false,use);',['HMAC-SHA384']);
check('wrong-provider',p.replace('node:crypto','unknown')+d+calls,[]);
check('changed-receiver',p+d+'s.generateKey=other;'+calls,[]);
check('escaped-receiver',p+d+'unknown(s);'+calls,[]);
check('mutable-binding',p+d.replace('const','let')+calls,generic);
check('mutated-descriptor',p+d+"selection.a.hash='SHA-1';"+calls,generic);
check('escaped-table',p+d+'unknown(selection);'+calls,generic);
check('escaped-member',p+d+'unknown(selection.a);'+calls,generic);
check('same-object-reused',p+d+'s.generateKey(selection.a,false,use);'+calls,['Key API',...generic]);
check('getter',p+d.replace("a:{name:'HMAC',hash:'SHA-512'}","get a(){return {name:'HMAC',hash:'SHA-512'}}")+calls,generic);
check('duplicate-key',p+d.replace("c:{name:'HMAC',hash:'SHA-256'}","a:{name:'HMAC',hash:'SHA-256'}")+calls,generic);
check('exported-table',p+d.replace('const','export const')+calls,generic);
check('captured-table',p+d+'function f(){'+calls+'}',generic);
check('loop-use',p+d+'for(const x of xs){'+calls+'}',generic);
check('unknown-key-sign',p+d+"s.sign(selection.a,key,data);",['Signature API'].filter(x=>false));
check('operation-dictionary-not-key-proof',p+"s.sign({name:'HMAC',hash:'SHA-512'},key,data);s.verify({name:'HMAC',hash:'SHA-256'},key,sig,data);",['HMAC','HMAC']);
check('missing-provider-module',p.replace('node:crypto','./missing')+d+calls,[],'typescript',{modulePath:'entry.ts',moduleSources:new Map([['entry.ts','']])});
check('conflicting-provider-module',p.replace('node:crypto','./provider.js')+d+calls,[],'typescript',{modulePath:'entry.ts',moduleSources:new Map([['entry.ts',''],['provider.js',"export {subtle} from 'foreign'"],['provider.ts',"export {subtle} from 'node:crypto'"]])});
const marker='QS_PHASE8_WEB_PRIVATE_MARKER';
for(const redacted of [false,true])test(redacted?'actual-redacted-descriptor-cli':'actual-descriptor-cli',()=>{
 const dir=mkdtempSync(join(tmpdir(),'qs8-node-web-'));
 try{const path='private-inert.ts';writeFileSync(join(dir,path),p+d+calls+'// '+marker);
 const r=spawnSync(process.execPath,['scripts/recovery-inventory.mjs','--root',dir,'--file',path,...(redacted?['--redact']:[])],{encoding:'utf8'});
 assert.equal(r.status,0);const x=JSON.parse(r.stdout),families=redacted?x.groups.map(f=>f.family):x.files[0].facts.map(f=>f.family);
 assert.deepEqual(families.sort(),[...good].sort());assert(!r.stdout.includes(marker));
 if(redacted)assert(!r.stdout.includes(path)&&!r.stdout.includes(dir)&&!r.stdout.includes('anchorStart'));
 return {exit:r.status,families};
 }finally{rmSync(dir,{recursive:true,force:true})}
});
console.log(JSON.stringify({rows,pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}));process.exitCode=rows.some(x=>x.state==='fail')?1:0;

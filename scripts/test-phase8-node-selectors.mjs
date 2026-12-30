// Inert fixtures; no source execution or dependency imports from the specimens.
import assert from 'node:assert/strict';
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {spawnSync} from 'node:child_process';
const rows=[],select=process.argv.find(x=>x.startsWith('--ids='))?.slice(6).split(',');
function test(id,fn){if(select&&!select.includes(id))return;try{rows.push({id,observed:fn(),state:'pass'})}catch(e){rows.push({id,observed:e.message.slice(0,220),state:'fail'})}}
const p="import * as c from 'node:crypto';\n";
const shape=(r)=>r.facts.map(f=>[f.family,f.operation,f.role,f.origin,f.provider,f.evidenceTier]);
const item=(family,operation,role,origin='call')=>[family,operation,role,origin,'node:crypto','source-only'];
const cfg=(family,op='digest')=>item(family,op,op==='digest'?'digest-configuration':'mac-configuration','configuration');
function check(id,source,expected,lang='javascript',options={}){test(id,()=>{
 const r=scan(source,lang,options),v=shape(r);assert.deepEqual(v,expected);assert(r.facts.every(f=>f.uncertainty==='provider-runtime-unverified'&&f.anchorStart>=f.start&&f.anchorEnd<=f.end));return {status:r.status,observed:v};
})}
const one="const params={digest:'sha512'};\n";
check('direct-member',p+"c.createHash(({digest:'sha384'}).digest);",[cfg('SHA-384')]);
check('one-use-selector',p+one+"c.createHash(params.digest);",[cfg('SHA-512')]);
check('computed-member',p+"const params={algo:'sha256'};c.createHmac(params['algo'],k);",[cfg('HMAC-SHA256','mac')]);
check('typed-hash',p+"const opts={name:'sha256'} as const; c.hash(opts.name, bytes);",[item('SHA-256','digest','digest')],'typescript');
check('chain-family',p+one+"const h=c.createHmac(params.digest,key);\nh.update(data);\nh.digest();",[cfg('HMAC-SHA512','mac'),item('HMAC-SHA512','mac','update'),item('HMAC-SHA512','mac','mac')]);
check('wrong-provider',p.replace('node:crypto','foreign')+one+"c.createHash(params.digest);",[]);
check('changed-receiver',p+one+"c.createHash=fake; c.createHash(params.digest);",[]);
check('escaped-provider',p+one+"opaque(c); c.createHash(params.digest);",[]);
check('changed-selector',p+one+"params.digest='sha1'; c.createHash(params.digest);",[cfg('Digest API')]);
check('escaped-selector',p+one+"opaque(params); c.createHash(params.digest);",[cfg('Digest API')]);
check('aliased-selector',p+one+"const alias=params; alias.digest='sha1'; c.createHash(params.digest);",[cfg('Digest API')]);
check('ambiguous-caller',p+"function make(o){return c.createHash(o.digest)}const x=make({digest:'sha256'});const y=make({digest:'sha1'});",[cfg('Digest API')]);
check('duplicate-property',p+"c.createHash(({digest:'sha384',digest:'sha1'}).digest);",[cfg('Digest API')]);
check('spread-property',p+"c.createHash(({digest:'sha384',...other}).digest);",[cfg('Digest API')]);
check('getter',p+"c.createHash(({get digest(){return 'sha384'}}).digest);",[cfg('Digest API')]);
check('unreviewed-field-side-effect',p+"c.createHash(({digest:'sha384',other:opaque()}).digest);",[cfg('Digest API')]);
check('mutable-selector',p+"let params={digest:'sha384'};c.createHash(params.digest);",[cfg('Digest API')]);
check('optional-selector',p+"c.createHash(({digest:'sha384'})?.digest);",[cfg('Digest API')]);
check('declaration-only',p+one+"c.createHash(params.digest);",[],'typescript',{declaration:true});
check('missing-module',"import {c} from './missing';"+one+"c.createHash(params.digest);",[],'javascript',{modulePath:'entry.js',moduleSources:new Map([['entry.js','']])});
check('invalid-js',p+"const params={digest:'sha384'} as const;c.createHash(params.digest);",[]);
check('nested-sibling-safe',p+"const params={digest:'sha512'};const other={digest:'sha1'};opaque(other); c.createHash(params.digest);",[cfg('SHA-512')]);
check('provider-property-write-after',p+one+"c.createHash(params.digest);c.createHash=fake;",[cfg('SHA-512')]);
check('independent-plain-hash',p+"const params={digest:'sha512'};c.createHmac(params.digest,key); c.createHash('sha256');",[cfg('HMAC-SHA512','mac'),cfg('SHA-256')]);
check('exported-selector',p+"export const params={digest:'sha512'};c.createHash(params.digest);",[cfg('Digest API')]);
check('loop-use',p+one+"for(const v of values)c.createHash(params.digest);",[cfg('Digest API')]);
check('computed-selector-dynamic',p+"const params={digest:'sha384'};c.createHash(params[selector]);",[cfg('Digest API')]);
check('non-digest-selector',p+"const params={digest:'AES-GCM'};c.createHash(params.digest);",[cfg('Digest API')]);
check('scrypt-key-derivation',p+"c.scrypt(password,salt,32,cb);",[item('scrypt','kdf','key-derivation')]);
check('pbkdf2-key-derivation',p+"c.pbkdf2(password,salt,1000,32,'sha512',cb);",[item('PBKDF2','kdf','key-derivation')]);
check('hkdf-key-derivation',p+"c.hkdf('sha256',key,salt,info,32,cb);",[item('HKDF','kdf','key-derivation')]);
check('random-is-not-digest',p+"c.randomBytes(32);",[item('CSPRNG','randomness','generation')]);
check('comparison-not-verification',p+"c.timingSafeEqual(a,b);",[item('constant-time comparison','comparison','comparison')]);
check('signature-not-digest',p+"c.sign('sha256',data,key);c.verify('sha256',data,key,sig);",[item('Signature API','signing','signing'),item('Signature API','verification','verification')]);
// Adjacent genuine sibling is required for counterexample preservation.
check('wrong-provider-with-sibling',p+"import * as f from 'foreign';const dict={name:'sha512'};f.createHash(dict.name); c.hash('sha256',data);",[item('SHA-256','digest','digest')]);
check('mutated-hmac-with-sibling',p+"const dict={name:'sha512'};c.createHmac=fake;c.createHmac(dict.name,key);c.hash('sha256',data);",[item('SHA-256','digest','digest')]);
check('cjs-hmac-transfer',"const {createHmac:make}=require('node:crypto');const dict={name:'sha384'};make(dict.name,key);",[cfg('HMAC-SHA384','mac')]);
check('unknown-hmac-selector',p+"const dict={name:unknown};c.createHmac(dict.name,key);",[cfg('HMAC','mac')]);
check('node-key-generation',p+"c.generateKeyPairSync('ed25519');",[item('Ed25519','key-generation','key-generation')]);
check('secret-handle-export',p+"const key=c.createSecretKey(bytes);key.export();",[item('Key API','key-import','secret-key-import'),item('Key API','key-export','key-export')]);
const privateMarker='PHASE8_NODE_INERT_SECRET_CANARY';
const cliSrc=p+"const opts={algo:'sha512'};c.createHmac(opts.algo,'"+privateMarker+"');";
test('actual-source-inventory',()=>{
 const dir=mkdtempSync(join(tmpdir(),'phase8-node-select-'));
 try{
  const path='phase8-inert.js';writeFileSync(join(dir,path),cliSrc);
  const r=spawnSync(process.execPath,['scripts/recovery-inventory.mjs','--root',dir,'--file',path],{cwd:resolve('.'),encoding:'utf8'});
  assert.equal(r.status,0,r.stderr);const x=JSON.parse(r.stdout);
  assert(x.files[0].facts.some(f=>f.family==='HMAC-SHA512'&&f.operation==='mac'&&f.role==='mac-configuration'&&f.evidenceTier==='source-only'));
  return {exit:r.status,family:x.files[0].facts.map(f=>f.family)};
 }finally{rmSync(dir,{recursive:true,force:true})}
});
test('actual-restricted-inventory',()=>{
 const dir=mkdtempSync(join(tmpdir(),'phase8-node-select-'));
 try{
  const path='phase8-inert.js';writeFileSync(join(dir,path),cliSrc);
  const r=spawnSync(process.execPath,['scripts/recovery-inventory.mjs','--root',dir,'--file',path,'--redact'],{cwd:resolve('.'),encoding:'utf8'});
  assert.equal(r.status,0,r.stderr);const x=JSON.parse(r.stdout);
  assert(x.groups.some(f=>f.family==='HMAC-SHA512'&&f.operation==='mac'&&f.role==='mac-configuration'));
  assert(!r.stdout.includes(privateMarker)&&!r.stdout.includes('phase8-inert.js')&&!r.stdout.includes(dir)&&!r.stdout.includes('anchorStart'));
  return {exit:r.status,scope:x.scope,family:x.groups.map(f=>f.family)};
 }finally{rmSync(dir,{recursive:true,force:true})}
});
test('ordinary-cli-no-selector-promotion',()=>{
 const dir=mkdtempSync(join(tmpdir(),'phase8-node-ordinary-'));
 try{
  const path='phase8-inert.js';writeFileSync(join(dir,path),cliSrc);
  const root=resolve('.');
  const args=['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',process.env.QS_PHASE8_INSTALLED==='1'?'tsx':'./scripts/test-phase1-writer-loader.mjs','scripts/cli.ts',dir,'--format','json'];
  const r=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',timeout:90000,env:{...process.env,QS_PHASE1_RUNTIME:root,QS_PHASE1_SOURCE_ROOT:root}});
  assert.equal(r.status,0);assert(!r.stderr);const x=JSON.parse(r.stdout);
  assert(!x.inventory.some(f=>f.algorithm==='HMAC-SHA512'&&f.locations.some(l=>l.dataFlow)));
  return {exit:r.status,canonicalMac:false};
 }finally{rmSync(dir,{recursive:true,force:true})}
});
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;

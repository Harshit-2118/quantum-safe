// Demonstrate actual byte-based invalidation on isolated synthetic copies.
// No production or acceptance caching; never execute fixture source.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createRequire} from 'node:module';
import {collectRecoveryFacts} from '../src/lib/recovery-inventory.mjs';
const require=createRequire(import.meta.url);
const digest=x=>createHash('sha256').update(x).digest('hex');
const dir=mkdtempSync(join(tmpdir(),'qs-precision-cache-'));
const fixture=join(dir,'fixture.py'), oracle=join(dir,'labels.json'), dependency=join(dir,'scanner.mjs'), config=join(dir,'options.json');
const source='import hashlib\nresult=hashlib.sha256(payload)\n';
const tests={};
try{
 writeFileSync(fixture,source);
 writeFileSync(oracle,JSON.stringify({expected:'synthetic'}));
 copyFileSync(new URL('../src/lib/recovery-inventory.mjs',import.meta.url),dependency);
 writeFileSync(config,JSON.stringify({mode:'isolated'}));
 const runtime={node:process.version,platform:process.platform,arch:process.arch,ts:require('typescript/package.json').version,ajv:require('ajv/package.json').version};
 const key=()=>digest(JSON.stringify({runtime,files:[fixture,oracle,dependency,config].map(p=>digest(readFileSync(p)))}));
 const k=key();
 const cache=new Map();
 let launches=0,hits=0;
 async function scan(){
  const keyNow=key();
  if(cache.has(keyNow)){hits++;return cache.get(keyNow);}
  launches++;
  const result=await collectRecoveryFacts([{id:'opaque-fixture',group:'local',path:'fixture.py',source:readFileSync(fixture,'utf8'),language:'python'}],{python:process.argv[2],mode:'isolated'});
  cache.set(keyNow,result);return result;
 }
 const first=await scan(); assert.ok(first.files[0].facts.length>0);
 assert.deepEqual(await scan(),first);assert.equal(hits,1);tests['identical-input-cache-hit']='pass';
 for(const [id,p,changed] of [
  ['actual-fixture-byte-edit',fixture,source+'# comment byte edit\n'],
  ['actual-label-byte-edit',oracle,JSON.stringify({expected:'changed'})],
  ['actual-dependency-byte-edit',dependency,Buffer.concat([readFileSync(dependency),Buffer.from('\n// diagnostic copy edit')])],
  ['actual-config-byte-edit',config,JSON.stringify({mode:'isolated',diagnostic:true})]
 ]){
  const before=readFileSync(p);writeFileSync(p,changed);assert.notEqual(key(),k);
  const r=await scan();assert.ok(r.files[0].facts.length>0);
  writeFileSync(p,before);assert.equal(key(),k);
  assert.deepEqual(await scan(),first);
  tests[id]='pass';
 }
 assert.equal(launches,5);assert.equal(hits,5);tests['actual-invalidation-launches']='pass';
 console.log(JSON.stringify({tests,launches,hits,scope:'synthetic intermediary demonstration only; no acceptance cache'}));
}finally{rmSync(dir,{recursive:true,force:true});}

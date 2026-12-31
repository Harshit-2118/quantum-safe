import assert from 'node:assert/strict';
import {scanRecoveryJavaScript as scan} from '../src/lib/recovery-javascript.mjs';
const pre="import {webcrypto as owner} from 'node:crypto';";
const forms=[
  ["const options={engine:owner};","","options.engine"],
  ["function build(){return {engine:owner}}","const options=build();","options.engine"],
  ["async function load(){return owner}","const w=await load();","w"],
  ["function capture(){const c=owner;return ()=>c}","const fetcher=capture();const w=fetcher();","w"],
  ["function execute(cb){return cb(owner)}","","w"],
];
let n=0;
for(const lang of ['javascript','typescript']){
 for(const [head,body,access] of forms){
  const end=access+".subtle.digest('SHA-256',bytes)";
  const code=pre+head+'export async function run(bytes){'+body+'return '+
    (head.includes('execute')?'execute(w=>'+end+')':end)+'}';
  const test=(s,want)=>{
    const out=scan(s,lang);
    if(want) assert.equal(out.status,'parsed',s); else assert(['parsed','partial'].includes(out.status),s);
    const ds=out.facts.filter(x=>x.provider==='webcrypto'&&x.operation==='digest');
    assert.equal(ds.length,Number(want),s);
    assert(ds.every(x=>x.evidenceTier==='source-only'));n++;
  };
  test(code,true);
  test(code.replace('node:crypto','foreign'),false);
  test(code.replace(pre,pre+'share(owner);'),false);
  // A redundant read does not transfer the provider to another function.
  test(code.replace(end,'('+access+', '+end+')'),true);
  test(code.replace(end,'(share('+access+'), '+end+')'),false);
  test(code.replace(end,access+".subtle.digest.call(null,'SHA-256',bytes)"),false);
  if(access.includes('.'))test(code.replace('engine:owner','get engine(){return owner}'),false);
  if(body.includes('await'))test(code.replace('await load()','load()'),false);
  if(head.includes('execute'))test(code.replace('cb(owner)','cb(unknown)'),false);
  if(head.includes('capture'))test(code.replace('()=>c','()=>unknown'),false);
 }
}
console.log(JSON.stringify({checks:n}));

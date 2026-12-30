// Actual syntax worker timeout and unrelated JS sibling; only test-owned sleep shim executes.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,chmodSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
const root=resolve(process.argv[2]||'.');
const temp=mkdtempSync(join(tmpdir(),'p8-worker-boundary-')),scope=join(temp,'scope');mkdirSync(scope);
let state='fail',observed;
try{
 const marker='QS8_INERT_WORKER_TIMEOUT_CANARY';
 writeFileSync(join(scope,'sample.py'),'import hashlib\nhashlib.sha256(data)\n# '+marker+'\n');
 writeFileSync(join(scope,'sibling.js'),'import {createHash} from "node:crypto";\ncreateHash("sha512");\n');
 const shim=join(temp,'sleep-worker');writeFileSync(shim,'#!/bin/sh\nexec sleep 30\n');chmodSync(shim,0o700);
 const r=spawnSync(process.execPath,[join(root,'scripts/recovery-inventory.mjs'),'--root',scope,'--file','sample.py','--file','sibling.js','--precision','--python',shim],{cwd:temp,encoding:'utf8',timeout:40000,maxBuffer:1024*1024});
 assert(!r.error);assert.equal(r.status,2);const report=JSON.parse(r.stdout);
 const py=report.files.find(f=>f.language==='python'),js=report.files.find(f=>f.language==='javascript');
 assert(py&&js);assert.equal(py.status,'partial');assert(py.reasons.includes('python-worker-timeout'));assert.equal(py.facts.length,0);
 assert.equal(js.status,'parsed');assert(js.facts.some(f=>f.provider==='node:crypto'&&f.family==='SHA-512'));
 assert(!r.stderr.includes(marker));assert(!r.stderr.includes(temp));state='pass';observed={exit:r.status,timeoutFacts:0,independentBound:1,partial:true};
}catch(e){observed={error:e.name};}
finally{rmSync(temp,{recursive:true,force:true});}
console.log(JSON.stringify({id:'timeout-sibling-counterexample',state,expected:'actual timed-out Python worker yields no facts while unrelated parsed JS operation remains',observed}));
process.exitCode=state==='pass'?0:1;

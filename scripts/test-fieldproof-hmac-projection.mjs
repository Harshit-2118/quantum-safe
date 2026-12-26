// Actual scanner project findings, plus invalid evidence mutations. No source execution.
import assert from 'node:assert/strict';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
const legacy=(f)=>f.rule?.name??'unknown';
let project=legacy,mode='legacy-family-projection';
try{({projectSourceFamily:project}=await import('./fieldproof-challenge/source-family-v2.mjs'));mode='post-exposure-v2';}catch(e){if(e.code!=='ERR_MODULE_NOT_FOUND')throw e;}
const rows=[];function check(id,actual,expected){rows.push({id,actual,expected,state:JSON.stringify(actual)===JSON.stringify(expected)?'pass':'fail'});}
const prefix='const {webcrypto}=require("node:crypto");\n', gen=(hash)=>'await webcrypto.subtle.generateKey({name:"HMAC",hash:'+hash+'},false,["sign","verify"]);';
function analyze(source){const r=annotateJavaScriptProject([{path:'fixture.js',source,findings:scanText(source,'fixture.js')}],false,{});assert.equal(r.files[0].status,'parsed');return r.files[0].findings.filter(f=>f.dataFlow);}
const actual=analyze(prefix+gen('"SHA-256"'))[0],actual512=analyze(prefix+gen('"SHA-512"'))[0];
check('P01',project(actual),'HMAC-SHA256');
check('P02',project(actual512),'HMAC-SHA512');
check('P03',actual.rule.name,'HMAC-SHA256');
check('P04',actual.dataFlow.operation,'symmetric-key-generation');
check('P05',actual.assessment,'inventory-only');
const digest=analyze(prefix+'await webcrypto.subtle.digest("SHA-256",data);')[0];
check('P06',project(digest),'SHA-256');
const full=analyze(prefix+'const key=await webcrypto.subtle.generateKey({name:"HMAC",hash:"SHA-512"},false,["sign","verify"]);\nawait webcrypto.subtle.sign("HMAC",key,data);\nawait webcrypto.subtle.verify("HMAC",key,signature,data);');
check('P07',full.map(project),['HMAC-SHA512','HMAC-SHA512','HMAC-SHA512']);
check('P08',analyze(prefix+gen('dynamic')).map(project),[]);
check('P09',analyze('function f(webcrypto){'+gen('"SHA-256"').replace('await ','return ')+'}').map(project),[]);
check('P10',analyze('const {createHash}=require("node:crypto"); createHash("sha256");').map(project),['SHA-256']);
for(const [id,mutate] of [
 ['N01',q=>delete q.dataFlow],
 ['N02',q=>q.dataFlow.evidence=q.dataFlow.evidence.filter(e=>e.kind!=='webcrypto-hmac-algorithm')],
 ['N03',q=>q.dataFlow.operation='encryption'],
 ['N04',q=>q.dataFlow.algorithmStatus='unresolved-key-type'],
 ['N05',q=>q.dataFlow.algorithm='SHA-512'],
 ['N06',q=>q.dataFlow.method='untrusted'],
 ['N07',q=>q.dataFlow.resolvedCallee='unrelated.generateKey'],
 ['N08',q=>q.sourceContext.kind='reference'],
]){const q=structuredClone(actual);mutate(q);check(id,project(q)==='HMAC-SHA256',false);}
const sign=full.find(q=>q.dataFlow.operation==='signing');
const q=structuredClone(sign);q.dataFlow.evidence=q.dataFlow.evidence.filter(e=>e.kind!=='webcrypto-hmac-key-provenance');check('N09',project(q)==='HMAC-SHA512',false);
const aes=analyze('const {createDecipheriv}=require("node:crypto"); const d=createDecipheriv("aes-256-gcm",key,iv); d.setAuthTag(tag); d.update(data); d.final();');
check('P11',aes.filter(q=>q.dataFlow.resolvedCallee.endsWith('.setAuthTag')).map(q=>[project(q),q.dataFlow.operation]),[['AES-GCM','aead-configuration']]);
const summary={pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length};
console.log(JSON.stringify({version:1,mode,summary,rows},null,2));if(summary.fail)process.exitCode=1;

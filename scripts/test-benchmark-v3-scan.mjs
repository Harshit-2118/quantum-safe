import {fileURLToPath,pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,symlinkSync} from 'node:fs';
import {join,dirname,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {codepointOffset} from './benchmark-v3-scan.mjs';
const cases=[];
function test(id,f){try{f();cases.push({id,status:'pass'});}catch(e){cases.push({id,status:'fail',message:e.message});}}
test('V3-A01-codepoint',()=>{assert.equal(codepointOffset('\ufeff😀x\r\n\tfoo',1,4),2);assert.equal(codepointOffset('\ufeff😀x\r\n\tfoo',2,2),6);assert.equal(codepointOffset('😀x',1,2),null);assert.equal(codepointOffset('a\rb',2,1),null);assert.equal(codepointOffset('abc',1,5),null);});
const root=mkdtempSync(join(tmpdir(),'v3-scan-controlled-')),fixture=join(root,'fixture'),manifest=join(root,'manifest.json'),split=join(root,'split.json');
const sh=(algorithm,b)=>createHash(algorithm).update(b).digest('hex');
const inputs=[
 ['A1','r1','a.ts','source','import {createHmac} from "node:crypto";\nconst decoy="PRIVATE-CANARY-778";\ncreateHmac("sha256",decoy);\n'],
 ['A2','r1','api.d.ts','declaration','declare function createHmac(a:"sha256"): void;\n'],
 ['A3','r2','a.ts','source','const createHmac=(a:string)=>a; createHmac("sha256");\n'],
 ['A4','r1','p.py','source','import hashlib\nx=hashlib.sha256(b"PRIVATE-CANARY-778")\n'],
 ['A5','r1','bad.py','source','import hashlib\nx = (\n'],
 ['A6','r1','data.go','source','package data\n'],
 ['A7','r3','later.ts','source','// intentionally not present\n'],
 ['A8','r1','coordinates.ts','source','\ufeffimport {createHash} from "node:crypto";\r\nconst emoji="😀"; createHash("sha256"); createHash("sha256");\r\n'],
 ['A9','r1','coordinates.py','source','\ufeffimport hashlib\r\nemoji="😀"; hashlib.sha256(b"x"); hashlib.sha256(b"x")\r\n'],
];
const rows=inputs.map(([id,repo,path,role,source])=>{const b=Buffer.from(source),p='expansion/'+repo+'/'+path; if(id!=='A7'){mkdirSync(dirname(join(fixture,p)),{recursive:true});writeFileSync(join(fixture,p),b);}return{id,repo,path:p,role,sha256:sh('sha256',b),blob:sh('sha1',Buffer.concat([Buffer.from('blob '+b.length+'\0'),b])),commit:'a'.repeat(40),license:'MIT'}});
const sp=rows.map(f=>({id:f.id,repo:f.repo,sha256:f.sha256,split:f.id==='A7'?'replication':'repair'}));
writeFileSync(manifest,JSON.stringify(rows));writeFileSync(split,JSON.stringify(sp));
const checkout=fileURLToPath(new URL('..',import.meta.url));let counter=0;
function run(mode,alt=manifest){
 const output=join(root,'out-'+(++counter)+'.json');
 const r=spawnSync(process.execPath,['--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',pathToFileURL(join(checkout,'scripts/pq-test-register.mjs')).href,join(checkout,'scripts/benchmark-v3-scan.mjs'),'--checkout',checkout,'--fixtures',fixture,'--manifest',alt,'--split-map',split,'--split','repair','--mode',mode,'--output',output,'--python',process.env.PYTHON??'/usr/bin/python3'],{encoding:'utf8',timeout:60000});
 return {status:r.status,stderr:r.stderr,receipt:r.status===0?JSON.parse(readFileSync(output,'utf8')):null,data:r.status===0?readFileSync(output,'utf8'):''};
}
try{
 const a=run('isolated');
 test('V3-A02-native',()=>{assert.equal(a.status,0,a.stderr);assert.equal(a.receipt.files.length,8);assert.equal(a.receipt.files.find(f=>f.id==='A1').status,'parsed');assert.ok(a.receipt.predictions.some(p=>p.file==='A1'&&p.evidenceTier==='bound-static'&&p.family==='HMAC-SHA256'&&p.operation==='mac'&&p.role==='mac-configuration'));assert.equal(a.receipt.files.find(f=>f.id==='A4').status,'parsed');assert.ok(a.receipt.predictions.some(p=>p.file==='A4'&&p.evidenceTier==='bound-static'&&p.operation==='digest'&&p.role==='digest-configuration'));});
 test('V3-A03-declaration',()=>{assert.ok(a.receipt.files.find(f=>f.id==='A2'));assert.equal(a.receipt.predictions.filter(p=>p.file==='A2'&&p.evidenceTier==='bound-static').length,0);});
 test('V3-A04-privacy-coverage',()=>{assert.ok(!a.data.includes('PRIVATE-CANARY-778'));assert.equal(a.receipt.files.find(f=>f.id==='A5').status,'partial');assert.equal(a.receipt.files.find(f=>f.id==='A6').status,'unsupported');assert.ok(a.receipt.predictions.filter(p=>p.evidenceTier==='text').every(p=>p.family==='unknown'&&p.provider==='unknown'&&p.anchorStart===null));});
 test('V3-A09-native-anchors',()=>{
  for(const [id,method] of [['A8','createHash'],['A9','hashlib.sha256']]){
   const source=inputs.find(f=>f[0]===id)[4],wanted=[];let p=source.indexOf(method,source.indexOf('emoji='));
   while(p!==-1){wanted.push(Array.from(source.slice(0,p)).length);p=source.indexOf(method,p+method.length);}
   const actual=a.receipt.predictions.filter(p=>p.file===id&&p.evidenceTier==='bound-static').map(p=>p.anchorStart).sort((x,y)=>x-y);
   assert.deepEqual(actual,wanted,id);
  }
 });
 const b=run('project');
 test('V3-A05-project-isolation',()=>{assert.equal(b.status,0,b.stderr);assert.ok(b.receipt.predictions.some(p=>p.file==='A1'&&p.evidenceTier==='bound-static'));assert.ok(!b.receipt.predictions.some(p=>p.file==='A3'&&p.evidenceTier==='bound-static'));assert.ok(!b.receipt.files.some(f=>f.id==='A7'));});
 const altered=join(root,'altered.json');writeFileSync(altered,JSON.stringify(rows.map(f=>f.id==='A1'?{...f,path:'expansion/r1/../a.ts'}:f)));
 test('V3-A06-path-traversal',()=>assert.equal(run('isolated',altered).status,2));
 const target=join(fixture,rows[0].path);writeFileSync(target,'tampered');
 test('V3-A07-stale-hash',()=>assert.equal(run('project').status,2));
 rmSync(target);symlinkSync(join(fixture,rows[2].path),target);
 test('V3-A08-symlink',()=>assert.equal(run('project').status,2));
}finally{rmSync(root,{recursive:true,force:true});}
console.log(JSON.stringify({tests:cases}));if(cases.some(x=>x.status==='fail'))process.exitCode=1;

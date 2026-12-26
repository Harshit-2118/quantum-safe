// Test public CLI on generated source bytes only; no fixture is executed.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,truncateSync,symlinkSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import Ajv from 'ajv';
import {collectRecoveryFacts,RECOVERY_LIMITS} from '../src/lib/recovery-inventory.mjs';
const cli=fileURLToPath(new URL('./recovery-inventory.mjs',import.meta.url));
const py=process.argv[2]; if(!py)throw Error('trusted absolute Python required');
const scratch=mkdtempSync(join(tmpdir(),'qs-extract-prod-'));
const root=join(scratch,'admitted');mkdirSync(root);
const canary='PRIVATE_EXTRACTION_CANARY_6884';
const js='\ufeff// 🦄 '+canary+'\r\nimport {createHash as h} from "node:crypto";\r\n\tconst a=h("sha256"); a.update(k).digest();\r\n';
const python='\ufeff# 🦄 '+canary+'\r\nimport hashlib as h\r\nx="😀"; h.sha256(b"x"); h.sha512(b"y")\r\n';
const schema=new Ajv().compile(JSON.parse(readFileSync(new URL('../schemas/recovery-source-v1.schema.json',import.meta.url),'utf8')));
const v2=new Ajv().compile(JSON.parse(readFileSync(new URL('../schemas/recovery-precision-v2.schema.json',import.meta.url),'utf8')));
const run=(args,timeout=60000)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout,maxBuffer:8*1024*1024});
const args=(...p)=>['--root',root,'--python',py,...p.flatMap(x=>['--file',x])];
const tests={},details={};let failed=0;
const check=async(id,f)=>{try{await f();tests[id]='pass';}catch(e){tests[id]='fail';failed++;console.error(id+': '+e.message.slice(0,180));}};
const reject=r=>{assert.equal(r.status,2);assert.equal(r.stdout,'');assert.ok(!r.stderr.includes(canary));assert.equal(r.stderr.trim(),'Source inventory: input, parser, or report contract rejected.');};
const parse=(r,s=0,v=schema)=>{assert.equal(r.status,s);const j=JSON.parse(r.stdout);assert.ok(v(j));return j;};
try{
 writeFileSync(join(root,'example.js'),js);writeFileSync(join(root,'example.py'),python);
 writeFileSync(join(root,'invalid.js'),'const z = ;');writeFileSync(join(root,'invalid.py'),'def z(');
 writeFileSync(join(root,'empty.js'),'const notCrypto = 1;');
 writeFileSync(join(root,'invalid-utf8.js'),Buffer.from([0xc3,0x28]));
 const huge=join(root,'oversize.js');writeFileSync(huge,'');truncateSync(huge,RECOVERY_LIMITS.fileBytes+1);
 const report=join(scratch,'huge-report.json');writeFileSync(report,'');truncateSync(report,8*1024*1024+1);
 await check('EI-P01-valid-native',()=>{const j=parse(run(args('example.js','example.py')));assert.ok(j.files.every(f=>f.facts.length>=2));});
 await check('EI-P02-invalid-parse-v-empty',()=>{const j=parse(run(args('invalid.js','invalid.py','empty.js')),2);assert.notEqual(j.files[0].status,'parsed');assert.notEqual(j.files[1].status,'parsed');assert.equal(j.files[2].status,'parsed');assert.ok(j.files.every(f=>f.facts.length===0));});
 await check('EI-P03-oversize-source',()=>reject(run(args('oversize.js'))));
 await check('EI-P04-oversize-report',()=>reject(run(['--compare',report,'--compare',report])));
 await check('EI-P05-invalid-utf8',()=>reject(run(args('invalid-utf8.js'))));
 await check('EI-P06-bounded-admission',()=>{const rows=Array.from({length:129},(_,i)=>({id:'p'+i,path:'p'+i+'.js',source:'const n=0;'}));return assert.rejects(collectRecoveryFacts(rows,{python:py}),/invalid-admission/);});
 await check('EI-P07-total-byte-bound',()=>{const rows=Array.from({length:17},(_,i)=>({id:'p'+i,path:'p'+i+'.js',source:' '.repeat(RECOVERY_LIMITS.fileBytes)}));return assert.rejects(collectRecoveryFacts(rows,{python:py}),/input-limit/);});
 await check('EI-P08-duplicate-path',()=>reject(run(args('example.js','example.js'))));
 await check('EI-P09-nonregular-directory',()=>{mkdirSync(join(root,'directory.js'));reject(run(args('directory.js')));reject(run(['--compare',join(root,'directory.js'),'--compare',join(root,'directory.js')]));});
 if(process.platform!=='win32')await check('EI-P10-symlink-source',()=>{symlinkSync(join(root,'example.js'),join(root,'symlink.js'));reject(run(args('symlink.js')));});else tests['EI-P10-symlink-source']='skip';
 await check('EI-P11-coordinate-roundtrip',()=>{const j=parse(run([...args('example.js','example.py'),'--precision']),0,v2);
  for(const [i,s] of [[0,js],[1,python]])for(const f of j.files[i].facts)for(const [a,b,k] of [[f.start,f.end,'operation'],[f.anchorStart,f.anchorEnd,'selector']]){
   const span=f.coordinates[k],part=Array.from(s).slice(a,b).join('');
   assert.equal(span.start.codepoint,a);assert.equal(span.end.codepoint,b);assert.equal(s.slice(span.start.utf16,span.end.utf16),part);assert.equal(Buffer.from(s).subarray(span.start.utf8,span.end.utf8).toString(),part);assert.ok(a<b);
  }
  assert.ok(j.files[0].facts.some(a=>j.files[0].facts.some(b=>a.id!==b.id&&a.start===b.start&&a.end!==b.end)));
 });
 await check('EI-P12-restricted-privacy',()=>{const r=run([...args('example.js','example.py'),'--precision','--redact']);parse(r,0,v2);for(const s of [canary,'rec1-','sha256','path','coordinates','explanation','anchorStart'])assert.ok(!r.stdout.includes(s));});
 await check('EI-P13-existing-output-not-overwritten',()=>{const path=join(scratch,'existing.json');writeFileSync(path,'sentinel');reject(run([...args('example.js'),'--output',path]));assert.equal(readFileSync(path,'utf8'),'sentinel');});
 await check('EI-P14-project-stable-ordering',async()=>{const entries=[{id:'a',path:'a.js',source:js,group:'one'},{id:'b',path:'b.py',source:python,group:'one'}];let t=performance.now();const a=await collectRecoveryFacts(entries,{python:py,mode:'project'});const b=await collectRecoveryFacts(entries,{python:py,mode:'project'});assert.deepEqual(a,b);assert.ok(a.files.every(f=>f.status==='partial'));details.repeatMs=performance.now()-t;});
 await check('EI-P15-fixture-monorepo-cap',async()=>{let seed=451;const entries=Array.from({length:128},(_,i)=>{seed=(seed*1664525+1013904223)>>>0;return{id:'m'+i,path:'module-'+i+'.js',source:i%4===0?'import {createHash as h} from "node:crypto"; h("sha256");':'const n='+seed+';',group:'bounded'};});const t=performance.now();const j=await collectRecoveryFacts(entries,{python:py,mode:'isolated'});assert.equal(j.files.length,128);assert.ok(j.files.every(f=>f.status==='parsed'));assert.equal(j.files.filter(f=>f.facts.length).length,32);details.model128Ms=performance.now()-t;details.model128Bytes=entries.reduce((n,e)=>n+Buffer.byteLength(e.source),0);details.modelInputSha256=createHash('sha256').update(JSON.stringify(entries)).digest('hex');});
 await check('EI-P16-source-only-approval-refusal',()=>{reject(run([...args('example.js'),'--reviews','untrusted']));const j=parse(run([...args('example.js'),'--precision']),0,v2);assert.ok(j.files.flatMap(f=>f.facts).every(f=>f.evidenceTier==='source-only'&&f.provenance.runtimeOwnership==='not-established'));});
 // A named pipe is a real nonregular input. In particular, compare must
 // reject before read rather than blocking waiting for an absent writer.
 if(process.platform!=='win32')await check('EI-P18-compare-fifo-rejected',()=>{const p=join(scratch,'pipe');const c=spawnSync('mkfifo',[p],{timeout:2000});assert.equal(c.status,0);reject(run(['--compare',p,'--compare',p],3000));});else tests['EI-P18-compare-fifo-rejected']='skip';
 await check('EI-P19-quic-closed-lexical-taxonomy',()=>{writeFileSync(join(root,'quic.py'),'from mitmproxy.proxy.layers.quic import QuicTlsSettings\ns = QuicTlsSettings()\ns.verify_mode = mode\n');writeFileSync(join(root,'quic-decoy.py'),'from local import QuicTlsSettings\ns = QuicTlsSettings()\ns.verify_mode = mode\n');const j=parse(run([...args('quic.py','quic-decoy.py'),'--precision']),0,v2);assert.ok(j.files[0].facts.some(f=>f.provider==='mitmproxy.proxy.layers.quic'&&f.family==='TLS/QUIC'&&f.operation==='tls-policy'&&f.evidenceTier==='source-only'&&f.provenance.runtimeOwnership==='not-established'));assert.equal(j.files[1].facts.length,0);const restricted=parse(run([...args('quic.py','quic-decoy.py'),'--precision','--redact']),0,v2);assert.ok(restricted.groups.some(g=>g.lexicalProvider==='mitmproxy.proxy.layers.quic'&&g.family==='TLS/QUIC'));});
 await check('EI-P17-compare-valid-bounded',()=>{const p=join(scratch,'a.json');const result=run([...args('example.js'),'--redact']);parse(result);writeFileSync(p,result.stdout);const c=parse(run(['--compare',p,'--compare',p]));assert.equal(c.direction,'not-a-security-assessment');assert.equal(c.groups.length,0);});
}finally{rmSync(scratch,{recursive:true,force:true});}
console.log(JSON.stringify({tests,details,pass:Object.values(tests).filter(s=>s==='pass').length,fail:failed}));process.exitCode=failed?1:0;

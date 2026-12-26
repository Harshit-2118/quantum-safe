import {fileURLToPath as modulePath} from 'node:url';
// Independent adversarial cross-review; fixture strings are parsed, never executed.
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const checkout=resolve(process.argv[2]??modulePath(new URL('..',import.meta.url))),cli=join(checkout,'scripts','recovery-inventory.mjs');
const require=createRequire(join(checkout,'scripts','recovery-inventory.mjs'));
const Ajv=require('ajv');
const schema=JSON.parse(readFileSync(join(checkout,'schemas','recovery-authority-v3.schema.json'),'utf8'));
const ajv=new Ajv({allErrors:true});ajv.addSchema(JSON.parse(readFileSync(join(checkout,'schemas','recovery-precision-v2.schema.json'),'utf8')),'recovery-precision-v2');const validate=ajv.compile(schema);
const tmp=mkdtempSync(join(tmpdir(),'qs-jsproof-auth-review-'));const root=join(tmp,'source');mkdirSync(root);
const sha=x=>createHash('sha256').update(x).digest('hex');
const aPath='PRIVATE_PATH_CANARY_A.js',bPath='public-receiver.js';
const a="// 🐢 source-only provenance\nimport {createHash as PRIVATE_ALIAS_CANARY} from 'node:crypto';\nPRIVATE_ALIAS_CANARY('sha256').digest('PRIVATE_LITERAL_CANARY');\n";
const b="const c=require('crypto'); const h=c.createHash('sha384'); h.update(data); h.digest();\n";
writeFileSync(join(root,aPath),a);writeFileSync(join(root,bPath),b);
const positiveManifest={version:1,files:[{path:aPath,sha256:sha(a),claim:'source-copy'},{path:bPath,sha256:sha(b),claim:'source-copy'}]};
const mf=join(tmp,'manifest.json');
function setManifest(m){writeFileSync(mf,typeof m==='string'?m:JSON.stringify(m));}
function run(args,files=[aPath,bPath],base=root){const args0=['--root',base,...files.flatMap(x=>['--file',x]),...args];return spawnSync(process.execPath,[cli,...args0],{cwd:checkout,encoding:'utf8',timeout:45000,maxBuffer:4*1024*1024});}
function accepted(p){assert.ok(p.status===0||p.status===2);assert.ok(p.stdout,'expected report');const x=JSON.parse(p.stdout);assert.ok(validate(x),JSON.stringify(validate.errors));assert.equal(x.authenticatedAuthority,'not-established');return x;}
function reject(p){assert.equal(p.status,2);assert.equal(p.stdout,'');assert.ok(!p.stderr.includes('PRIVATE_'));assert.ok(!p.stderr.includes(tmp));}
const allProofs=r=>r.files.flatMap(f=>f.facts.map(o=>o.proof));
const publicProofs=r=>allProofs(r).filter(p=>p.qualification!=='unresolved');
const results={};let checks=0;let failures=0;
function test(id,fn){try{fn();results[id]='pass';}catch(e){results[id]='fail';failures++;console.error(id+': '+e.message.slice(0,180));}checks++;}
function fixture(id,source,fn,ext='js'){const n=id+'.'+ext;writeFileSync(join(root,n),source);return fn(accepted(run(['--authority'],[n])));}
try{
 setManifest(positiveManifest);
 let ordinary,unasserted,enrolled;
 test('JSAI-01-actual-nested-v2',()=>{const p=run(['--precision']);assert.ok(p.status===0||p.status===2);ordinary=JSON.parse(p.stdout);unasserted=accepted(run(['--authority']));assert.deepEqual(unasserted.precision,ordinary);assert.ok(unasserted.files.every(f=>f.enrollment==='not-supplied'));});
 test('JSAI-02-enrollment-exact-not-auth',()=>{enrolled=accepted(run(['--authority','--authority-manifest',mf]));assert.deepEqual(enrolled.precision,ordinary);assert.deepEqual(enrolled.files.map(f=>f.facts),unasserted.files.map(f=>f.facts));assert.ok(enrolled.files.every(f=>f.enrollment==='asserted-content-match'));assert.ok(allProofs(enrolled).every(p=>p.authenticatedAuthority==='not-established'));});
 test('JSAI-03-direct-and-receiver-proof',()=>{const p=publicProofs(enrolled);assert.ok(p.some(x=>x.origin==='esm-named'&&x.qualification==='public-lexical'));assert.ok(p.some(x=>x.origin==='commonjs-namespace'&&x.qualification==='public-const-receiver'));assert.ok(p.every(x=>x.canonicalModuleSpecifier==='node:crypto'));});
 test('JSAI-04-definition-source-span',()=>{const f=enrolled.files[0];const x=f.facts.find(o=>o.proof.qualification==='public-lexical');assert.ok(x);const source=Array.from(a);assert.ok(source.slice(x.proof.definition.start,x.proof.definition.end).join('').includes('node:crypto'));});
 test('JSAI-05-redacted-privacy',()=>{const p=run(['--authority','--authority-manifest',mf,'--redact']);const x=accepted(p);assert.equal(x.scope,'restricted-source-authority');for(const x of ['PRIVATE_','sourceSha256','lexicalBinding','definition','rec1-','coordinates','authenticatedAuthority":"established'])assert.ok(!p.stdout.includes(x),'private metadata leaked');assert.equal(x.enrollment['asserted-content-match'],2);assert.equal(x.precision.scope,'restricted-source-precision');});
 test('JSAI-06-stale-digest',()=>{const m=structuredClone(positiveManifest);m.files[0].sha256='0'.repeat(64);setManifest(m);reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-07-missing-file',()=>{const m=structuredClone(positiveManifest);m.files.pop();setManifest(m);reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-08-duplicate-path',()=>{const m=structuredClone(positiveManifest);m.files[1]={...m.files[0]};setManifest(m);reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-09-extra-field-owner',()=>{const m=structuredClone(positiveManifest);m.files[0].owner='nodejs';setManifest(m);reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-10-duplicate-json-key',()=>{setManifest(JSON.stringify(positiveManifest).replace('"version":1','"version":1,"version":1'));reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-11-unsupported-version',()=>{setManifest({...positiveManifest,version:2});reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-12-unsupported-claim',()=>{const m=structuredClone(positiveManifest);m.files[0].claim='authenticated-built-in';setManifest(m);reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-13-manifest-without-optin',()=>{setManifest(positiveManifest);reject(run(['--authority-manifest',mf]));});
 test('JSAI-14-content-replaced-same-length',()=>{setManifest(positiveManifest);writeFileSync(join(root,aPath),a.replace('sha256','sha512'));try{reject(run(['--authority','--authority-manifest',mf]));}finally{writeFileSync(join(root,aPath),a);}});
 test('JSAI-15-moved-root-no-owner-promotion',()=>{setManifest(positiveManifest);const dest=join(tmp,'copied');mkdirSync(dest);for(const n of [aPath,bPath])copyFileSync(join(root,n),join(dest,n));const x=accepted(run(['--authority','--authority-manifest',mf],[aPath,bPath],dest));assert.deepEqual(x.precision,enrolled.precision);assert.deepEqual(x.files,enrolled.files);});
 test('JSAI-16-renamed-path-stale-manifest',()=>{setManifest(positiveManifest);const name='renamed.js';copyFileSync(join(root,aPath),join(root,name));reject(run(['--authority','--authority-manifest',mf],[name,bPath]));});
 test('JSAI-17-untrusted-internal',()=>fixture('internal',"const r=require('internal/crypto/random'); r.getRandomValues(buf);",x=>{assert.equal(publicProofs(x).length,0);assert.ok(allProofs(x).some(p=>p.invalidationReason==='literal-internal-request-only'));assert.ok(allProofs(x).every(p=>p.authenticatedAuthority==='not-established'));}));
 test('JSAI-18-typeonly',()=>fixture('typeonly',"import type {createHash as h} from 'node:crypto'; h('sha256');",x=>assert.equal(publicProofs(x).length,0),'ts'));
 test('JSAI-19-shadow',()=>fixture('shadow',"function f(require){const c=require('node:crypto'); c.createHash('sha256')}",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-20-getter',()=>fixture('getter',"const c={get createHash(){return foreign}}; c.createHash('sha256');",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-21-proxy',()=>fixture('proxy',"const c=require('node:crypto'); const p=new Proxy(c,handler); p.createHash('sha256');",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-22-destructuring-provider-write',()=>fixture('destructuring',"const c=require('node:crypto'); ({x:c.createHash}=foreign); c.createHash('sha256');",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-23-forof-provider-write',()=>fixture('forof',"const c=require('node:crypto'); for(c.createHash of values){} c.createHash('sha256');",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-24-receiver-escape',()=>fixture('receiverescape',"const c=require('node:crypto'); const h=c.createHash('sha256'); unknown(h); h.digest();",x=>assert.ok(publicProofs(x).every(p=>p.qualification!=='public-const-receiver'))));
 test('JSAI-25-mismatched-local-provider',()=>fixture('lookalike',"const c=require('./crypto'); c.createHash('sha256');",x=>assert.equal(publicProofs(x).length,0)));
 test('JSAI-26-canonical-compact-input',()=>{setManifest(JSON.stringify(positiveManifest,null,2));reject(run(['--authority','--authority-manifest',mf]));});
 test('JSAI-27-incompatible-export-flags',()=>{reject(run(['--authority','--precision']));reject(run(['--authority','--graph']));});
}finally{rmSync(tmp,{recursive:true,force:true});}
console.log(JSON.stringify({tests:results,checks,pass:checks-failures,failures}));process.exitCode=failures?1:0;

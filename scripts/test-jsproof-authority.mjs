// Actual ordinary CLI contract tests over inert fixtures. Never execute them.
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import Ajv from 'ajv';
import {restrictAuthorityReport,collectAuthorityFacts,validateAuthorityEnrollment} from '../src/lib/recovery-authority.mjs';
const cli=fileURLToPath(new URL('./recovery-inventory.mjs',import.meta.url));
const python=process.argv[2];if(!python)throw Error('trusted absolute Python required');
const scratch=mkdtempSync(join(tmpdir(),'qs-jsproof-'));const root=join(scratch,'input');mkdirSync(root);
const canary='PRIVATE_JS_AUTHORITY_CANARY_7023';
const sample='\ufeff// 🦄 '+canary+'\r\nimport * as CR from "node:crypto";\r\nconst h=CR.createHmac("sha256", k);\r\nh.update(data); h.digest();\r\nCR.timingSafeEqual(a,b);\r\n';
const fixture={
 'public.js':sample,
 'named.js':'import {createHash as make} from "node:crypto"; make("sha256");',
 'common.js':'const {createHmac:make}=require("crypto"); const h=make("sha256",key); h.digest();',
 'namespace.js':'const CR=require("node:crypto"); CR["timingSafeEqual"](a,b);',
 'foreign.js':'import * as CR from "other-package"; CR.createHmac("sha256",k);',
 'shadow.js':'import * as CR from "node:crypto"; function f(CR){CR.timingSafeEqual(a,b);}',
 'mutation.js':'const CR=require("node:crypto"); CR.createHmac=foreign; CR.createHmac("sha256",k);',
 'opaque.js':'const CR=require("node:crypto"); opaque(CR); CR.createHmac("sha256",k);',
 'receiver.js':'import * as CR from "node:crypto"; const h=CR.createHmac("sha256",k); opaque(h); h.digest();',
 'nested.js':'const CR=require("crypto"); const get=x=>CR.createHash; get(opaque(CR))("sha256");',
 'internal.js':'const {hmacSignVerify}=require("internal/crypto/mac"); hmacSignVerify(a,b,c);',
 'optional.js':'import * as CR from "node:crypto"; CR?.timingSafeEqual(a,b);',
 'type.ts':'import type {createHash} from "node:crypto"; declare const x:string; createHash(x);',
 'ambient.d.ts':'declare function createHash(x:string):object;',
 'bad.js':'const broken = ;',
 'lookalike.js':'const CR={timingSafeEqual(a,b){return a===b}}; CR.timingSafeEqual(a,b);',
 'destruct-write.js':'const CR=require("crypto"); [CR.createHash]=[foreign]; CR.createHash("sha256");',
 'for-write.js':'const CR=require("crypto"); for(CR.createHash of values){} CR.createHash("sha256");',
 'object-write.js':'const CR=require("crypto"); Object.assign(CR,{createHash:foreign}); CR.createHash("sha256");',
};
for(const [n,s] of Object.entries(fixture))writeFileSync(join(root,n),s);
const args=(...paths)=>['--root',root,'--python',python,...paths.flatMap(p=>['--file',p])];
const run=(args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:30000,maxBuffer:8*1024*1024});
const readSchema=n=>JSON.parse(readFileSync(new URL('../schemas/'+n,import.meta.url),'utf8'));
const ajv=new Ajv({allErrors:true});const prec=readSchema('recovery-precision-v2.schema.json');ajv.addSchema(prec,'recovery-precision-v2');const valid=ajv.compile(readSchema('recovery-authority-v3.schema.json'));
const validate=(r,exit=0)=>{assert.equal(r.status,exit);assert.ok(r.stdout);const j=JSON.parse(r.stdout);assert.ok(valid(j),JSON.stringify(valid.errors));return j;};
const reject=r=>{assert.equal(r.status,2);assert.equal(r.stdout,'');assert.equal(r.stderr.trim(),'Source inventory: input, parser, or report contract rejected.');};
const q=f=>f.facts.filter(o=>o.proof.qualification!=='unresolved');
const manifest=join(scratch,'manifest.json');const enrolled=(p,source=fixture[p])=>({path:p,sha256:createHash('sha256').update(source).digest('hex'),claim:'source-copy'});const write=x=>writeFileSync(manifest,JSON.stringify(x));
const tests={};let count=0;
const check=async(id,fn)=>{try{await fn();tests[id]='pass';}catch(e){tests[id]='fail';count++;console.error(id+': '+e.message.slice(0,150));}};
let report;
try{
 await check('JPA01-exact-v2-nesting',()=>{const r=run([...args('public.js'),'--precision']);assert.equal(r.status,0);report=validate(run([...args('public.js'),'--authority']));assert.deepEqual(report.precision,JSON.parse(r.stdout));assert.equal(report.authenticatedAuthority,'not-established');});
 await check('JPA02-public-lexical-import',()=>{const facts=q(report.files[0]);assert.ok(facts.some(x=>x.proof.api==='createHmac'&&x.proof.origin==='esm-namespace'&&x.proof.lexicalBinding==='CR'));assert.ok(facts.some(x=>x.proof.api==='timingSafeEqual'));});
 await check('JPA03-local-const-receiver',()=>{const facts=q(report.files[0]);assert.deepEqual(facts.filter(x=>x.proof.qualification==='public-const-receiver').map(x=>x.proof.api),['update','digest']);assert.ok(facts.filter(x=>x.proof.receiver).every(x=>x.proof.receiver.lexicalBinding==='h'));});
 await check('JPA04-proof-coordinate-units',()=>{const pts=Array.from(sample);for(const x of q(report.files[0])){const d=x.proof.definition;assert.equal(pts.slice(d.start,d.end).join(''),'import * as CR from "node:crypto";');if(x.proof.receiver){const s=x.proof.receiver.definition;assert.equal(pts.slice(s.start,s.end).join(''),'CR.createHmac("sha256", k)');}}});
 await check('JPA05-named-lexical',()=>{const a=validate(run([...args('named.js'),'--authority']));assert.equal(q(a.files[0])[0].proof.origin,'esm-named');assert.equal(q(a.files[0])[0].proof.lexicalBinding,'make');});
 await check('JPA06-commonjs-destructured',()=>{const a=validate(run([...args('common.js'),'--authority']));assert.ok(q(a.files[0]).some(x=>x.proof.origin==='commonjs-named'&&x.proof.api==='createHmac'));assert.ok(q(a.files[0]).some(x=>x.proof.qualification==='public-const-receiver'));});
 await check('JPA07-static-property',()=>{const a=validate(run([...args('namespace.js'),'--authority']));assert.equal(q(a.files[0])[0].proof.api,'timingSafeEqual');assert.equal(q(a.files[0])[0].proof.origin,'commonjs-namespace');});
 await check('JPA08-foreign-shadow-lookalikes',()=>{const a=validate(run([...args('foreign.js','shadow.js','lookalike.js'),'--authority']));assert.ok(a.files.every(x=>q(x).length===0));});
 await check('JPA09-mutation-invalidates',()=>{const a=validate(run([...args('mutation.js'),'--authority']),2);assert.equal(q(a.files[0]).length,0);});
 await check('JPA10-opaque-namespace',()=>{const a=validate(run([...args('opaque.js'),'--authority']),2);assert.equal(q(a.files[0]).length,0);});
 await check('JPA11-opaque-receiver',()=>{const a=validate(run([...args('receiver.js'),'--authority']),2);assert.ok(q(a.files[0]).every(x=>x.proof.api!=='digest'));});
 await check('JPA12-nested-escape',()=>{const a=validate(run([...args('nested.js'),'--authority']),2);assert.equal(q(a.files[0]).length,0);});
 await check('JPA13-literal-internal-not-authenticated',()=>{const a=validate(run([...args('internal.js'),'--authority']));assert.ok(a.files[0].facts.length>0);assert.ok(a.files[0].facts.every(x=>x.proof.qualification==='unresolved'&&x.proof.invalidationReason==='literal-internal-request-only'&&x.proof.authenticatedAuthority==='not-established'));});
 await check('JPA14-optional-type-declaration',()=>{const a=validate(run([...args('optional.js','type.ts','ambient.d.ts'),'--authority']));assert.ok(a.files.every(x=>q(x).length===0));});
 await check('JPA15-parser-partial',()=>{const a=validate(run([...args('bad.js'),'--authority']),2);assert.equal(a.precision.files[0].status,'partial');assert.equal(a.files[0].facts.length,0);});
 await check('JPA16-asserted-bytes-not-authenticated',()=>{write({version:1,files:[enrolled('public.js')]});const a=validate(run([...args('public.js'),'--authority','--authority-manifest',manifest]));assert.equal(a.files[0].enrollment,'asserted-content-match');assert.deepEqual(a.precision,report.precision);assert.deepEqual(a.files[0].facts,report.files[0].facts);assert.equal(a.authenticatedAuthority,'not-established');});
 await check('JPA17-stale-source-hash',()=>{write({version:1,files:[enrolled('public.js',sample+'// edited')]});reject(run([...args('public.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA18-wrong-version',()=>{write({version:2,files:[enrolled('public.js')]});reject(run([...args('public.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA19-duplicate-manifest-path',()=>{write({version:1,files:[enrolled('public.js'),enrolled('public.js')]});reject(run([...args('public.js','named.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA20-mismatched-owner-claim',()=>{write({version:1,files:[{...enrolled('public.js'),provider:'node:crypto'}]});reject(run([...args('public.js'),'--authority','--authority-manifest',manifest]));write({version:1,files:[{...enrolled('public.js'),claim:'authenticated-runtime'}]});reject(run([...args('public.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA21-moved-root-identity',()=>{mkdirSync(join(root,'moved'));writeFileSync(join(root,'moved','public.js'),sample);write({version:1,files:[enrolled('public.js')]});reject(run([...args('moved/public.js'),'--authority','--authority-manifest',manifest]));write({version:1,files:[enrolled('moved/public.js',sample)]});const a=validate(run([...args('moved/public.js'),'--authority','--authority-manifest',manifest]));assert.equal(a.files[0].enrollment,'asserted-content-match');assert.equal(a.files[0].sourceSha256,report.files[0].sourceSha256);assert.deepEqual(a.files[0].facts.map(x=>x.proof),report.files[0].facts.map(x=>x.proof));assert.notDeepEqual(a.files[0].facts.map(x=>x.id),report.files[0].facts.map(x=>x.id));});
 await check('JPA22-noncanonical-duplicate-json',()=>{writeFileSync(manifest,'{"version":1,"version":1,"files":'+JSON.stringify([enrolled('public.js')])+'}');reject(run([...args('public.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA23-incomplete-manifest',()=>{write({version:1,files:[enrolled('public.js')]});reject(run([...args('public.js','named.js'),'--authority','--authority-manifest',manifest]));});
 await check('JPA24-no-default-upgrade',()=>{write({version:1,files:[enrolled('public.js')]});reject(run([...args('public.js'),'--authority-manifest',manifest]));const a=JSON.parse(run(args('public.js')).stdout);assert.equal(a.version,1);assert.ok(a.files[0].facts.every(x=>x.evidenceTier==='source-only'&&!Object.hasOwn(x,'proof')));});
 await check('JPA25-exclusive-output',()=>{reject(run([...args('public.js'),'--authority','--precision']));reject(run([...args('public.js'),'--authority','--graph']));reject(run(['--compare',manifest,'--compare',manifest,'--authority']));});
 await check('JPA26-redacted-no-private-fields',()=>{write({version:1,files:[enrolled('public.js')]});const r=run([...args('public.js'),'--authority','--authority-manifest',manifest,'--redact']);const a=validate(r);assert.equal(a.scope,'restricted-source-authority');assert.equal(a.enrollment['asserted-content-match'],1);for(const s of [canary,'rec1-','public.js','sourceSha256','sha256','lexicalBinding','definition','coordinates','CR','timingSafeEqual'])assert.ok(!r.stdout.includes(s));assert.equal(a.groups.reduce((n,g)=>n+g.count,0),report.files[0].facts.length);});
 await check('JPA27-contradictory-proof-rejected',()=>{const a=structuredClone(report);a.files[0].facts[0].proof.authenticatedAuthority='authenticated';assert.throws(()=>restrictAuthorityReport(a));const b=structuredClone(report);b.files[0].sourceSha256='0'.repeat(64);assert.throws(()=>restrictAuthorityReport(b));const c=structuredClone(report);c.files[0].facts[0].proof.lexicalBinding=canary;c.files[0].facts[0].proof.canonicalModuleSpecifier='foreign';assert.throws(()=>restrictAuthorityReport(c));});
 await check('JPA28-repeated-source-id-parity',async()=>{const a={id:'a',path:'same.js',source:sample};const x=await collectAuthorityFacts([a],{python});const y=await collectAuthorityFacts([{...a,id:'b'}],{python});assert.deepEqual(x.files[0].facts,y.files[0].facts);});
 await check('JPA29-invalid-manifest-name-case',()=>{const m={version:1,files:[enrolled('PUBLIC.js',sample)]};assert.throws(()=>validateAuthorityEnrollment([{path:'public.js',source:sample}],m));});
 await check('JPA30-project-partial-v2-parity',()=>{const a=validate(run([...args('public.js','named.js'),'--authority','--mode','project']),2);const b=JSON.parse(run([...args('public.js','named.js'),'--precision','--mode','project']).stdout);assert.deepEqual(a.precision,b);assert.ok(a.files.every(f=>f.facts.every(o=>o.proof.authenticatedAuthority==='not-established')));});
 await check('JPA31-destructuring-property-write',()=>{const r=run([...args('destruct-write.js'),'--authority']);assert.ok([0,2].includes(r.status));const a=validate(r,r.status);assert.equal(q(a.files[0]).length,0);});
 await check('JPA32-for-of-property-write',()=>{const r=run([...args('for-write.js'),'--authority']);assert.ok([0,2].includes(r.status));const a=validate(r,r.status);assert.equal(q(a.files[0]).length,0);});
 await check('JPA33-object-mutation',()=>{const r=run([...args('object-write.js'),'--authority']);assert.ok([0,2].includes(r.status));const a=validate(r,r.status);assert.equal(q(a.files[0]).length,0);});
 await check('JPA34-direct-api-count-cap',()=>assert.throws(()=>validateAuthorityEnrollment(Array.from({length:129},(_,i)=>({path:'a'+i+'.js',source:'x'})),undefined)));
 await check('JPA35-direct-api-byte-cap',()=>assert.throws(()=>validateAuthorityEnrollment([{path:'x.js',source:'x'.repeat(1024*1024+1)}],undefined)));
 await check('JPA36-direct-api-casefold-collision',()=>assert.throws(()=>validateAuthorityEnrollment([{path:'x.js',source:'x'},{path:'X.js',source:'y'}],undefined)));
 await check('JPA37-only-generated-immutable-report',async()=>{const local=await collectAuthorityFacts([{id:'immutable',path:'x.js',source:sample}],{python});const restricted=restrictAuthorityReport(local);assert.equal(restricted.scope,'restricted-source-authority');assert.throws(()=>{local.files[0].facts[0].proof.api='randomUUID';});assert.throws(()=>restrictAuthorityReport(structuredClone(local)));assert.throws(()=>{local.precision.files[0].facts[0].provider='foreign';});});
 await check('JPA38-input-snapshot',async()=>{const entry={id:'snap',path:'x.js',source:sample};const entries=[entry];const manifest={version:1,files:[{path:'x.js',sha256:createHash('sha256').update(sample).digest('hex'),claim:'source-copy'}]};const pending=collectAuthorityFacts(entries,{python,manifest});entry.source='const x=0';entry.path='moved.js';entries.push({id:'extra',path:'y.js',source:'const x=1'});const a=await pending;assert.equal(a.files.length,1);assert.equal(a.precision.files[0].path,'x.js');assert.equal(a.files[0].enrollment,'asserted-content-match');assert.equal(a.files[0].sourceSha256,createHash('sha256').update(sample).digest('hex'));});
}finally{rmSync(scratch,{recursive:true,force:true});}
console.log(JSON.stringify({tests,pass:Object.values(tests).filter(x=>x==='pass').length,fail:count}));process.exitCode=count?1:0;

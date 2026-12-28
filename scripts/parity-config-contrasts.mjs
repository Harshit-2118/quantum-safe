// Independent source-only expectations for controlled contrasts. Inputs are
// inert text; the sole child program is the documented source-inventory CLI.
import {mkdirSync,writeFileSync,readFileSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import assert from 'node:assert/strict';
const [cArg,outArg]=process.argv.slice(2);
assert(cArg&&outArg);const c=resolve(cArg),out=resolve(outArg);
assert(!out.startsWith(c+'/')&&out!==c);mkdirSync(out,{mode:0o700});
const hash=x=>createHash('sha256').update(x).digest('hex');
const prefix="import {webcrypto as wc} from 'node:crypto';\n";
// Explicit digest selectors and known role categories, never proven effects;
// compare only explicit facts, not unrelated argument roles.
const cases=[
 ['opaque-pre-spread','unknown-name',prefix+"wc.subtle.encrypt({...unknown, tagLength:96}, K, D);",[],['tag-length']],
 ['opaque-pre-spread','explicit-name',prefix+"wc.subtle.encrypt({...unknown, name:'AES-GCM', tagLength:96}, K, D);",['algorithm-selector','tag-length'],[]],
 ['computed-name','literal-computed',prefix+"wc.subtle.encrypt({['name']:'AES-GCM', tagLength:96}, K, D);",['algorithm-selector','tag-length'],[]],
 ['computed-name','opaque-computed',prefix+"wc.subtle.encrypt({[opaque]:'AES-GCM', tagLength:96}, K, D);",[],['tag-length']],
 ['dynamic-selector','static-method',prefix+"wc.subtle.encrypt({name:'AES-GCM', tagLength:96}, K, D);",['tag-length'],[]],
 ['dynamic-selector','opaque-method',prefix+"wc.subtle[opaque]({name:'AES-GCM', tagLength:96}, K, D);",[],['tag-length']],
 ['ctr-length','counter-context',prefix+"wc.subtle.encrypt({name:'AES-CTR',length:64}, K, D);",['counter-length'],['key-length']],
 ['ctr-length','key-context',prefix+"wc.subtle.generateKey({name:'AES-CTR',length:128}, false, ['encrypt']);",['key-length'],['counter-length']],
 ['hmac-sign-fields','hmac-sign',prefix+"wc.subtle.sign({name:'HMAC',hash:'SHA-384'},K,D);",['algorithm-selector'],['hash-selector']],
 ['hmac-sign-fields','ecdsa-sign',prefix+"wc.subtle.sign({name:'ECDSA',hash:'SHA-384'},K,D);",['hash-selector'],[]],
 ['hmac-verify-fields','hmac-verify',prefix+"wc.subtle.verify({name:'HMAC',hash:'SHA-256'},K,S,D);",['algorithm-selector'],['hash-selector']],
 ['hmac-verify-fields','ecdsa-verify',prefix+"wc.subtle.verify({name:'ECDSA',hash:'SHA-256'},K,S,D);",['hash-selector'],[]]
].map((v,i)=>({group:v[0],contrast:v[1],source:v[2]+'\n// inert fixture '+i+'\n',yes:v[3],no:v[4],id:'CX-'+String(i+1).padStart(2,'0')}));
const seal=hash(JSON.stringify(cases));
for(const x of cases)writeFileSync(join(out,x.id+'.js'),x.source,{flag:'wx',mode:0o600});
const tests=[],commands=[];
for(const mode of ['isolated','project']){
 const args=[join(c,'scripts/recovery-inventory.mjs'),'--config-proof','--root',out,'--mode',mode,...cases.flatMap(x=>['--file',x.id+'.js'])];
 const result=spawnSync(process.execPath,args,{cwd:out,encoding:'buffer',timeout:30000,maxBuffer:2*1024**2});
 assert(!result.error&&[0,2].includes(result.status));
 const d=JSON.parse(result.stdout);assert.equal(d.mode,mode);assert.equal(d.scope,'local-configuration-proof');assert.equal(d.authenticatedAuthority,'not-established');assert.equal(d.runtime,'not-established');
 assert.equal(d.files.length,cases.length);
 const map=new Map(d.files.map(f=>[f.sourceSha256,f]));
 assert.equal(map.size,cases.length);
 commands.push({mode,exit:result.status,stdoutSha256:hash(result.stdout),stderrSha256:hash(result.stderr),stdoutBytes:result.stdout.length});
 for(const x of cases){
  const f=map.get(hash(x.source));assert(f);
  const observed=[...new Set(f.facts.filter(z=>z.completeness==='explicit').map(z=>z.category))].sort();
  const ok=x.yes.every(y=>observed.includes(y))&&x.no.every(n=>!observed.includes(n));
  assert.equal(hash(readFileSync(join(out,x.id+'.js'))),hash(x.source));
  tests.push({id:x.id,group:x.group,contrast:x.contrast,mode,sourceSha256:hash(x.source),expectedPresent:x.yes,expectedAbsent:x.no,observed,fileStatus:f.status,status:ok?'pass':'fail'});
 }
}
console.log(JSON.stringify({seal,tests,commands}));
process.exitCode=tests.some(x=>x.status!=='pass')?1:0;

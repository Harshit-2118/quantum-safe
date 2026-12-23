import {readFileSync,mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {tmpdir} from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
const js=(body:string)=>annotateSource('import * as c from "node:crypto";\n'+body,"constants.ts",[]).findings.find(f=>f.dataFlow?.kdf)?.dataFlow;
async function main(){
 const known=js('const BASE=1000;const COUNT=BASE*600;const HASH="sha"+"256";c.pbkdf2Sync(p,s,COUNT,256/8,HASH)')!;
 assert.equal(known.kdf?.parameters.iterations,600000);assert.equal(known.kdf?.parameters.outputBytes,32);assert.equal(known.kdf?.parameters.digest,"sha256");assert(known.evidence.some(e=>e.kind==="bounded-integer"));
 assert.equal(js('function password(){return "fixture"}const pw=password();function run(n){c.pbkdf2Sync(pw,s,n,32,"sha256")}run(600000)')?.kdf?.parameters.iterations,600000);
 assert.equal(js('const N=2**17;c.scryptSync(p,s,64,{N:N,r:4+4,p:3-2})')?.kdf?.parameters.N,131072);
 assert.equal(js('function run(n){c.pbkdf2Sync(p,s,n,32,"sha256")}run(1000*600)')?.kdf?.parameters.iterations,600000);
 for(const expression of ['1/0','3/2','2**54','9007199254740991+1','1<<17','Math.pow(2,17)','2**-1','0.5*2'])assert.equal(js(`c.pbkdf2Sync(p,s,${expression},32,"sha256")`)?.kdf?.parameters.iterations,undefined,expression);
 for(const setup of ['let N=1000;N=2000;','let N;if(flag)N=1000;else N=2000;','let N=1000;N++;','const N=runtime;'])assert.equal(js(setup+'c.pbkdf2Sync(p,s,N,32,"sha256")')?.kdf?.parameters.iterations,undefined,setup);
 assert.equal(js('const N=1000;function f(N){c.pbkdf2Sync(p,s,N,32,"sha256")}')?.kdf?.parameters.iterations,undefined);
 assert.equal(js('function run(n){c.pbkdf2Sync(p,s,n,32,"sha256")}run(1000);run(2000)')?.kdf?.parameters.iterations,undefined);
 assert.equal(js('const salt="fi"+"xed";c.scryptSync(p,salt,32)')?.kdf?.parameters.saltBytes,5);
 const cycle=js('const N=N+1;c.pbkdf2Sync(p,s,N,32,"sha256")');assert(cycle);assert.equal(cycle.kdf?.parameters.iterations,undefined);
 assert.equal(js('const salt='+Array(14).fill('"x"').join("+")+';c.scryptSync(p,salt,32)')?.kdf?.parameters.saltBytes,14);
 const python=process.env.QS_TEST_PYTHON||"python";
 const py=async(body:string)=>(await annotatePython('import hashlib\n'+body,python,[],"constants.py")).findings.find(f=>f.dataFlow?.kdf)?.dataFlow;
 const pk=await py('BASE=1000\nCOUNT=BASE*600\nHASH="sha"+"256"\nhashlib.pbkdf2_hmac(HASH,p,s,COUNT,dklen=256//8)');assert.equal(pk?.kdf?.parameters.iterations,600000);assert.equal(pk?.kdf?.parameters.outputBytes,32);assert.equal(pk?.kdf?.parameters.digest,"sha256");
 assert.equal((await py('N=2**17\nhashlib.scrypt(p,salt=s,n=N,r=4+4,p=3-2)'))?.kdf?.parameters.N,131072);
 for(const expression of ['1//0','2**54','9007199254740991+1','1<<17','pow(2,17)','2**-1','0.5*2','8/2'])assert.equal((await py(`hashlib.pbkdf2_hmac("sha256",p,s,${expression})`))?.kdf?.parameters.iterations,undefined,expression);
 for(const setup of ['N=1000\nN=2000','N=runtime','N=1000\nN+=1','if flag:\n N=1000\nelse:\n N=2000'])assert.equal((await py(setup+'\nhashlib.pbkdf2_hmac("sha256",p,s,N)'))?.kdf?.parameters.iterations,undefined,setup);
 assert.equal((await py('def run(n):\n hashlib.pbkdf2_hmac("sha256",p,s,n)\nrun(600000)'))?.kdf?.parameters.iterations,600000);
 assert.equal((await py('def run(n):\n hashlib.pbkdf2_hmac("sha256",p,s,n)\nrun(1000)\nrun(2000)'))?.kdf?.parameters.iterations,undefined);
 assert.equal((await py('SALT="fi"+"xed"\nhashlib.scrypt(p,salt=SALT,n=1024,r=8,p=1)'))?.kdf?.parameters.saltBytes,5);
 assert.equal((await py('SALT=b"fixed"\nALIAS=SALT\nhashlib.scrypt(p,salt=ALIAS,n=1024,r=8,p=1)'))?.kdf?.parameters.saltBytes,5);
 assert.equal((await py('SALT='+Array(14).fill('"x"').join("+")+'\nhashlib.scrypt(p,salt=SALT,n=1024,r=8,p=1)'))?.kdf?.parameters.saltBytes,14);
 assert.equal(js('const a={N:1024};const b=a;const d=b;c.scryptSync(p,s,32,d)')?.kdf?.parameters.N,1024);
 assert.equal((await py('a={"n":1024}\nb=a\nc=b\nhashlib.scrypt(p,salt=s,**c)'))?.kdf?.parameters.N,1024);
 assert.equal((await py('if flag:\n opts={"n":1024}\nhashlib.scrypt(p,salt=s,**opts)'))?.kdf?.parameters.N,undefined);
 const objectKnown=js('const N=2**14;const opts={N,r:8,p:5};const alias=opts;c.scryptSync(p,s,32,alias)');
 assert.equal(objectKnown?.kdf?.parameters.N,16384);assert.equal(objectKnown?.kdf?.parameters.r,8);assert(objectKnown?.evidence.some(e=>e.kind==="kdf-options-object"));
 for(const setup of ['const opts={N:1024};opts.N=2048;', 'let opts={N:1024};', 'const opts={N:1024};unknown(opts);', 'const opts={N:1024};const alias=opts;alias.N=2048;', 'export const opts={N:1024};', 'const opts={N:1024,...runtime};', 'const opts={N:1024,cost:2048};', 'const opts={get N(){return 1024}};'])assert.equal(js(setup+'c.scryptSync(p,s,32,opts)')?.kdf?.parameters.N,undefined,setup);
 const dictKnown=await py('opts={"n":2**14,"r":8,"p":5,"dklen":32}\nalias=opts\nhashlib.scrypt(p,salt=s,**alias)');
 assert.equal(dictKnown?.kdf?.parameters.N,16384);assert.equal(dictKnown?.kdf?.parameters.outputBytes,32);assert(dictKnown?.evidence.some(e=>e.kind==="kdf-options-dictionary"));
 assert.equal((await py('hashlib.pbkdf2_hmac(**{"hash_name":"sha256","password":b"fixture","salt":b"salt","iterations":1000*600,"dklen":32})'))?.kdf?.parameters.iterations,600000);
 for(const setup of ['opts={"n":1024}\nopts["n"]=2048', 'opts={"n":1024}\nopts.update(runtime)', 'opts={"n":1024}\nunknown(opts)', 'opts={"n":1024}\nalias=opts\nalias["n"]=2048', 'opts={"n":1024,**runtime}', 'opts={"n":runtime}', 'opts={"n":1024}\nopts={"n":2048}'])assert.equal((await py(setup+'\nhashlib.scrypt(p,salt=s,**opts)'))?.kdf?.parameters.N,undefined,setup);
 // Repeated literal keys collapse before expansion. Duplicate call keywords below remain ambiguous.
 assert.equal((await py('opts={"n":1024,"n":2048}\nhashlib.scrypt(p,salt=s,**opts)'))?.kdf?.parameters.N,2048);
 assert.equal((await py('opts={"n":2048,"n":1024}\nhashlib.scrypt(p,salt=s,**opts)'))?.kdf?.parameters.N,1024);
 assert.equal((await py('hashlib.scrypt(p,salt=s,n=1024,**{"n":2048})'))?.kdf?.parameters.N,undefined);
 const nodeSource=readFileSync("tests/kdf-development/node-parameters.ts","utf8");
 const nodeFindings=annotateSource(nodeSource,"node-parameters.ts",[]).findings.filter(f=>f.dataFlow?.kdf);
 const pythonSource=readFileSync("tests/kdf-development/python_parameters.py","utf8");
 const parsed=await annotatePython(pythonSource,python,[],"python_parameters.py");assert.equal(parsed.status,"parsed");
 const pythonFindings=parsed.findings.filter(f=>f.dataFlow?.kdf);assert.equal(nodeFindings.length,3);assert.equal(pythonFindings.length,2);
 for(const finding of [...nodeFindings,...pythonFindings]){
  const params=finding.dataFlow!.kdf!;assert.equal(params.parameters.outputBytes,32);assert.equal(params.passwordStorage,"unknown");
  if(finding.rule.name==="PBKDF2 API")assert.equal(params.parameters.iterations,10000);
  if(finding.rule.name==="scrypt API"){assert.equal(params.parameters.N,16384);assert.equal(params.parameters.r,8);assert.equal(params.parameters.p,5);}
  assert(finding.dataFlow!.evidence.some(e=>e.kind==="bounded-integer"));
 }
 const directory=mkdtempSync(path.join(tmpdir(),"qs-kdf-constants-"));assert(path.resolve(directory).startsWith(path.resolve(tmpdir())+path.sep));
 try{
  writeFileSync(path.join(directory,"parameters.js"),'export const COUNT=1000*600;');
  writeFileSync(path.join(directory,"app.js"),'import {COUNT} from "./parameters.js";import {pbkdf2Sync} from "node:crypto";pbkdf2Sync(p,s,COUNT,32,"sha256");');
  writeFileSync(path.join(directory,"parameters.py"),'COUNT=1000*600\n');
  writeFileSync(path.join(directory,"app.py"),'from parameters import COUNT\nimport hashlib\noptions={"iterations":COUNT}\nhashlib.pbkdf2_hmac("sha256",p,s,**options)\n');
  const child=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",directory,"--python-syntax",python,"--format","json"],{encoding:"utf8",timeout:60000});
  assert.equal(child.status,0,child.stderr);const report=JSON.parse(child.stdout);
  const locations=report.inventory.flatMap((i:any)=>i.locations).filter((l:any)=>l.dataFlow?.kdf);
  assert.equal(locations.length,2);assert(locations.every((l:any)=>l.dataFlow.kdf.parameters.iterations===600000));
 }finally{rmSync(directory,{recursive:true,force:true});}
 console.log("KDF constant/options regressions passed: guarded object/dictionary aliases, integer bindings/arithmetic, digest and salt constants, helper arguments, mutation/branches, overflow, unsupported operations and language-specific division.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

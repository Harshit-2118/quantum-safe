import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {annotatePython} from "../src/lib/python-source-context";

const python=process.env.QS_TEST_PYTHON||"python";
async function scan(body:string){
 const result=await annotatePython("import hashlib\n"+body,python,[],"dictionary-constants.py");
 assert.equal(result.status,"parsed");
 const finding=result.findings.find(f=>f.dataFlow?.kdf);
 assert(finding,"KDF call remains inventoried even when parameters are unknown");
 assert.equal(finding.dataFlow!.kdf!.passwordStorage,"unknown");
 return finding.dataFlow!;
}
async function main(){
 const known=await scan('BASE=2\nN=BASE**14\nR=4+4\nP=3+2\nLENGTH=256//8\nopts={"n":N,"r":R,"p":P,"dklen":LENGTH}\nalias=opts\nhashlib.scrypt(password,salt=salt,**alias)');
 assert.deepEqual(known.kdf!.parameters,{outputBytes:32,N:16384,r:8,p:5});
 assert(known.evidence.some(e=>e.kind==="kdf-dictionary-constant"));
 const strings=await scan('COUNT=1000*600\nHASH="sha"+"256"\nSALT=b"fixture-salt"\nopts={"hash_name":HASH,"iterations":COUNT,"dklen":32,"salt":SALT,"password":password}\nhashlib.pbkdf2_hmac(**opts)');
 assert.equal(strings.kdf!.parameters.iterations,600000);assert.equal(strings.kdf!.parameters.digest,"sha256");assert.equal(strings.kdf!.parameters.saltBytes,12);
 assert(!JSON.stringify(strings).includes("fixture-salt"));
 assert.equal((await scan('N=2**14\nhashlib.scrypt(password,salt=salt,**{"n":N,"r":8,"p":5})')).kdf!.parameters.N,16384);
 assert.equal((await scan('def run():\n N=2**14\n opts={"n":N,"r":8,"p":5}\n hashlib.scrypt(password,salt=salt,**opts)\nrun()')).kdf!.parameters.N,16384);
 assert.equal((await scan('def run(n):\n opts={"n":n,"r":8,"p":5}\n hashlib.scrypt(password,salt=salt,**opts)\nrun(16384)')).kdf!.parameters.N,16384);
 assert.equal((await scan('def run(n):\n opts={"n":n,"r":8,"p":5}\n hashlib.scrypt(password,salt=salt,**opts)\nrun(16384)\nrun(32768)')).kdf!.parameters.N,undefined);
 assert.equal((await scan('def run(n):\n opts={"n":n,"r":8}\n hashlib.scrypt(password,salt=salt,**opts)\nrun(16384)\nrun(runtime)')).kdf!.parameters.N,undefined);
 for(const body of [
  'opts={"n":N,"r":8}\nN=16384\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=1024\nopts={"n":N,"r":8}\nN=16384\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=1024\nopts={"n":N,"r":8}\nN+=1\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=runtime\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
  'if flag:\n N=1024\nelse:\n N=16384\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=16384\ndef run(N):\n opts={"n":N,"r":8}\n hashlib.scrypt(password,salt=salt,**opts)',
  'N=16384\ndef run():\n opts={"n":N,"r":8}\n N=1024\n hashlib.scrypt(password,salt=salt,**opts)\nrun()',
  'N=16384\ndef change():\n global N\n N=1024\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=True\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=2**54\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
  'N=16384\nopts={"n":pow(N,1),"r":8}\nhashlib.scrypt(password,salt=salt,**opts)',
 ]){const result=await scan(body);assert.equal(result.kdf!.parameters.N,undefined,body);assert.equal(result.kdf!.parameters.r,8,body);}
 assert.equal((await scan('N=16384\nalias=opts\nopts={"n":N,"r":8}\nhashlib.scrypt(password,salt=salt,**alias)')).kdf!.parameters.N,undefined);
 for(const action of ['opts["n"]=32768','alias=opts\nalias.update(runtime)','unknown(opts)']){
  assert.equal((await scan('N=16384\nopts={"n":N,"r":8}\n'+action+'\nhashlib.scrypt(password,salt=salt,**opts)')).kdf!.parameters.N,undefined);
 }
 const development=await annotatePython(readFileSync("tests/kdf-development/python_parameters.py","utf8"),python,[],"python_parameters.py");
 assert.equal(development.status,"parsed");const locations=development.findings.filter(f=>f.dataFlow?.kdf);assert.equal(locations.length,2);
 const scrypt=locations.find(f=>f.rule.name==="scrypt API")!.dataFlow!;
 assert.equal(scrypt.kdf!.parameters.N,16384);assert.equal(scrypt.kdf!.parameters.outputBytes,32);
 assert(scrypt.evidence.some(e=>e.kind==="kdf-dictionary-constant"));
 console.log("Python KDF dictionary constants passed: construction-time values, arithmetic, strings/bytes, helper contexts, shadowing, mutation, unknowns and development source.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

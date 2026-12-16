import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
const js=(body:string)=>annotateSource('import {scryptSync} from "node:crypto";\n'+body,"spread.ts",[]).findings.find(f=>f.dataFlow?.kdf)?.dataFlow;
const python=process.env.QS_TEST_PYTHON||"python";
async function py(body:string){const result=await annotatePython('import hashlib\n'+body,python,[],"unpack.py");assert.equal(result.status,"parsed");const finding=result.findings.find(f=>f.dataFlow?.kdf);assert(finding);return finding.dataFlow!;}
async function main(){
 const known=js('const N=2**14;const base={N,r:8};const alias=base;const opts={...alias,p:5};scryptSync(password,salt,32,opts)');
 assert.deepEqual(known?.kdf?.parameters,{outputBytes:32,N:16384,r:8,p:5});assert.equal(known.kdf!.passwordStorage,"unknown");
 const commonjs=annotateSource('const {scryptSync}=require("node:crypto");const base={N:16384,r:8};scryptSync(password,salt,32,{...base,p:5});',"spread.js",[]).findings.find(f=>f.dataFlow?.kdf);
 assert.equal(commonjs?.dataFlow?.kdf?.parameters.N,16384);
 assert.equal(js('const base={N:runtime};scryptSync(password,salt,32,{...base,N:16384})')?.kdf?.parameters.N,16384);
 assert.equal((await py('base={"n":runtime}\nopts={**base,"n":16384}\nhashlib.scrypt(password,salt=salt,**opts)')).kdf!.parameters.N,16384);
 for(const expression of ['{...{N:1024},N:16384}', '{N:1024,...{N:16384}}','{...{...{N:16384}}}'])assert.equal(js('scryptSync(password,salt,32,'+expression+')')?.kdf?.parameters.N,16384,expression);
 for(const body of [
 'const base={N:1024};base.N=16384;scryptSync(password,salt,32,{...base})',
 'const base={N:1024};unknown(base);scryptSync(password,salt,32,{...base})',
 'const base={N:1024};const alias=base;alias.N=16384;scryptSync(password,salt,32,{...alias})',
 'scryptSync(password,salt,32,{...runtime,N:16384})',
 'scryptSync(password,salt,32,{N:16384,...runtime})',
 'scryptSync(password,salt,32,{...{get N(){return 16384}}})',
 'scryptSync(password,salt,32,{...{N:16384},cost:1024})',
 'const opts={...base};const base={N:16384};scryptSync(password,salt,32,opts)',
 'const base={...base};scryptSync(password,salt,32,{...base})'
 ])assert.equal(js(body)?.kdf?.parameters.N,undefined,body);
 const unpack=await py('N=2**14\nbase={"n":N,"r":8}\nalias=base\nopts={**alias,"p":5,"dklen":32}\nhashlib.scrypt(password,salt=salt,**opts)');
 assert.deepEqual(unpack.kdf!.parameters,{outputBytes:32,N:16384,r:8,p:5});assert.equal(unpack.kdf!.passwordStorage,"unknown");
 for(const expression of ['{**{"n":1024},"n":16384}', '{"n":1024,**{"n":16384}}','{**{**{"n":16384}}}'])assert.equal((await py('hashlib.scrypt(password,salt=salt,**'+expression+')')).kdf!.parameters.N,16384,expression);
 for(const body of [
 'base={"n":1024}\nbase["n"]=16384\nopts={**base}\nhashlib.scrypt(password,salt=salt,**opts)',
 'base={"n":1024}\nunknown(base)\nopts={**base}\nhashlib.scrypt(password,salt=salt,**opts)',
 'N=1024\nbase={"n":N}\nN=16384\nopts={**base}\nhashlib.scrypt(password,salt=salt,**opts)',
 'opts={**runtime,"n":16384}\nhashlib.scrypt(password,salt=salt,**opts)',
 'opts={"n":16384,**runtime}\nhashlib.scrypt(password,salt=salt,**opts)',
 'opts={**base}\nbase={"n":16384}\nhashlib.scrypt(password,salt=salt,**opts)',
 'base={**base}\nhashlib.scrypt(password,salt=salt,**base)',
 'base={"n":16384}\nhashlib.scrypt(password,salt=salt,n=1024,**base)',
 'base={"n":16384}\nhashlib.scrypt(password,salt=salt,**base,**{"n":1024})'
 ])assert.equal((await py(body)).kdf!.parameters.N,undefined,body);
 const fields=Array.from({length:64},(_,i)=>`"field${i}":0`).join(',');
 assert.equal((await py('base={'+fields+'}\nopts={**base,"n":16384}\nhashlib.scrypt(password,salt=salt,**opts)')).kdf!.parameters.N,undefined);
 const large=Array.from({length:64},(_,i)=>`field${i}:0`).join(',');
 assert.equal(js('scryptSync(password,salt,32,{...{'+large+'},N:16384})')?.kdf?.parameters.N,undefined);
 const nested='{...'.repeat(24)+'{N:16384}'+'}'.repeat(24);assert.equal(js('scryptSync(password,salt,32,'+nested+')')?.kdf?.parameters.N,undefined);
 const jsDev=annotateSource(readFileSync("tests/kdf-development/node-parameters.ts","utf8"),"node-parameters.ts",[]).findings.find(f=>f.rule.name==="scrypt API");assert.equal(jsDev?.dataFlow?.kdf?.parameters.N,16384);
 const pyDev=await annotatePython(readFileSync("tests/kdf-development/python_parameters.py","utf8"),python,[],"python_parameters.py");assert.equal(pyDev.findings.find(f=>f.rule.name==="scrypt API")?.dataFlow?.kdf?.parameters.N,16384);
 console.log("KDF spread regressions passed: aliases, nested copies, overwrite order, unknowns, mutation/escapes, conflicting keywords, cycles, bounds and development source.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

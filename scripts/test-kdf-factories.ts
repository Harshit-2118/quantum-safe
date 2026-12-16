import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
const js=(body:string)=>annotateSource('import {scryptSync} from "node:crypto";\n'+body,"factories.ts",[]).findings.find(f=>f.dataFlow?.kdf)?.dataFlow;
const python=process.env.QS_TEST_PYTHON||"python";
async function py(body:string){const result=await annotatePython('import hashlib\n'+body,python,[],"factories.py");assert.equal(result.status,"parsed");const found=result.findings.find(f=>f.dataFlow?.kdf);assert(found);return found.dataFlow!;}
async function main(){
 const direct=js('function make(){return {N:16384,r:8,p:5}}scryptSync(password,salt,32,make())');assert.equal(direct?.kdf?.parameters.N,16384);assert(direct.evidence.some(e=>e.kind==="kdf-factory-return"));assert(direct.callChains?.length);assert.equal(direct.kdf!.passwordStorage,"unknown");
 for(const body of [
 'const make=()=>({N:16384});const options=make();scryptSync(password,salt,32,options)',
 'function make(n){const local={N:n,r:8};return local}const options=make(2**14);const alias=options;scryptSync(password,salt,32,{...alias,p:5})',
 'function make(){return {N:16384}}function wrap(){return make()}scryptSync(password,salt,32,wrap())',
 'function make(){const base={N:16384};return {...base,r:8}}function derive(settings){scryptSync(password,salt,32,settings)}derive(make())',
 ])assert.equal(js(body)?.kdf?.parameters.N,16384,body);
 assert.equal(js('function make(n){return {N:n}}function derive(settings){scryptSync(password,salt,32,settings)}derive(make(1024));derive(make(16384))')?.kdf?.parameters.N,undefined);
 for(const body of [
 'function make(){const local={N:16384};unknown(local);return local}scryptSync(password,salt,32,make())',
 'function make(){const local={N:16384};local.N=1024;return local}scryptSync(password,salt,32,make())',
 'function make(){return {N:16384}}register(make);scryptSync(password,salt,32,make())',
 'function make(){return {N:16384}}const options=make();scryptSync(password,salt,32,options);options.N=1024',
 'function make(){return {N:16384}}const options=make();options.N=1024;scryptSync(password,salt,32,options)',
 'function make(){return {N:16384}}const options=make();const alias=options;unknown(alias);scryptSync(password,salt,32,options)',
 'function make(){return {N:16384}}unknown(make());scryptSync(password,salt,32,make())',
 'function make(){return {N:16384}}export {make};scryptSync(password,salt,32,make())',
 'function make(){return {N:16384}}const options=make();export {options};scryptSync(password,salt,32,options)',
 'export function make(){return {N:16384}}scryptSync(password,salt,32,make())',
 'function make(){if(flag)return {N:16384};return {N:1024}}scryptSync(password,salt,32,make())',
 'function make(){return make()}scryptSync(password,salt,32,make())',
 'function make(n){return {N:n}}scryptSync(password,salt,32,make(runtime))',
 'function make(){return {get N(){return 16384}}}scryptSync(password,salt,32,make())',
 'function make(){return {N:16384}}const factory=make;scryptSync(password,salt,32,factory())',
 ])assert.equal(js(body)?.kdf?.parameters.N,undefined,body);
 const pythonDirect=await py('def make():\n return {"n":16384,"r":8,"p":5}\nhashlib.scrypt(password,salt=salt,**make())');assert.equal(pythonDirect.kdf!.parameters.N,16384);assert(pythonDirect.evidence.some(e=>e.kind==="kdf-factory-return"));assert.equal(pythonDirect.kdf!.passwordStorage,"unknown");
 for(const body of [
 'def make(n):\n local={"n":n,"r":8}\n return local\noptions=make(2**14)\nalias=options\nhashlib.scrypt(password,salt=salt,**{**alias,"p":5})',
 'def make():\n return {"n":16384}\ndef wrap():\n return make()\nhashlib.scrypt(password,salt=salt,**wrap())',
 'def make():\n base={"n":16384}\n return {**base,"r":8}\ndef derive(settings):\n hashlib.scrypt(password,salt=salt,**settings)\nderive(make())',
 ])assert.equal((await py(body)).kdf!.parameters.N,16384,body);
 assert.equal((await py('def make(n):\n return {"n":n}\ndef derive(settings):\n hashlib.scrypt(password,salt=salt,**settings)\nderive(make(1024))\nderive(make(16384))')).kdf!.parameters.N,undefined);
 for(const body of [
 'class Config:\n def make(self):\n  return {"n":16384}\nconfig=Config()\nhashlib.scrypt(password,salt=salt,**config.make())',
 'def make():\n local={"n":16384}\n unknown(local)\n return local\nhashlib.scrypt(password,salt=salt,**make())',
 'def make():\n local={"n":16384}\n local["n"]=1024\n return local\nhashlib.scrypt(password,salt=salt,**make())',
 'def make():\n return {"n":16384}\nregister(make)\nhashlib.scrypt(password,salt=salt,**make())',
 'def make():\n return {"n":16384}\noptions=make()\nhashlib.scrypt(password,salt=salt,**options)\noptions["n"]=1024',
 'def make():\n return {"n":16384}\noptions=make()\noptions["n"]=1024\nhashlib.scrypt(password,salt=salt,**options)',
 'def make():\n return {"n":16384}\noptions=make()\nalias=options\nunknown(alias)\nhashlib.scrypt(password,salt=salt,**options)',
 'def make():\n return {"n":16384}\nunknown(make())\nhashlib.scrypt(password,salt=salt,**make())',
 '@decorator\ndef make():\n return {"n":16384}\nhashlib.scrypt(password,salt=salt,**make())',
 'def make():\n if flag:\n  return {"n":16384}\n return {"n":1024}\nhashlib.scrypt(password,salt=salt,**make())',
 'def make():\n return make()\nhashlib.scrypt(password,salt=salt,**make())',
 'def make(n):\n return {"n":n}\nhashlib.scrypt(password,salt=salt,**make(runtime))',
 'def make():\n return {"n":16384}\nfactory=make\nhashlib.scrypt(password,salt=salt,**factory())',
 ])assert.equal((await py(body)).kdf!.parameters.N,undefined,body);
 const nodeDev=annotateSource(readFileSync("tests/kdf-development/node-parameters.ts","utf8"),"node-parameters.ts",[]).findings.find(f=>f.rule.name==="scrypt API");assert.equal(nodeDev?.dataFlow?.kdf?.parameters.N,16384);assert(nodeDev?.dataFlow?.evidence.some(e=>e.kind==="kdf-factory-return"));
 const pyDev=await annotatePython(readFileSync("tests/kdf-development/python_parameters.py","utf8"),python,[],"python_parameters.py");const pythonDev=pyDev.findings.find(f=>f.rule.name==="scrypt API")?.dataFlow;assert.equal(pythonDev?.kdf?.parameters.N,16384);assert(pythonDev?.evidence.some(e=>e.kind==="kdf-factory-return"));
 console.log("KDF factories passed: direct/local returns, caller constants, aliases, copies, wrappers, conflicts, escapes/mutation, unknowns, recursion and development source.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

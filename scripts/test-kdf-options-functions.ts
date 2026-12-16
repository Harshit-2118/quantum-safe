import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
const js=(body:string)=>annotateSource('import {scryptSync} from "node:crypto";\n'+body,"options-functions.ts",[]).findings.find(f=>f.dataFlow?.kdf)?.dataFlow;
const python=process.env.QS_TEST_PYTHON||"python";
async function py(body:string){const result=await annotatePython('import hashlib\n'+body,python,[],"options-functions.py");assert.equal(result.status,"parsed");const found=result.findings.find(f=>f.dataFlow?.kdf);assert(found);return found.dataFlow!;}
async function main(){
 const node=js('function derive(options){scryptSync(password,salt,32,options)}const N=2**14;const config={N,r:8,p:5};derive(config)');
 assert.equal(node?.kdf?.parameters.N,16384);assert.equal(node.kdf!.parameters.r,8);assert(node.callChains?.length);assert(node.evidence.some(e=>e.kind==="kdf-options-object"));
 assert.equal(js('function derive(options){scryptSync(password,salt,32,{...options,p:5})}function forward(config){derive(config)}forward({N:16384,r:8})')?.kdf?.parameters.N,16384);
 assert.equal(js('function derive(options){const alias=options;scryptSync(password,salt,32,alias)}derive({N:16384,r:8,p:5})')?.kdf?.parameters.N,16384);
 assert.equal(js('function derive(options){scryptSync(password,salt,32,options)}derive({N:1024});derive({N:16384})')?.kdf?.parameters.N,undefined);
 assert.equal(js('function derive(options){scryptSync(password,salt,32,options)}function forward(config){derive(config)}forward({N:1024});forward({N:16384})')?.kdf?.parameters.N,undefined);
 for(const body of [
 'function derive(options){derive(options);scryptSync(password,salt,32,options)}derive({N:16384})',
 'function derive(options){options.N=16384;scryptSync(password,salt,32,options)}derive({N:1024})',
 'function derive(options){unknown(options);scryptSync(password,salt,32,options)}derive({N:16384})',
 'function derive(options){const alias=options;alias.N=1024;scryptSync(password,salt,32,options)}derive({N:16384})',
 'function derive(options){scryptSync(password,salt,32,options);unknown(options)}derive({N:16384})',
 'function derive(options){scryptSync(password,salt,32,options)}const config={N:16384};unknown(config);derive(config)',
 'function derive(options){scryptSync(password,salt,32,options)}derive(runtime)',
 'function make(){return {N:16384}}scryptSync(password,salt,32,make())',
 'function derive(options){scryptSync(password,salt,32,options)}derive({N:16384});derive(runtime)',
 ])assert.equal(js(body)?.kdf?.parameters.N,undefined,body);
 const pythonKnown=await py('def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\nN=2**14\nconfig={"n":N,"r":8,"p":5,"dklen":32}\nderive(config)');
 assert.equal(pythonKnown.kdf!.parameters.N,16384);assert.equal(pythonKnown.kdf!.parameters.outputBytes,32);assert(pythonKnown.callChains?.length);
 assert.equal((await py('def derive(options):\n hashlib.scrypt(password,salt=salt,**{**options,"p":5})\ndef forward(config):\n derive(config)\nforward({"n":16384,"r":8})')).kdf!.parameters.N,16384);
 assert.equal((await py('def derive(options):\n alias=options\n hashlib.scrypt(password,salt=salt,**alias)\nderive(options={"n":16384})')).kdf!.parameters.N,16384);
 assert.equal((await py('def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":1024})\nderive({"n":16384})')).kdf!.parameters.N,undefined);
 assert.equal((await py('def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\ndef forward(config):\n derive(options=config)\nforward({"n":1024})\nforward({"n":16384})')).kdf!.parameters.N,undefined);
 assert.equal((await py('def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\ndef forward(config):\n derive(options=config)\nforward({"n":16384})')).kdf!.parameters.N,16384);
 for(const body of [
 'def derive(options):\n derive(options)\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":16384})',
 'def derive(options):\n options["n"]=1024\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":16384})',
 'def derive(options):\n unknown(options)\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":16384})',
 'def derive(options):\n alias=options\n alias.update(runtime)\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":16384})',
 'def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\n unknown(options)\nderive({"n":16384})',
 'def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\nconfig={"n":16384}\nunknown(config)\nderive(config)',
 'def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\nderive(runtime)',
 'def make():\n return {"n":16384}\nhashlib.scrypt(password,salt=salt,**make())',
 'def derive(options):\n hashlib.scrypt(password,salt=salt,**options)\nderive({"n":16384})\nderive(runtime)',
 ])assert.equal((await py(body)).kdf!.parameters.N,undefined,body);
 const nodeDev=annotateSource(readFileSync("tests/kdf-development/node-parameters.ts","utf8"),"node-parameters.ts",[]).findings.find(f=>f.rule.name==="scrypt API");assert.equal(nodeDev?.dataFlow?.kdf?.parameters.N,16384);
 const pyDev=await annotatePython(readFileSync("tests/kdf-development/python_parameters.py","utf8"),python,[],"python_parameters.py");assert.equal(pyDev.findings.find(f=>f.rule.name==="scrypt API")?.dataFlow?.kdf?.parameters.N,16384);
 console.log("Cross-function KDF options passed: inputs, forwarding, copies, caller conflicts, mutation/escape guards, unsupported returns and development source.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

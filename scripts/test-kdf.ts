import {spawnSync} from "node:child_process";
import {mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {assertContract} from "../src/lib/report-contracts";
import assert from "node:assert/strict";
import {annotateSource} from "../src/lib/source-context";
import {annotatePython} from "../src/lib/python-source-context";
import {scanText,aggregateResults} from "../src/lib/scanner";
const js=(code:string)=>annotateSource(code,"kdf.ts",scanText(code,"kdf.ts"));
async function main(){
 const names=["pbkdf2","pbkdf2Sync","scrypt","scryptSync","hkdf","hkdfSync"];
 for(const name of names){const args=name.startsWith("pbkdf2")?"password,salt,iterations,length,digest" : name.startsWith("hkdf")?"digest,key,salt,info,length" : "password,salt,length";const result=js(`import {${name} as derive} from 'node:crypto'; derive(${args}${name.endsWith("Sync")?"":",done"});`);const f=result.findings.find(f=>f.dataFlow?.operation==="key-derivation");assert(f,name);assert.equal(f.assessment,"inventory-only");assert.equal(f.dataFlow?.keySizeStatus,"unverified");}
 for(const source of [
  'import * as c from "crypto";const {scryptSync: derive}=c;derive(password,salt,len)',
  'const {pbkdf2: derive}=require("crypto");derive(password,salt,n,len,digest,done)',
  'import {hkdfSync as derive} from "crypto";function helper(){return derive(digest,key,salt,info,len)}helper()',
 ])assert(js(source).findings.some(f=>f.dataFlow?.operation==="key-derivation"));
 for(const source of [
  'import {scrypt} from "other";scrypt(p,s,l)',
  'import * as c from "crypto";function f(c){c.scrypt(p,s,l)}',
  'import * as c from "crypto";c.scrypt=custom;c.scrypt(p,s,l)',
  'import {scrypt as d} from "crypto";d=custom;d(p,s,l)',
  '// TODO pbkdf2 scrypt hkdf',
 ])assert(!js(source).findings.some(f=>f.dataFlow?.operation==="key-derivation"),source);
 const python=process.env.QS_TEST_PYTHON||"python";
 for(const source of [
  'import hashlib\nhashlib.pbkdf2_hmac(digest,password,salt,count)',
  'from hashlib import scrypt as derive\nderive(password,salt=salt,n=n,r=r,p=p)',
  'import hashlib as h\nf=h.pbkdf2_hmac\nf("sha256",password,salt,count)',
 ]){const result=await annotatePython(source,python,scanText(source,"kdf.py"),"kdf.py");assert.equal(result.status,"parsed");assert(result.findings.some(f=>f.dataFlow?.operation==="key-derivation"&&f.assessment==="inventory-only"));}
 for(const source of ['from custom import scrypt\nscrypt(password)', 'import hashlib\nhashlib.scrypt=custom\nhashlib.scrypt(password)', 'import hashlib\ndef f(hashlib):\n hashlib.scrypt(password)']){const result=await annotatePython(source,python,[],"kdf.py");assert.equal(result.status,"parsed");assert(!result.findings.some(f=>f.dataFlow?.operation==="key-derivation"));}
 const before=scanText('RSA.generate(1024)',"legacy.py"),added=js('import {scryptSync} from "crypto";scryptSync(password,salt,length)').findings;
 assert.equal(aggregateResults([...before,...added],2).readiness.score,aggregateResults(before,1).readiness.score);
 assert(!scanText('// PBKDF2 API scrypt API HKDF API',"notes.js").some(f=>f.rule.name.endsWith(" API")));
 const directory=mkdtempSync(path.join(tmpdir(),"qs-kdf-"));assert(path.resolve(directory).startsWith(path.resolve(tmpdir())+path.sep));
 try{
  writeFileSync(path.join(directory,"app.js"),'import {scryptSync} from "node:crypto";const BASE=2;const COST=BASE**10;scryptSync(password,"salt",32,{N:COST,r:8,p:1})');
  const child=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",directory,"--format","json"],{encoding:"utf8",timeout:30000});
  assert.equal(child.status,0,child.stderr);const report=JSON.parse(child.stdout);assertContract("inventory",report);
  assert(report.inventory.some((item:any)=>item.algorithm==="scrypt API"&&item.locations.some((l:any)=>l.dataFlow?.operation==="key-derivation")));
  const location=report.inventory.flatMap((i:any)=>i.locations).find((l:any)=>l.dataFlow?.kdf);assert(location.dataFlow.kdf.warnings.some((w:any)=>w.code==="conditional-scrypt-work-factor"));
  const invalid=structuredClone(report);invalid.inventory.flatMap((i:any)=>i.locations).find((l:any)=>l.dataFlow?.kdf).dataFlow.kdf.passwordStorage="verified";assert.throws(()=>assertContract("inventory",invalid));
  const text=spawnSync(process.execPath,[path.resolve("node_modules/tsx/dist/cli.mjs"),"scripts/cli.ts",directory],{encoding:"utf8",timeout:30000});assert.equal(text.status,0,text.stderr);assert(text.stdout.includes("conditional-scrypt-work-factor"));assert(text.stdout.includes('"N":1024'));
 }finally{rmSync(directory,{recursive:true,force:true});}
 console.log("KDF regressions passed: Node/Python APIs, aliases/helpers, provider shadowing/mutation, references and no readiness credit.");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

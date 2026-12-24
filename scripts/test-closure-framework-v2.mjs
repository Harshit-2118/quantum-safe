// Source-only opt-in version 2. Real parser + subprocess CLI + Ajv 6 schema.
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
import {deepStrictEqual} from 'node:assert';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {resolve,join} from 'node:path';
import {readFileSync,existsSync} from 'node:fs';
const root=resolve(process.env.XXL_JS_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const {analyzeJavaScriptFrameworks:scan}=await import(pathToFileURL(join(root,'src/lib/js-framework-inventory.mjs')).href);
const recipe=(source,path='main.ts',version=2)=>({version,files:[{path,source}]});
const facts=(source,path,role,field)=>scan(recipe(source,path)).facts.filter(v=>v.role===role).map(v=>field?v.detail[field]:v.role);
const E='import express from "express";const app=express();';
const T='express:tls-server-declaration', M='next:middleware-matcher-declaration', P='next:public-env-reference';
const rows=[],run=(id,expected,fn)=>{let actual,state='pass';try{actual=fn();deepStrictEqual(actual,expected);}catch(e){state='fail';if(actual===undefined)actual={error:e.name};}rows.push({id,expected,actual,state});};
run('57-10',[true],()=>facts(E+'import {createServer} from "node:https";createServer({requestCert:true,rejectUnauthorized:true},app);','main.ts',T,'clientTrustChain'));
run('57-11',[],()=>facts(E+'const createServer=fake;createServer({requestCert:true,rejectUnauthorized:true},app);','main.ts',T,'clientTrustChain'));
run('57-12',[null],()=>facts(E+'import {createServer} from "node:https";createServer(dynamic,app);','main.ts',T,'clientTrustChain'));
run('FW2-TLS-NO-CLIENT-CERT',[null],()=>facts(E+'import {createServer} from "node:https";createServer({requestCert:false,rejectUnauthorized:true},app);','main.ts',T,'clientTrustChain'));
run('FW2-TLS-CLIENT-CERT-FALSE',[false],()=>facts(E+'import {createServer} from "node:https";createServer({requestCert:true,rejectUnauthorized:false},app);','main.ts',T,'clientTrustChain'));
run('FW2-TLS-FAKE-APP',[],()=>facts(E+'import {createServer} from "node:https";createServer({requestCert:true,rejectUnauthorized:true},fake);','main.ts',T,'clientTrustChain'));
run('58-10',['literal-list'],()=>facts('export const config={matcher:["/FAKE_PRIVATE_PATH"]};','middleware.ts',M,'matcherState'));
run('58-11',[],()=>facts('const config={matcher:["/FAKE_PRIVATE_PATH"]};','middleware.ts',M,'matcherState'));
run('58-12',['unknown'],()=>facts('export const config={matcher:dynamic};','middleware.ts',M,'matcherState'));
run('FW2-MATCHER-SINGLE',['literal-string'],()=>facts('export const config={matcher:"/FAKE_PRIVATE_PATH"};','src/middleware.ts',M,'matcherState'));
run('FW2-MATCHER-WRITE',[],()=>facts('export const config={matcher:"/one"};config.matcher=other;','src/middleware.ts',M,'matcherState'));
run('58-16',[P],()=>facts('"use client";const x=process.env.NEXT_PUBLIC_FAKE_PRIVATE_VALUE;','app/page.tsx',P));
run('58-17',[],()=>facts('"use client";const process=fake;const x=process.env.NEXT_PUBLIC_FAKE_PRIVATE_VALUE;','app/page.tsx',P));
run('58-18',[],()=>facts('"use client";const x=process.env[key];','app/page.tsx',P));
run('FW2-ENV-WRITE',[],()=>facts('"use client";process.env.NEXT_PUBLIC_FAKE_PRIVATE_VALUE=other;','app/page.tsx',P));
run('FW2-ENV-SERVER',[],()=>facts('"use server";const x=process.env.NEXT_PUBLIC_FAKE_PRIVATE_VALUE;','app/page.tsx',P));
run('FW2-V1-SCOPE',[],()=>scan(recipe('export const config={matcher:"/inert"};','middleware.ts',1)).facts.filter(v=>v.role===M));
const schema=join(root,'schemas/js-framework-inventory-v2.schema.json');
run('FW2-SCHEMA',true,()=>{
 if(!existsSync(schema))return false;
 const A=createRequire(pathToFileURL(join(root,'package.json')))('ajv');const validate=new A().compile(JSON.parse(readFileSync(schema,'utf8')));
 const req={version:2,files:[{path:'middleware.ts',source:'export const config={matcher:"/FAKE_PRIVATE_PATH"};'},{path:'app/page.tsx',source:'"use client";const x=process.env.NEXT_PUBLIC_FAKE_PRIVATE_VALUE;'}]};
 const runCli=args=>{const x=spawnSync(process.execPath,[join(root,'scripts/js-framework-inventory.mjs'),...args],{input:JSON.stringify(req),encoding:'utf8',timeout:15000});return {exit:x.status,data:JSON.parse(x.stdout),stderr:x.stderr};};
 const local=runCli([]),restricted=runCli(['--redact']);
 return local.exit===0&&restricted.exit===0&&validate(local.data)&&validate(restricted.data)&&local.data.version===2&&restricted.data.version===2&&
  local.data.facts.some(x=>x.role===M)&&local.data.facts.some(x=>x.role===P)&&
  restricted.data.counts.some(x=>x.role===M)&&restricted.data.counts.some(x=>x.role===P)&&
  !JSON.stringify([local,restricted]).includes('FAKE_PRIVATE')&&!JSON.stringify(restricted).includes(local.data.files[0].sha256)&&
  !validate({...restricted.data,counts:[{role:'FAKE_PRIVATE',count:1}]});
});
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(x=>x.state===s).length]));
console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:0;

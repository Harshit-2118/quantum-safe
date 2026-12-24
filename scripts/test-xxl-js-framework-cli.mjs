import {createRequire} from 'node:module';import {fileURLToPath,pathToFileURL} from 'node:url';import {resolve,join} from 'node:path';import {spawnSync} from 'node:child_process';import {readFileSync,existsSync} from 'node:fs';import {deepStrictEqual} from 'node:assert';
const local=fileURLToPath(new URL('../',import.meta.url)),root=resolve(process.env.XXL_JS_ROOT??local),script=join(root,'scripts/js-framework-inventory.mjs'),schema=join(root,'schemas/js-framework-inventory-v1.schema.json');
const rows=[];const tests=['XXL-FW-CLI-LOCAL','XXL-FW-CLI-RESTRICTED','XXL-FW-CLI-BAD-JSON','XXL-FW-CLI-DUPLICATE','XXL-FW-CLI-WRONG-VERSION','XXL-FW-CLI-PRIVACY-SCHEMA','XXL-FW-CLI-PARTIAL'];
if(!existsSync(script)||!existsSync(schema)){for(const id of tests)rows.push({id,state:'skip',expected:true,actual:'adapter-unavailable'});}
else{
 const require=createRequire(pathToFileURL(join(root,'package.json')));const Ajv=require('ajv'),validate=new Ajv().compile(JSON.parse(readFileSync(schema,'utf8')));
 const fixture={version:1,files:[{path:'PRIVATE_CANARY/server.ts',source:'import express from "express";const app=express();app.set("private-value",true);'}]};
 const go=(input,args=[])=>{const q=spawnSync(process.execPath,[script,...args],{input:typeof input==='string'?input:JSON.stringify(input),encoding:'utf8',timeout:15000});return {exit:q.status,result:JSON.parse(q.stdout),stderr:q.stderr};};
 const assert=(id,fn)=>{let actual,state='pass';try{actual=fn();deepStrictEqual(actual,true);}catch(e){state='fail';if(actual===undefined)actual=e.name;}rows.push({id,state,expected:true,actual});};
 const local=go(fixture),restricted=go(fixture,['--redact']);
 assert(tests[0],()=>local.exit===0&&validate(local.result)&&local.result.facts.length===2&&local.result.files.length===1&&!JSON.stringify(local.result).includes('PRIVATE_CANARY'));
 assert(tests[1],()=>restricted.exit===0&&validate(restricted.result)&&restricted.result.counts.length===2&&restricted.result.files===undefined&&!JSON.stringify(restricted.result).includes('PRIVATE_CANARY')&&!JSON.stringify(restricted.result).includes(local.result.files[0].sha256));
 assert(tests[2],()=>{const x=go('{');return x.exit===2&&validate(x.result)&&x.result.reasonCodes.includes('invalid-json');});
 assert(tests[3],()=>{const x=go('{"version":1,"version":1,"files":[]}');return x.exit===2&&validate(x.result)&&x.result.reasonCodes.includes('invalid-json');});
 assert(tests[4],()=>{const x=go({...fixture,version:99});return x.exit===2&&validate(x.result)&&x.result.status==='rejected';});
 assert(tests[5],()=>!validate({...restricted.result,privatePath:'PRIVATE_CANARY'})&&!validate({...local.result,facts:[{...local.result.facts[0],detail:{rawSource:'PRIVATE_CANARY'}}]}));
 assert(tests[6],()=>{const x=go({version:1,files:[{path:'a.ts',source:'const x='}]},['--redact']);return x.exit===2&&validate(x.result)&&x.result.status==='partial'&&x.result.counts.length===0;});
}
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(r=>r.state===s).length]));console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:counts.skip?2:0;

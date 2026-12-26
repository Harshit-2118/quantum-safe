import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
import {deepStrictEqual} from 'node:assert';
const root=resolve(process.argv[2]);globalThis.__dirname=join(root,'src/lib');
const {scanText}=await import(pathToFileURL(join(root,'src/lib/scanner.ts')).href);
const {annotateJavaScriptProject}=await import(pathToFileURL(join(root,'src/lib/javascript-project.ts')).href);
const P='import * as provider from "node:crypto";';
const C='const obj=provider.createVerify("sha256");';
const tests=[
['SIGN01',P+C+'obj.update(payload); obj.verify(key,sig);',1,1],
['SIGN02',P+C+'const alias=obj; alias.update(payload); alias.verify(key,sig);',1,1],
['SIGN03',P+'provider.createVerify("sha256").update(data).verify(key,sig);',1,1],
['SIGN04',P+C+'callee(obj);obj.verify(key,sig);',1,0],
['SIGN05',P+C+'obj.verify = other;obj.verify(key,sig);',1,0],
['SIGN06',P+C+'function f(){obj.verify(key,sig)}',1,0],
['SIGN07',P+C+'cond && obj.verify(key,sig);',1,0],
['SIGN08',P+C+'obj.verify(key,sig); returnValue(obj);',1,0],
['SIGN09',P+C+'obj.verify(key);',1,0],
['SIGN10',P+'const obj=provider.createSign("sha256");obj.update(data);obj.sign(key);',1,1],
['SIGN11',P+'const obj=provider.createSign("sha256");obj.verify(key,sig);',1,0],
['SIGN12',P+'const obj=provider.createVerify("sha256");const alias=obj;alias.sign(key);obj.verify(key,sig);',1,0],
['SIGN13','const provider={createVerify(){return {verify(){}}}};const obj=provider.createVerify("sha256");obj.verify(key,sig);',0,0],
['SIGN14',P+'const obj=provider.createVerify("sha256");{const obj=other;obj.verify(key,sig)} obj.verify(key,sig);',1,1],
['SIGN15',P+'const obj=provider.createVerify("sha256");obj.update(data);',1,0],
['SIGN16',P+'function f(){const obj=provider.createVerify("sha256"); return obj.verify(key,sig)}',1,1],
['SIGN17',P+'const obj=provider.createVerify("sha256");const fn=obj.verify;fn(key,sig);',1,0],
['SIGN18',P+'const obj=provider.createVerify("sha256");if(flag){obj.verify(key,sig)}',1,0],
['SIGN19',P+'const obj=provider.createSign("sha256");obj.update(data).sign(key);',1,1],
['SIGN20',P+'const obj=provider.createVerify("sha256");obj.verify(...values);',1,0],
];
const results=[];
for (const [id,source,wantRows,wantConsumers] of tests){
 const path='unit.ts';
 const r=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}]).files[0];
 const facts=r.findings.filter(v=>v.dataFlow?.resolvedCallee?.match(/^node:crypto\.create(?:Verify|Sign)$/));
 const consumers=facts.flatMap(v=>v.dataFlow.evidence.filter(e=>e.kind==='signature-sign-consumer'||e.kind==='signature-verify-consumer'));
 const observed=[facts.length,consumers.length],expected=[wantRows,wantConsumers];
 const status=JSON.stringify(observed)===JSON.stringify(expected)?'pass':'fail';
 results.push({id,observed,expected,status,parser:r.status});
}
for(const r of results)console.log(JSON.stringify(r));
process.exitCode=results.some(x=>x.status==='fail')?1:0;

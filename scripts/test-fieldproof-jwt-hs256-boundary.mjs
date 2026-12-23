// Scope audit of existing JWT HS256 text rule and native parser binding.
// Does not assert third-party package identity or JWT provider operation.
import {scanText}from'../src/lib/scanner';import{annotateSource}from'../src/lib/source-context';
const cases=[
 ['FP04-JWT-HS256-SIGN','import jwt from "jsonwebtoken";jwt.sign(data,key,{algorithm:"HS256"});'],
 ['FP04-JWT-HS256-VERIFY','import jwt from "jsonwebtoken";jwt.verify(token,key,{algorithms:["HS256"]});'],
 ['FP04-JWT-HS256-FAKE','const jwt={sign:()=>0};jwt.sign(data,key,{algorithm:"HS256"});'],
 ['FP04-JWT-HS256-DYNAMIC','import jwt from "jsonwebtoken";const alg=runtime;jwt.sign(data,key,{algorithm:alg});'],
];
const records=cases.map(([id,source])=>{
 const r=annotateSource(source,'fixture.ts',scanText(source,'fixture.ts'));
 const bound=r.findings.filter(f=>f.dataFlow).length,text=r.findings.filter(f=>f.rule.name==='JWT HS256'&&!f.dataFlow).length;
 const pass=r.status==='parsed'&&bound===0&&(id.endsWith('DYNAMIC')?text===0:text===1);
 return{id,state:pass?'pass':'fail',mode:'actual-typescript-parser-boundary',bound,text,parser:r.status,operationCredit:0};
});
const summary={pass:records.filter(r=>r.state==='pass').length,fail:records.filter(r=>r.state==='fail').length,skip:0};
console.log(JSON.stringify({summary,records,nativeJwtOperationCredit:0},null,2));if(summary.fail)process.exitCode=1;

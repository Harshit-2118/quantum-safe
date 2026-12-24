import fs from 'node:fs';import path from 'node:path';import {createRequire} from 'node:module';import {pathToFileURL} from 'node:url';
const [root,fixtures]=process.argv.slice(2);const req=createRequire(pathToFileURL(path.join(root,'package.json')));const Ajv=req('ajv');const ajv=new Ajv();
const schema=JSON.parse(fs.readFileSync(new URL('../../schemas/advanced-policy-v1.schema.json',import.meta.url)));const shape=ajv.compile(schema);
const {readAdvancedPolicy}=await import('../../src/lib/advanced-policy.ts');
const f=JSON.parse(fs.readFileSync(fixtures)),rows=[];
function test(id,value,expected){let result=false;try{readAdvancedPolicy(value,shape);result=true;}catch{}rows.push({id,state:result===expected?'pass':'fail',expected,observed:result});}
test('POL-SCHEMA-LOCAL',f.local,true);test('POL-SCHEMA-RESTRICTED',f.restricted,true);
let x=structuredClone(f.restricted);x.advice[0].operationId='c00001';test('POL-SCHEMA-RESTRICTED-ID',x,false);
x=structuredClone(f.restricted);x.dependencies[0].source='PRIVATE_FAKE_TOKEN';test('POL-SCHEMA-RAW-SOURCE',x,false);
x=structuredClone(f.restricted);x.dataDeclarations[0].effectiveRetentionDays=30;test('POL-SCHEMA-RUNTIME-RETENTION',x,false);
x=structuredClone(f.local);x.advice[0].completion='verified';test('POL-SCHEMA-UNPROVEN-COMPLETION',x,false);
x=structuredClone(f.local);x.advice.push(structuredClone(x.advice[0]));test('POL-SCHEMA-DUPLICATE-OP',x,false);
x=structuredClone(f.local);x.dependencies[0].version='SECRET_VALUE';test('POL-SCHEMA-VERSION-CANARY',x,false);
x=structuredClone(f.restricted);x.dependencies[0].environmentOrdinal=1;test('POL-SCHEMA-ENV-IDENTITY',x,false);
console.log(JSON.stringify({version:1,ajv:req('ajv/package.json').version,results:rows,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;

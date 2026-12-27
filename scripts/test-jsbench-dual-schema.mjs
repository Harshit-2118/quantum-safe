// Validate actual dual replay contract envelopes using supplied trusted Ajv, not a substitute.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
const require=createRequire(import.meta.url), Ajv=require('ajv');
const dir=resolve(process.argv[2]||'');
const root=resolve(dirname(fileURLToPath(import.meta.url)),'..');
const ajv=new Ajv({allErrors:false,jsonPointers:true,schemaId:'auto',unknownFormats:'ignore'});
const tests=[];
for(const [suffix,schema] of [['inputs','input'],['reports','report']]){
 const validate=ajv.compile(JSON.parse(readFileSync(join(root,'schemas',`jsbench-${schema}-v1.schema.json`),'utf8')));
 const lines=readFileSync(join(dir,`detail-jsbench-contract-${suffix}.jsonl`),'utf8').trim().split('\n').map(JSON.parse);
 if(lines.length!==2)throw Error('two mode receipts required');
 for (const row of lines){const ok=validate(row);tests.push({id:`actual-${schema}-${row.mode}`,state:ok?'pass':'fail',reason:ok?null:JSON.stringify(validate.errors).slice(0,180)});const mutant={...row,unapprovedUnknown:true};tests.push({id:`reject-extra-${schema}-${row.mode}`,state:!validate(mutant)?'pass':'fail'});}
}
console.log(JSON.stringify({tests,ajv:require('ajv/package.json').version,pass:tests.filter(x=>x.state==='pass').length,fail:tests.filter(x=>x.state==='fail').length})); process.exitCode=tests.some(x=>x.state==='fail')?1:0;

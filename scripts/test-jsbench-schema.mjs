// Native Ajv kit validation of the closed versioned benchmark input/output.
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {spawnSync} from 'node:child_process';
const require=createRequire(import.meta.url);
const python=process.argv[2];
if(!python || !path.isAbsolute(python)) throw new Error('explicit absolute Python executable required');
const Ajv=require('ajv');
const ajv=new Ajv({allErrors:true});
const schema=name=>JSON.parse(fs.readFileSync(new URL('../schemas/'+name,import.meta.url),'utf8'));
const validIn=ajv.compile(schema('jsbench-input-v1.schema.json'));
const validOut=ajv.compile(schema('jsbench-report-v1.schema.json'));
const child=spawnSync(python,['-I','-B',fileURLToPath(new URL('./test-jsbench-contract.py',import.meta.url)),'--schema-sample'],
 {encoding:'utf8',timeout:10_000,maxBuffer:1_048_576});
if(child.status!==0 || child.error) throw new Error('native Python schema sample unavailable');
const {input,output}=JSON.parse(child.stdout);
const clone=x=>JSON.parse(JSON.stringify(x));
const tests=[];
function test(id,fn){ tests.push([id,fn]); }
function yes(assertion){if(!assertion)throw new Error('assertion failed');}
function rejectInput(id,mutate){test(id,()=>{const v=clone(input);mutate(v);yes(!validIn(v));});}
function rejectOutput(id,mutate){test(id,()=>{const v=clone(output);mutate(v);yes(!validOut(v));});}
test('schema-input-positive',()=>yes(validIn(input)));
test('schema-output-positive',()=>yes(validOut(output)));
rejectInput('schema-input-unknown-version',v=>v.version=99);
rejectInput('schema-input-extra-root',v=>v.unknown=true);
rejectInput('schema-input-extra-row',v=>v.references[0].unknown=true);
rejectInput('schema-input-extra-field',v=>v.references[0].fields.bonus=v.references[0].fields.role);
rejectInput('schema-input-extra-field-metadata',v=>v.references[0].fields.role.bonus=true);
rejectInput('schema-input-missing-basis',v=>delete v.references[0].fields.role.basis);
rejectInput('schema-input-unavailable-value',v=>v.references[0].fields.role.state='unavailable');
rejectInput('schema-input-native-reference',v=>v.references[0].fields.role.basis='native');
rejectInput('schema-input-native-provider',v=>v.predictions[0].fields.provider.basis='native');
rejectInput('schema-input-authenticated-claim',v=>v.predictions[0].fields.authority.basis='authenticated-metadata');
rejectInput('schema-input-unknown-authority',v=>v.predictions[0].fields.authority.value='installed-runtime');
rejectInput('schema-input-authority-without-provider',v=>v.predictions[0].fields.provider={state:'unavailable',value:null,basis:'none',reason:'not-known'});
rejectInput('schema-input-execution-claim',v=>v.predictions[0].fields.reachability={state:'supported',value:'reachable',basis:'source',reason:'wrong'});
rejectInput('schema-input-wrong-coordinate-shape',v=>v.references[0].raw.unit='line-column-utf16');
rejectInput('schema-input-extra-coordinate-field',v=>v.references[0].raw.origin='unknown');
rejectOutput('schema-output-unknown-endpoint',v=>v.endpoints[0].name='combined-headline');
rejectOutput('schema-output-altered-authority-fields',v=>v.endpoints.find(x=>x.name==='authority').requiredFields=['authority']);
rejectOutput('schema-output-invalid-ratio',v=>v.endpoints[0].precision=2);
rejectOutput('schema-output-claim-complete',v=>v.endpoints[0].censusComplete=true);
rejectOutput('schema-output-unknown-field',v=>v.predictions[0].fields.role.untrusted=true);
rejectOutput('schema-output-source-bytes',v=>v.files[0].source='private-data');
let fail=0;
for(const [id,fn] of tests){
 const start=performance.now();
 try{fn();console.log(JSON.stringify({test:id,state:'pass',elapsedMs:Number((performance.now()-start).toFixed(3))}));}
 catch(e){fail++;console.log(JSON.stringify({test:id,state:'fail',reason:e?.message||'unknown',elapsedMs:Number((performance.now()-start).toFixed(3))}));}
}
if(fail)process.exitCode=1;

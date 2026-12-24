// Actual supplied Ajv and trusted typed reader. Independent IDs, no credit reuse.
import fs from 'node:fs';
import {createRequire} from 'node:module';
import {readAdvancedInventory,readNativeCbom} from '../../src/lib/advanced-inventory.ts';
const req=createRequire(import.meta.url),Ajv=req('ajv'),ajv=new Ajv({allErrors:true});
const vi=ajv.compile(JSON.parse(fs.readFileSync(new URL('../../schemas/advanced-inventory-v1.schema.json',import.meta.url))));
const vc=ajv.compile(JSON.parse(fs.readFileSync(new URL('../../schemas/advanced-cbom-v1.schema.json',import.meta.url))));
const x=JSON.parse(fs.readFileSync(0,'utf8'));const rows=[];
const test=(id,f)=>{let p=false;try{p=!!f()}catch{}rows.push({id,state:p?'pass':'fail'});};
const reject=f=>{try{f();return false}catch{return true}};
test('PR-AJV01-local',()=>vi(x.local.inventory)&&vc(x.local)&&readNativeCbom(x.local,vc,vi).inventory.disclosure==='local');
test('PR-AJV02-restricted',()=>vi(x.restricted.inventory)&&vc(x.restricted)&&readNativeCbom(x.restricted,vc,vi).inventory.disclosure==='restricted');
test('PR-AJV03-policy-enum',()=>{const y=structuredClone(x.local),op=y.inventory.components.find(c=>c.policy);op.policy.value='PRIVATE_REVIEW_BAD';return !vc(y)&&reject(()=>readNativeCbom(y,vc,vi));});
test('PR-AJV04-semantic-edge',()=>{const y=structuredClone(x.local);y.inventory.relationships[0].to='c99999';return reject(()=>readNativeCbom(y,vc,vi));});
test('PR-AJV05-disclosure',()=>{const y=structuredClone(x.restricted);y.inventory.components.find(c=>c.kind==='source').position={ordinal:1,line:1,column:1};return reject(()=>readAdvancedInventory(y.inventory,vi));});
console.log(JSON.stringify({counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length},rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;

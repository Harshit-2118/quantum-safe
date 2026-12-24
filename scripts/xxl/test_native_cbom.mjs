// Actual supplied Ajv and typed consumer, JSON fixture supplied by trusted CLI tests.
import {readFileSync} from 'node:fs';import {createRequire} from 'node:module';import {readAdvancedInventory,readNativeCbom} from '../../src/lib/advanced-inventory.ts';
const require=createRequire(import.meta.url), Ajv=require('ajv'),ajv=new Ajv({allErrors:true});
const inv=ajv.compile(JSON.parse(readFileSync(new URL('../../schemas/advanced-inventory-v1.schema.json',import.meta.url))));const cb=ajv.compile(JSON.parse(readFileSync(new URL('../../schemas/advanced-cbom-v1.schema.json',import.meta.url))));
const x=JSON.parse(readFileSync(0,'utf8'));const rows=[];
function test(id,fn){let ok=false;try{ok=fn();}catch{}rows.push({id,state:ok?'pass':'fail'});}
function reject(fn){try{fn();return false;}catch{return true;}}
test('40-19',()=>inv(x.inventory)&&readAdvancedInventory(x.inventory,inv).version===1);
test('40-22',()=>{const z=structuredClone(x);z.inventory.components[0].rawSource='CANARY';return !cb(z)&&reject(()=>readNativeCbom(z,cb,inv));});
test('40-26',()=>{const z=readNativeCbom(x,cb,inv);return z.inventory.components.some(v=>v.kind==='operation'&&v.evidence==='bound-call')&&z.interop.cycloneDX==='not-claimed';});
test('42-11',()=>cb(x)&&!cb({...x,version:2})&&!inv({...x.inventory,score:100})&&reject(()=>readAdvancedInventory({...x.inventory,relationships:x.inventory.relationships.slice(1)},inv)));
console.log(JSON.stringify({version:1,tool:'Ajv '+require('ajv/package.json').version,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length},rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;

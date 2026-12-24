import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=process.argv[2];
const req=createRequire(pathToFileURL(path.join(root,'package.json')));
const Ajv=req('ajv'),ajv=new Ajv();
const schema=JSON.parse(fs.readFileSync(path.join(root,'schemas/advanced-inventory-v1.schema.json')));
const shape=ajv.compile(schema),{readAdvancedInventory}=await import(pathToFileURL(path.join(root,'src/lib/advanced-inventory.ts')).href);
const data=JSON.parse(fs.readFileSync(process.argv[3]));
const tests=[];
function chk(id,value,expected){
 let accepted=false,shapeAccepted=shape(value);
 try{readAdvancedInventory(value,shape);accepted=true;}catch{}
 tests.push({id,expected,shapeAccepted,actual:accepted,state:expected===accepted?'pass':'fail'});
}
chk('QTYP-01-valid',data.valid,true);
chk('QTYP-02-forged-unavailable',data.badCoverage,false);
chk('QTYP-03-wrong-family-parameter',data.wrongParam,false);
chk('QTYP-04-equivalent-position-key-order',data.wrongOrdinal,true);
chk('QTYP-05-mention',data.mention,true);
const cloned=structuredClone(data.valid);cloned.components.find(c=>c.kind==='source').position.line=98;
chk('QTYP-06-source-anchor-mismatch',cloned,false);
const p=structuredClone(data.valid);p.components.find(c=>c.kind==='operation').reason='PRIVATE_FAKE_TOKEN';
chk('QTYP-07-unknown-enum',p,false);
const digest=f=>createHash('sha256').update(fs.readFileSync(path.join(root,f))).digest('hex');
console.log(JSON.stringify({version:1,typedSha256:digest('src/lib/advanced-inventory.ts'),schemaSha256:digest('schemas/advanced-inventory-v1.schema.json'),ajv:req('ajv/package.json').version,tests}));
process.exitCode=tests.some(t=>t.state!=='pass')?1:0;

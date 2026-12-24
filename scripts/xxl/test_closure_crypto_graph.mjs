import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {readFileSync} from 'node:fs';import {join} from 'node:path';
const root=process.argv[2],req=createRequire(pathToFileURL(join(root,'package.json'))),A=req('ajv'),shape=new A().compile(JSON.parse(readFileSync(join(root,'schemas/advanced-inventory-v1.schema.json'))));
const {readAdvancedInventory}=await import(pathToFileURL(join(root,'src/lib/advanced-inventory.ts')));
const cases=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(cases.map(x=>{try{readAdvancedInventory(x,shape);return true;}catch{return false;}})));

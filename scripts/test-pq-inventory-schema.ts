/** Installed Ajv schema shape parity, semantic reader remains mandatory. */
import {createRequire} from "node:module";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {makePqInventory,readPqInventory,type PqReceipt} from "../src/lib/pq-inventory-report";
import type {PqFact} from "../src/lib/pq-inventory-types";
const ids=["restricted-shape","local-shape","unknown-root-field","unknown-row-field","wrong-version","wrong-disclosure","wrong-runtime","unknown-count","semantic-total-independent"];
function main(){
 let Ajv;
 try{const pkg=createRequire(import.meta.url)("ajv");Ajv=pkg.default??pkg;}catch{
  console.log(JSON.stringify({results:ids.map(id=>({id,status:"skip",reason:"installed Ajv unavailable"}))}));process.exitCode=2;return;
 }
 const schema=JSON.parse(readFileSync(new URL("../schemas/pq-inventory-1.0.schema.json",import.meta.url),"utf8"));
 const validate=new Ajv({allErrors:true,strict:false}).compile(schema),results:string[]=[];
 const receipts:PqReceipt[]=[{language:"python",status:"bounded",discovered:1,admitted:1,textSignalFiles:1,observed:0,reasons:[]},
  {language:"javascript-typescript",status:"unavailable",discovered:1,admitted:1,textSignalFiles:0,observed:null,reasons:["missing-parser"]}];
 const fact:PqFact={input:1,line:2,column:1,provider:"python-cryptography",provenance:"documented",family:"ML-KEM",parameter:"ML-KEM-768",
  operation:"key-generation",state:"resolved",reason:"none"};
 const a=makePqInventory(receipts,[{language:"python",result:{status:"bounded",facts:[fact],reasons:[]}}],false);
 const local=makePqInventory(receipts,[{language:"python",result:{status:"bounded",facts:[fact],reasons:[]}}],false,{rootId:"a".repeat(64),selectionId:"b".repeat(64)});
 for(const [id,value] of [["restricted-shape",a],["local-shape",local]] as const){assert(validate(value));assert(readPqInventory(value));results.push(id);}
 for(const [id,value] of [
  ["unknown-root-field",{...a,source:"canary"}],["unknown-row-field",{...a,rows:[{...a.rows[0],path:"canary"}]}],
  ["wrong-version",{...a,version:"9"}],["wrong-disclosure",{...a,scope:local.scope}],
  ["wrong-runtime",{...a,runtimeEvidence:"verified"}],["unknown-count",{...a,rows:[{...a.rows[0],count:1.5}]}]
 ] as const){assert(!validate(value));assert.throws(()=>readPqInventory(value));results.push(id);}
 const contradictory={...a,totals:{...a.totals,records:0}};
 assert(validate(contradictory));assert.throws(()=>readPqInventory(contradictory));results.push("semantic-total-independent");
 console.log(JSON.stringify({results:results.map(id=>({id,status:"pass"}))}));
}
main();

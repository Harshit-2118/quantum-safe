/** Installed Ajv structural parity; explicit semantic reader remains required. */
import assert from "node:assert/strict";
import {createRequire} from "node:module";
import {readFileSync} from "node:fs";
import {readPqProjectInventory} from "../src/lib/pq-project-report";
const ids=["project-schema-restricted","project-schema-local","project-schema-unknown-field","project-schema-bad-version","project-schema-token-disclosure","project-schema-unsafe-count","project-schema-semantic-total"];
function main(){
 let Ajv;
 try{const pkg=createRequire(import.meta.url)("ajv");Ajv=pkg.default??pkg;}catch{
  console.log(JSON.stringify({results:ids.map(id=>({id,status:"skip",reason:"installed Ajv unavailable"}))}));process.exitCode=2;return;
 }
 const ajv=new Ajv({strict:false,allErrors:true});
 const load=(file:string)=>JSON.parse(readFileSync(new URL("../schemas/"+file,import.meta.url),"utf8"));
 ajv.addSchema(load("pq-inventory-1.0.schema.json"),"urn:quantumsafe:pq-inventory:1.0");
 const validate=ajv.compile(load("pq-project-inventory-1.0.schema.json"));
 const base={kind:"quantumsafe-pq-project-inventory",version:"1.0",providerModel:"offline-project-1",
  inventory:{kind:"quantumsafe-pq-inventory",version:"1.0",disclosure:"restricted",runtimeEvidence:"not-collected",scoreCredit:0,walkLimited:false,unsupportedSourceFiles:0,scope:null,
   receipts:[{language:"python",status:"bounded",discovered:1,admitted:1,textSignalFiles:0,observed:0,reasons:[]},
    {language:"javascript-typescript",status:"not-applicable",discovered:0,admitted:0,textSignalFiles:0,observed:null,reasons:[]}],
   rows:[],locations:null,totals:{records:0,resolved:0,experimental:0,textSignalFiles:0}},
  project:{python:{selectedRoots:1,rootsWithAdmitted:1,rootsWithoutAdmitted:0},node:{selectedRoots:1,rootsWithAdmitted:0,rootsWithoutAdmitted:1},aliases:0,packages:0,sourceUnits:1,incomplete:false},
  coverage:{python:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0},node:{graphIncomplete:false,missingPhysicalRoots:0,withheldResolved:0}},configToken:null};
 const local={...base,inventory:{...base.inventory,disclosure:"local",scope:{rootId:"a".repeat(64),selectionId:"b".repeat(64)},locations:[]},configToken:"c".repeat(64)};
 const results:string[]=[];
 for(const [id,v] of [[ids[0],base],[ids[1],local]] as const){assert(validate(v));assert(readPqProjectInventory(v));results.push(id);}
 for(const [id,v] of [[ids[2],{...base,path:"canary"}],[ids[3],{...base,version:"2"}],[ids[4],{...base,configToken:"c".repeat(64)}],[ids[5],{...base,project:{...base.project,sourceUnits:-1}}]] as const){
  assert(!validate(v));assert.throws(()=>readPqProjectInventory(v));results.push(id);
 }
 const wrong={...base,project:{...base.project,sourceUnits:2}};assert(validate(wrong));assert.throws(()=>readPqProjectInventory(wrong));results.push(ids[6]);
 console.log(JSON.stringify({results:results.map(id=>({id,status:"pass"}))}));
}
main();

/** Installed schema parity only. An optional external historical fixture is data, never code. */
import assert from "node:assert/strict";
import {existsSync,readFileSync} from "node:fs";
import {resolve,isAbsolute} from "node:path";
import {parseReviewDesk} from "../src/lib/review-desk";
import {explainDesk,readExplanation,explanationSchema} from "../src/lib/explanation";

async function main(){
 const args=process.argv.slice(2);
 if(args.length!==0&&!(args.length===2&&args[0]==="--historical"&&isAbsolute(args[1])))throw Error("usage");
 if(!existsSync(resolve("node_modules/ajv/package.json"))){console.log(JSON.stringify({status:"unavailable",reason:"local Ajv required"}));return 2;}
 const {default:Ajv}=await import("ajv");
 const schema=JSON.parse(readFileSync("schemas/explanation-1.0.schema.json","utf8"));
 assert.deepEqual(schema,explanationSchema);
 const validate=new Ajv({allErrors:false}).compile(schema);
 const cases:string[]=[];
 function project(bytes:Uint8Array){const model=parseReviewDesk(bytes);assert(model.ok);return explainDesk(model.model);}
 for(const id of ["jwt-measured","tls-aggregate","coverage-loss","restricted","unknowns","no-change","caller-swaps"]){
  const result=project(readFileSync("tests/review-desk/examples/"+id+".json"));
  assert(validate(result));assert(readExplanation(result));cases.push(id);
 }
 if(args.length===2){const result=project(readFileSync(args[1]));assert(validate(result));assert(readExplanation(result));cases.push("historical-supplied-input");}
 const accepted=project(readFileSync("tests/review-desk/examples/jwt-measured.json"));
 const wrong={...accepted,extra:"not allowed"};assert(!validate(wrong));assert(!readExplanation(wrong));cases.push("extra-key-rejected-by-both");
 const wrongVersion={...accepted,schemaVersion:"2.0"};assert(!validate(wrongVersion));assert(!readExplanation(wrongVersion));cases.push("wrong-version-rejected-by-both");
 const contradiction={...accepted,unequalRows:accepted.unequalRows+1};assert(validate(contradiction));assert(!readExplanation(contradiction));cases.push("schema-valid-arithmetic-rejected-by-reader");
 console.log(JSON.stringify({status:"pass",lane:"installed Ajv shape + shared semantic reader",cases}));return 0;
}
main().then(code=>process.exitCode=code).catch(()=>{console.error("Explanation schema parity failed.");process.exitCode=1;});

// Synthetic bounded TS source-only controls; target snippets are never executed.
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {resolve,join} from "node:path";
import {pathToFileURL,fileURLToPath} from "node:url";
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL("../",import.meta.url)));
const get=n=>import(pathToFileURL(join(root,"src/lib",n)).href);
const {annotateJavaScriptProject}=await get("javascript-project.ts");
const {scanText}=await get("scanner.ts");
const prefix='import {createHash as hash} from "node:crypto";\n';
const cases=[
 ["TSL-E01",prefix+'enum H { A="sha256" }\nhash(H.A);',"SHA-256"],
 ["TSL-E02",prefix+'const enum H { A="sha512" }\nhash(H.A);',"SHA-512"],
 ["TSL-E03",prefix+'enum H { A="sha256" }\n(H as any).A="sha1"; hash(H.A);',null],
 ["TSL-E04",prefix+'enum H { A="sha256" }\nopaque(H); hash(H.A);',null],
 ["TSL-E05",prefix+'enum H { A="sha256", B=compute() }\nhash(H.A);',null],
 ["TSL-E06",prefix+'declare enum H { A="sha256" }\nhash(H.A);',null],
 ["TSL-E07",prefix+'enum H { A="sha256" }\nnamespace H { export const B=opaque(); } hash(H.A);',null],
 ["TSL-E08",prefix+'function run(){enum H { A="sha256" } hash(H.A);}',null],
 ["TSL-E09",prefix+'hash(H.A); enum H { A="sha256" }',null],
 ["TSL-E10",prefix+'enum H { A="sha256", B="sha512" }\nhash(H["B"]);',"SHA-512"],
 ["TSL-E11",prefix+'enum H { A="sha256" }\nfunction run(H:any){hash(H.A);}',null],
 ["TSL-E12",prefix+'enum H { A="sha256" }\nconst alias=H; hash(alias.A);',null],
 ["TSL-E13",prefix+'enum H { A="sha256" }\nexport {H as shared}; hash(H.A);',null],
 ["TSL-E14",prefix+'run(); enum H { A="sha256" } function run(){hash(H.A);}',null],
 ["TSL-E15",prefix+'Object.defineProperty(Object.prototype,"A",{set(v){}}); enum H { A="sha256" } hash(H.A);',null],
 ["TSL-E16",prefix+'const enum H { A="sha256" } (eval)(payload); hash(H.A);',null],
 ["TSL-O01",prefix+'const opt={alg:"sha256"} as const satisfies {alg:string};\nhash(opt.alg);',"SHA-256"],
 ["TSL-O02",prefix+'const opt={alg:"sha512"} as const;\nhash(opt["alg"]);',"SHA-512"],
 ["TSL-O03",prefix+'const opt={alg:"sha256"} as const;\n(opt as any).alg="sha1"; hash(opt.alg);',null],
 ["TSL-O04",prefix+'const opt={alg:"sha256"} as const;\nopaque(opt); hash(opt.alg);',null],
 ["TSL-O05",prefix+'const opt={alg:"sha256"} as const;\nconst alias=opt; hash(alias.alg);',null],
 ["TSL-O06",prefix+'const opt={alg:"sha256",...external} as const;\nhash(opt.alg);',null],
 ["TSL-O07",prefix+'const opt={alg:"sha256",alg:"sha512"} as const;\nhash(opt.alg);',null],
 ["TSL-O08",prefix+'const opt={alg:"sha256"} satisfies {alg:string};\nhash(opt.alg);',null],
 ["TSL-O09",prefix+'const opt:Readonly<{alg:string}>={alg:"sha256"};\nhash(opt.alg);',null],
 ["TSL-O10",prefix+'const opt={alg:"sha256"};\nhash(opt.alg);',null,"main.js"],
 ["TSL-O11",prefix+'export const opt={alg:"sha256"} as const;\nhash(opt.alg);',null],
 ["TSL-O12",prefix+'const opt={alg:"sha256",__proto__:"x"} as const;\nhash(opt.alg);',null],
 ["TSL-O13",prefix+'const opt={alg:"sha256"} as const;\nexport {opt as shared}; hash(opt.alg);',null],
 ["TSL-O14",prefix+'run(); const opt={alg:"sha256"} as const; function run(){hash(opt.alg);}',null],
 ["TSL-O15",prefix+'const opt={alg:"sha256"} as const; (eval)(payload); hash(opt.alg);',null],
 ["TSL-I01",'import crypto = require("node:crypto");\ncrypto.createHash("sha384");',"SHA-384"],
 ["TSL-I02",'import type crypto = require("node:crypto");\ncrypto.createHash("sha384");',null],
 ["TSL-I03",'import crypto = local.crypto;\ncrypto.createHash("sha384");',null],
 ["TSL-I04",'const require=external; import crypto = require("node:crypto");\ncrypto.createHash("sha384");',null],
 ["TSL-I05",'import crypto = require("node:crypto");\ncrypto.createHash=external; crypto.createHash("sha384");',null],
 ["TSL-I06",'export import crypto = require("node:crypto");\ncrypto.createHash("sha384");',null],
 ["TSL-T01",prefix+'type hash={x:string};\nhash("sha224");',"SHA-224"],
 ["TSL-T02",'import type {createHash as hash} from "node:crypto";\ntype hash={x:string}; hash("sha224");',null],
 ["TSL-T03",prefix+'type hash={x:string}; function run(hash:any){hash("sha224");}',null],
 ["TSL-T04",prefix+'const hash=external; hash("sha224");',null],
 ["TSL-T05",'type hash={x:string}; hash("sha224");',null],
 ["TSL-T06",prefix+'interface hash { x:string } hash("sha224");',"SHA-224"],
];
const rows=[];
function run(id,source,path,expected){
 const r=annotateJavaScriptProject([{path,source,findings:scanText(source,path)}],false,{});
 const facts=r.files.flatMap(f=>f.findings.flatMap((v,i)=>v.dataFlow?[{family:v.rule.name,callee:v.dataFlow.resolvedCallee,line:f.boundSourceSites?.find(a=>a.ordinal===i+1)?.line??null,column:f.boundSourceSites?.find(a=>a.ordinal===i+1)?.column??null,conditional:v.dataFlow.conditional===true}]:[]));
 const ok=r.files.every(f=>f.status==="parsed")&&(expected===null?facts.length===0:facts.length===1&&facts[0].family===expected&&facts[0].callee==="node:crypto.createHash");
 return {id,expected,facts,status:r.files[0].status,state:ok?"pass":"fail"};
}
for(const [id,source,expected,path="main.ts"] of cases)rows.push(run(id,source,path,expected));
const exposedIds=new Map([["FP270-D022","SHA-256"],["FP270-D077","SHA-256"],["FP270-D083","SHA-384"],["FP270-D084","SHA-224"],["FP270-D085","SHA-512"]]);
const plan=JSON.parse(readFileSync(join(root,"scripts/fieldproof-challenge/challenge-public-v3.json"),"utf8"));
for(const row of plan.cases)if(exposedIds.has(row.id)){
 if(row.files.length!==1||createHash("sha256").update(row.files[0].source).digest("hex")!==row.files[0].sha256)throw Error("exposed source identity");
 rows.push(run(row.id,row.files[0].source,row.files[0].path,exposedIds.get(row.id)));
}
const summary={pass:rows.filter(r=>r.state==="pass").length,fail:rows.filter(r=>r.state==="fail").length};
console.log(JSON.stringify({fidelity:"installed-typescript-parser+native-node-type-strip-resolver",summary,rows},null,2));
if(summary.fail)process.exitCode=1;

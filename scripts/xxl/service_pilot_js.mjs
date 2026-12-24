// Inert predeclared service fixtures, actual parser only. No framework module imports.
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
const root=resolve(process.argv[2]);const req=JSON.parse(readFileSync(0,'utf8'));
let scan;try{({analyzeJavaScriptFrameworks:scan}=await import(pathToFileURL(resolve(root,'src/lib/js-framework-inventory.mjs')).href));}catch(e){if(e.code!=='ERR_MODULE_NOT_FOUND')throw e;}
const rows=[];
for(const c of req){
 if(!scan){rows.push({id:c.id,status:'unavailable',facts:[],deploymentEvidence:'not-collected'});continue;}
 const r=scan({version:1,files:c.files});
 rows.push({id:c.id,status:r.status,facts:r.facts.map(f=>({role:f.role,certainty:f.certainty,activation:f.activation,detail:f.detail})),deploymentEvidence:r.deploymentEvidence,readiness:r.readiness,score:r.score});
}
console.log(JSON.stringify(rows));

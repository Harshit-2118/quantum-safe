// Inert invented fixture factories, no target code is ever executed.
export function restrictedReport(count=0){
 const summary={totalFilesScanned:1,totalFindings:count,reviewRequired:0,staleReviews:0,inventoryOnly:count,bytesScanned:32,incomplete:false};
 const inventory=count?[{algorithm:'MD5',category:'Hash',severity:'High',occurrences:count,filesCount:1,reviewRequired:false,
 findings:Array.from({length:count},(_,i)=>({ordinal:i+1,assessment:'inventory-only',reviewStatus:'unreviewed',actionState:'inventory-observation',evidenceStatus:'observed',planReadiness:'not-required'}))}]:[];
 return{schemaVersion:'1.0',format:'quantumsafe-redacted',sourceSchemaVersion:'1.13',toolVersion:'fixture-tool',disclosure:{profile:'restricted',removed:[],retained:[],correlation:'none'},summary,inventory,tlsConnections:[]};
}
export function syntheticStagingReport(){
 // A schema-valid but deliberately unexecuted, failed fixture; no real evidence.
 return {schemaVersion:'1.0',recipe:{id:'openssl35-hybrid-tls',version:'1.0.0'},recipeSha256:'0'.repeat(64),
 toolVersion:'fixture-tool',clientVersion:'not-executed',nodeVersion:'fixture',platform:'fixture',architecture:'fixture',
 implementation:{status:'unknown',commit:null,dirty:null},startedAt:'2026-01-01T00:00:00Z',finishedAt:'2026-01-01T00:00:00Z',
 environment:'ephemeral loopback staging',port:null,certificatePemSha256:null,stages:[],failures:['synthetic offline writer fixture'],
 passed:false,intentionalFailureExercise:false,finalState:'not executed',scope:'serialization test only'};
}
export const fixtureSource="import {createHash} from 'node:crypto';\ncreateHash('sha256');\n// INERT_PHASE1_PRIVATE_CANARY\n";

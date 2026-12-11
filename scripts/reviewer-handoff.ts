import assert from "node:assert/strict";
import {mkdirSync,writeFileSync,readFileSync} from "node:fs";
import {canonical,sha256} from "../src/lib/frozen-evaluation";
import {checkFreeze,readJson,validateReservation} from "./evaluation-freeze";
export const handoffDirectory="evaluation/reviewer-handoff";
export function handoffFiles(){
  const freeze=checkFreeze(),reservation=readJson("tests/holdout/manifest.json");validateReservation(reservation);
  const families=freeze.configuration.canonicalFamilies;
  const row={id:null,repository:null,path:null,sourceSha256:null,start:null,end:null,language:null,family:null,kind:null,expectedAction:null,purpose:null,rationale:null};
  const schema={
    $schema:"http://json-schema.org/draft-07/schema#",title:"Completed independent source label row",type:"object",additionalProperties:false,
    $comment:"Draft null-valued rows intentionally fail. The frozen reporter checks end > start, overlapping operation spans and run identities.",
    required:Object.keys(row),properties:{
      id:{type:"string",minLength:1},repository:{type:"string",pattern:"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$"},
      path:{type:"string",minLength:1},sourceSha256:{type:"string",pattern:"^[a-f0-9]{64}$"},start:{type:"integer",minimum:0},end:{type:"integer",minimum:1},
      language:{enum:["Python","JavaScript","TypeScript"]},family:{enum:families},kind:{enum:["operation","reference"]},
      expectedAction:{enum:["replace","review","inventory","unknown"]},purpose:{type:"string",minLength:1},rationale:{type:"string",minLength:1},
    },
  };
  const projects=reservation.repositories.map((r:any)=>({repository:r.repository,commit:r.commit,intendedLanguage:r.language,
    pinnedSourceUrl:`https://github.com/${r.repository}/tree/${r.commit}`,
    reviewer:null,adjudicator:null,assignmentStatus:"unassigned",licenseReview:"pending",priorFamiliarity:null,
    sourceFetched:false,sourceInspected:false,scanned:false,detectorOutputSeen:false,
    fileInventorySha256:null,blindLabelsSha256:null,labels:null,results:null,disagreements:[],reviewStatus:"pending"}));
  const instructionsSha256=sha256(canonical(Object.fromEntries(["README.md","RUBRIC.md"].map(file=>[file,readFileSync(handoffDirectory+"/"+file,"utf8").replace(/\r\n/g,"\n")]))));
  const identity={instructionsSha256,freezeId:freeze.freezeId,protocolSha256:freeze.protocolSha256,holdoutSha256:freeze.holdoutSha256,labelSchemaSha256:sha256(canonical(schema)),projects};
  const packet={schemaVersion:1,handoffId:"qsh1-"+sha256(canonical(identity)),status:"prepared-not-assigned",independentReview:"pending",holdoutStatus:"reserved-unopened",
    detectorCommit:freeze.detectorCommit,...identity,
    limitations:["Metadata-only preparation; source links are for a future authorized reviewer, not opened by this tooling.","Language/family coverage, licenses, reviewer independence and source access outside these records have not been verified."]};
  return {
    "projects.json":JSON.stringify(packet,null,2)+"\n",
    "label-row.schema.json":JSON.stringify(schema,null,2)+"\n",
    "label-row.template.json":JSON.stringify(row,null,2)+"\n",
    "labels.template.json":JSON.stringify({schemaVersion:1,status:"draft-unlabeled",freezeId:freeze.freezeId,repository:null,commit:null,reviewer:null,labelsBeforeResults:null,sourceFileListSha256:null,labels:[]},null,2)+"\n",
    "intake.template.json":JSON.stringify({status:"pending",reviewer:null,adjudicator:null,independenceDeclaration:null,priorFamiliarity:null,scopeAcceptedAt:null,protocolSha256:freeze.protocolSha256,freezeId:freeze.freezeId,sourceAccessAuthorizedAt:null,detectorOutputAccessAuthorizedAt:null},null,2)+"\n",
    "access-log.template.csv":"eventId,timestampUtc,reviewer,repository,commit,accessType,sourceFetched,sourceInspected,detectorOutputSeen,authorizationEvidence,artifactSha256,notes\n",
    "file-inventory.template.csv":"repository,commit,path,sourceSha256,bytes,inScope,exclusionRule,reason,licenseStatus,reviewer\n",
    "candidate-map.template.csv":"candidateId,repository,commit,path,sourceSha256,start,end,labelId,predictedFamily,resolution,predictedAction,rawReportSha256,mappingReviewer,mappingRationale\n",
    "disagreements.template.csv":"disagreementId,repository,commit,labelId,firstReviewer,firstDecision,secondReviewer,secondDecision,rationale,evidence,adjudicator,resolution,resolvedAtUtc,status\n",
  };
}
export function checkHandoff(){
  const expected=handoffFiles();
  for(const [file,content] of Object.entries(expected)){
    if(file.endsWith(".json"))assert.deepEqual(readJson(handoffDirectory+"/"+file),JSON.parse(content),"Stale or prematurely completed handoff: "+file);
    else {const actual=readFileSync(handoffDirectory+"/"+file,"utf8").replace(/\r\n/g,"\n");assert.equal(actual,content,"Templates must have headers only: "+file);}
  }
  return JSON.parse(expected["projects.json"]);
}
if(process.argv[1]?.replace(/\\/g,"/").endsWith("/reviewer-handoff.ts")){
  if(process.argv.includes("--check")){const packet=checkHandoff();console.log(`Handoff verified: ${packet.projects.length} pinned projects; unassigned, unopened, independent review pending.`);}
  else if(process.argv.includes("--write")){mkdirSync(handoffDirectory,{recursive:true});for(const [file,content] of Object.entries(handoffFiles()))writeFileSync(handoffDirectory+"/"+file,content);console.log("Wrote metadata-only handoff templates. No source fetched or scanned.");}
  else throw new Error("Use --check or --write. Writes replace template skeletons only; keep reviewer submissions separately.");
}

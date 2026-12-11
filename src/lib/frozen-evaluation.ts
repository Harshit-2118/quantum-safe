// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
export const sha256=(value:string|Buffer)=>createHash("sha256").update(value).digest("hex");
export const canonical=(value:unknown):string=>JSON.stringify(value,(_key,v)=>v&&typeof v==="object"&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
export const families=["RSA","EC","DSA","DH","Ed25519","Ed448","X25519","X448","AES-GCM","ChaCha20-Poly1305","MD5","SHA-1","SHA-224","SHA-256","SHA-384","SHA-512","HMAC","TLS","password-KDF","other-symmetric","other-asymmetric","other-hash","unknown"];
export const configuration={pythonSyntax:true,sourceOnly:true,targetExecution:false,defaultExclusions:[".git",".svn",".hg","node_modules",".next",".nuxt","dist","build","coverage",".venv","venv","__pycache__","vendor","target",".idea",".env",".npmrc",".pypirc",".netrc",".aws",".ssh",".pytest_cache",".ruff_cache"].sort(),excludedPrefix:".env.",maxFileMb:2,evaluationExtensions:[".py",".js",".jsx",".ts",".tsx",".mjs",".cjs"],gitignoreInterpreted:false,additionalExclusions:[],canonicalFamilies:families,scope:"Python and JS/TS source operations including unsupported families"};
export type Freeze={schemaVersion:1;freezeId:string;detectorCommit:string;configuration:typeof configuration;configurationSha256:string;files:{path:string;sha256:string}[];protocolSha256:string;reporterSha256:string;holdoutSha256:string;independentReview:"pending";holdoutStatus:"reserved-unopened"};
type Action="replace"|"review"|"inventory"|"unknown";
type Label={id:string;repository:string;path:string;sourceSha256:string;start:number;end:number;language:"Python"|"JavaScript"|"TypeScript";family:string;kind:"operation"|"reference";expectedAction:Action;purpose:string;rationale:string};
type Candidate={id:string;labelId:string;family:string;resolution:"resolved"|"unknown"|"unsupported";action:Action};
export type EvaluationInput={kind:"synthetic"|"holdout";freezeId:string;detectorCommit:string;configurationSha256:string;run:{nodeVersion:string;pythonVersion:string;cleanCheckout:boolean;artifactSha256:string};repositories:{repository:string;commit:string}[];coverage:{complete:boolean;fileListSha256:string};review:{status:"pending"|"completed";independent:boolean;reviewer:string|null;evidence:string|null;labelsBeforeResults:boolean};labels:Label[];candidates:Candidate[]};
const digest=(v:unknown)=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
const nonempty=(v:unknown)=>typeof v==="string"&&v.trim().length>0;
const actions=["replace","review","inventory","unknown"];
export function interval(success:number,total:number){
  if(!total)return null;
  const z=1.959963984540054,p=success/total,d=1+z*z/total;
  const center=(p+z*z/(2*total))/d, margin=z*Math.sqrt(p*(1-p)/total+z*z/(4*total*total))/d;
  return {low:Math.max(0,center-margin),high:Math.min(1,center+margin)};
}
export function evaluateFrozen(input:EvaluationInput,freeze:Freeze,reserved:{repository:string;commit:string}[]){
  assert(input&&typeof input==="object");assert(["synthetic","holdout"].includes(input.kind));
  assert.equal(input.freezeId,freeze.freezeId);assert.equal(input.detectorCommit,freeze.detectorCommit);
  assert.equal(input.configurationSha256,freeze.configurationSha256);
  assert(input.run&&nonempty(input.run.nodeVersion)&&nonempty(input.run.pythonVersion)&&digest(input.run.artifactSha256));
  assert.equal(typeof input.run.cleanCheckout,"boolean");
  assert(input.coverage&&typeof input.coverage.complete==="boolean"&&digest(input.coverage.fileListSha256));
  assert(input.review&&["pending","completed"].includes(input.review.status));assert.equal(typeof input.review.labelsBeforeResults,"boolean");assert.equal(typeof input.review.independent,"boolean");
  if(input.kind==="holdout"&&input.review.status==="completed")assert(input.review.independent,"Holdout publication needs declared independent review");
  if(input.review.status==="completed")assert(nonempty(input.review.reviewer)&&nonempty(input.review.evidence)&&input.review.labelsBeforeResults,"Completed review needs evidence and prior labels");
  assert(Array.isArray(input.repositories)&&input.repositories.length);assert(Array.isArray(input.labels)&&Array.isArray(input.candidates));
  const repos=new Map<string,string>();
  for(const repo of input.repositories){assert(nonempty(repo.repository)&&/^[a-f0-9]{40}$/.test(repo.commit));assert(!repos.has(repo.repository));repos.set(repo.repository,repo.commit);
    if(input.kind==="holdout")assert(reserved.some(r=>r.repository===repo.repository&&r.commit===repo.commit),"Unpinned holdout revision");}
  if(input.kind==="holdout")assert.equal(repos.size,reserved.length,"Holdout report requires the entire declared reservation");
  if(input.kind==="synthetic")assert([...repos.keys()].every(r=>r.startsWith("synthetic/")),"Synthetic inputs must use invented repositories");
  const labels=new Map<string,Label>();
  for(const label of input.labels){
    assert(nonempty(label.id)&&!labels.has(label.id));assert(repos.has(label.repository));
    assert(nonempty(label.path)&&!label.path.includes("\\")&&!label.path.startsWith("/")&&!label.path.split("/").some(p=>p===".."||p==="."||!p));
    assert(digest(label.sourceSha256)&&Number.isSafeInteger(label.start)&&Number.isSafeInteger(label.end)&&label.start>=0&&label.end>label.start);
    assert(["Python","JavaScript","TypeScript"].includes(label.language));assert(families.includes(label.family));assert(["operation","reference"].includes(label.kind));
    assert(actions.includes(label.expectedAction)&&nonempty(label.purpose)&&nonempty(label.rationale));
    for(const prior of labels.values())if(prior.repository===label.repository&&prior.path===label.path){assert.equal(prior.sourceSha256,label.sourceSha256);if(prior.kind==="operation"&&label.kind==="operation")assert(prior.end<=label.start||label.end<=prior.start,"Overlapping operation labels");}
    labels.set(label.id,label);
  }
  const ids=new Set<string>(),groups=new Map<string,Candidate[]>();
  for(const c of input.candidates){assert(nonempty(c.id)&&!ids.has(c.id));ids.add(c.id);assert(labels.has(c.labelId),"Every emitted candidate needs an adjudicated label");assert(families.includes(c.family)&&["resolved","unknown","unsupported"].includes(c.resolution)&&actions.includes(c.action));groups.set(c.labelId,[...(groups.get(c.labelId)||[]),c]);}
  if(input.kind==="holdout"&&input.review.status==="completed"){assert(/^v?\d+\.\d+\.\d+/.test(input.run.nodeVersion));assert(/^\d+\.\d+\.\d+/.test(input.run.pythonVersion));}
  if(input.kind==="holdout"&&input.coverage.complete)assert([...repos.keys()].every(repo=>[...labels.values()].some(l=>l.repository===repo)),"Complete coverage requires labels for every repository");
  const publish=input.review.status==="completed"&&input.coverage.complete&&input.run.cleanCheckout;
  const summarize=(subset:Label[])=>{
    let tp=0,fp=0,fn=0,unknownCandidates=0,familyDisagreements=0,actionMismatches=0,unknownActions=0,falseReviewWarnings=0,falseReplacementRecommendations=0;
    for(const label of subset){const group=groups.get(label.id)||[],operation=label.kind==="operation";
      const hit=operation&&group.some(c=>c.resolution==="resolved"&&c.family===label.family);
      if(hit)tp++;if(operation&&!hit)fn++;if(group.length&&!hit)fp++;
      unknownCandidates+=group.filter(c=>c.resolution!=="resolved").length;
      familyDisagreements+=group.filter(c=>c.family!==label.family).length;
      if(label.expectedAction!=="unknown"&&group.some(c=>c.action!=="unknown"&&c.action!==label.expectedAction))actionMismatches++;
      if(group.some(c=>c.action==="unknown"))unknownActions++;
      if(label.expectedAction==="inventory"&&group.some(c=>c.action==="review"))falseReviewWarnings++;
      if(label.expectedAction!=="unknown"&&label.expectedAction!=="replace"&&group.some(c=>c.action==="replace"))falseReplacementRecommendations++;
    }
    return {labels:subset.length,operations:subset.filter(l=>l.kind==="operation").length,references:subset.filter(l=>l.kind==="reference").length,tp,fp,fn,unknownCandidates,familyDisagreements,
      metrics:publish?{unadjudicatedActions:subset.filter(l=>l.expectedAction==="unknown").length,precision:tp+fp?tp/(tp+fp):null,recall:tp+fn?tp/(tp+fn):null,precision95:interval(tp,tp+fp),recall95:interval(tp,tp+fn),actionMismatches,unknownActions,falseReviewWarnings,falseReplacementRecommendations}:null};
  };
  const all=[...labels.values()];
  return {schemaVersion:1,inputSha256:sha256(canonical(input)),freezeId:freeze.freezeId,kind:input.kind,
    detectorCommit:input.detectorCommit,configurationSha256:input.configurationSha256,run:input.run,repositories:input.repositories,coverage:input.coverage,reviewDeclaration:input.review,attestationVerified:false,
    status:publish?(input.kind==="synthetic"?"synthetic-only":"operator-attested-results"):"pending-review-or-coverage",
    independentReview:input.kind==="synthetic"?"not-applicable-synthetic":input.review,
    limitations:["Reviewer independence, scope completeness and clean-checkout claims are supplied attestations, not verified by this reporter.","No holdout was opened by this tool. No accuracy or PQ-readiness certification is issued. Wilson intervals describe labeled spans, not repository-cluster or population uncertainty."],
    overall:summarize(all),perLanguage:[...new Set(all.map(l=>l.language))].sort().map(language=>({language,...summarize(all.filter(l=>l.language===language))})),
    perFamily:[...new Set(all.map(l=>l.language+":"+l.family))].sort().map(key=>({key,...summarize(all.filter(l=>l.language+":"+l.family===key))}))};
}

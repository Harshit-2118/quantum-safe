import assert from "node:assert/strict";
import {writeFileSync} from "node:fs";
import {canonical,sha256} from "../src/lib/frozen-evaluation";
import {checkFreeze,readJson} from "./evaluation-freeze";
type Span={repository:string;path:string;sourceSha256:string;start:number;end:number};
type Label=Span&{id:string;family:string;kind:"operation"|"reference";expectedAction:string;language:string;purpose:string;rationale:string};
export type Submission={freezeId:string;kind:"synthetic"|"holdout";repositories:{repository:string;commit:string}[];files:{repository:string;path:string;sourceSha256:string;bytes:number;inScope:boolean;reviewed:boolean;exclusionReason:string|null}[];fileListSha256:string;labels:Label[];blindLabelsSha256:string;candidates:(Span&{id:string})[];candidateArtifactSha256:string;mappings:{candidateId:string;labelId:string;reviewer:string;rationale:string}[];disagreements:{id:string;labelId:string;status:"open"|"resolved";firstDecision:string;secondDecision:string;resolution:string|null;adjudicator:string|null}[]};
const hash=(s:string)=>/^[a-f0-9]{64}$/.test(s);
const key=(s:{repository:string;path:string})=>s.repository+":"+s.path;
export function reconcile(input:Submission,freezeId:string,families:string[],reserved:{repository:string;commit:string}[]){
  assert.equal(input.freezeId,freezeId);assert(["synthetic","holdout"].includes(input.kind));
  assert(Array.isArray(input.repositories)&&input.repositories.length);
  const repos=new Set<string>();for(const r of input.repositories){assert(/^[a-f0-9]{40}$/.test(r.commit));assert(!repos.has(r.repository.toLowerCase()));repos.add(r.repository.toLowerCase());if(input.kind==="synthetic")assert(r.repository.startsWith("synthetic/"));else assert(reserved.some(p=>p.repository===r.repository&&p.commit===r.commit));}
  assert.equal(input.fileListSha256,sha256(canonical(input.files)),"File inventory changed");
  assert.equal(input.blindLabelsSha256,sha256(canonical(input.labels)),"Blind labels changed; preserve the original and record amendments separately");
  assert.equal(input.candidateArtifactSha256,sha256(canonical(input.candidates)),"Candidate artifact changed");
  const files=new Map<string,Submission["files"][number]>();
  for(const f of input.files){assert(input.repositories.some(r=>r.repository===f.repository),"File repository must match a declared pin exactly");assert(typeof f.path==="string"&&!/[:\\]/.test(f.path)&&!f.path.startsWith("/")&&f.path.split("/").every(p=>p&&p!=="."&&p!==".."));assert(hash(f.sourceSha256));assert(Number.isSafeInteger(f.bytes)&&f.bytes>=0);assert.equal(typeof f.inScope,"boolean");assert.equal(typeof f.reviewed,"boolean");if(!f.inScope)assert(f.exclusionReason?.trim());assert(!files.has(key(f)));files.set(key(f),f);}
  const span=(s:Span)=>{const f=files.get(key(s));assert(f&&f.inScope,"Unknown or excluded file");assert.equal(f.sourceSha256,s.sourceSha256);assert(Number.isSafeInteger(s.start)&&Number.isSafeInteger(s.end)&&s.start>=0&&s.end>s.start&&s.end<=f.bytes,"Invalid byte span");};
  const labels=new Map<string,Label>();for(const l of input.labels){assert(l.id?.trim()&&!labels.has(l.id));span(l);assert(families.includes(l.family));assert(["operation","reference"].includes(l.kind));assert(["replace","review","inventory","unknown"].includes(l.expectedAction));assert(["Python","JavaScript","TypeScript"].includes(l.language));assert(l.purpose?.trim()&&l.rationale?.trim());for(const other of labels.values())if(key(l)===key(other)&&l.kind==="operation"&&other.kind==="operation")assert(l.end<=other.start||other.end<=l.start,"Overlapping operation labels");labels.set(l.id,l);}
  const candidates=new Map<string,Submission["candidates"][number]>();for(const c of input.candidates){assert(c.id?.trim()&&!candidates.has(c.id));span(c);candidates.set(c.id,c);}
  const mapped=new Set<string>();for(const m of input.mappings){assert(!mapped.has(m.candidateId),"Duplicate candidate mapping");const c=candidates.get(m.candidateId),l=labels.get(m.labelId);assert(c&&l,"Unknown candidate or label");assert.equal(key(c),key(l));assert.equal(c.sourceSha256,l.sourceSha256);assert(c.start<l.end&&l.start<c.end,"Mapping spans do not overlap");assert(m.reviewer?.trim()&&m.rationale?.trim());mapped.add(m.candidateId);}
  const disputeIds=new Set<string>();for(const d of input.disagreements){assert(d.id?.trim()&&!disputeIds.has(d.id));disputeIds.add(d.id);assert(labels.has(d.labelId)&&d.firstDecision?.trim()&&d.secondDecision?.trim());assert(["open","resolved"].includes(d.status));if(d.status==="resolved")assert(d.resolution?.trim()&&d.adjudicator?.trim());}
  const unmatchedCandidates=[...candidates.keys()].filter(id=>!mapped.has(id));
  const labelsWithoutCandidates=[...labels.keys()].filter(id=>!input.mappings.some(m=>m.labelId===id));
  const unreviewedFiles=[...files.values()].filter(f=>f.inScope&&!f.reviewed).map(key);
  const filesWithoutLabels=[...files.values()].filter(f=>f.inScope&&!input.labels.some(l=>key(l)===key(f))).map(key);
  return {schemaVersion:1,freezeId,inputSha256:sha256(canonical(input)),kind:input.kind,status:unreviewedFiles.length||unmatchedCandidates.length||input.disagreements.some(d=>d.status==="open")?"reconciliation-pending":"structurally-reconciled",independentReview:"pending",metrics:null,
    unreviewedFiles,filesWithoutLabels,unmatchedCandidates,labelsWithoutCandidates,openDisagreements:input.disagreements.filter(d=>d.status==="open").map(d=>d.id),
    counts:{files:files.size,labels:labels.size,candidates:candidates.size,mappedCandidates:mapped.size},
    limitations:["Structural checks do not establish complete labeling, independent review, or truthful artifact hashes. Unmatched labels are retained as potential misses, not discarded.","No source files are opened or fetched. No review is marked complete and no accuracy metrics are issued."]};
}
if(process.argv[1]?.replace(/\\/g,"/").endsWith("/reconcile-labels.ts")){
  const args=process.argv.slice(2),i=args.indexOf("--input"),o=args.indexOf("--output");assert(i>=0&&o>=0&&args[i+1]&&args[o+1],"Use --input submission.json --output reconciliation.json");
  const freeze=checkFreeze();const result=reconcile(readJson(args[i+1]),freeze.freezeId,freeze.configuration.canonicalFamilies,readJson("tests/holdout/manifest.json").repositories);
  writeFileSync(args[o+1],JSON.stringify(result,null,2)+"\n");console.log(JSON.stringify(result.counts));
}

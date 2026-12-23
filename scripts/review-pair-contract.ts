/** ReviewPair artifacts contain only fixed, validated PolicyDiff and viewer outputs. */
import { createHash } from "node:crypto";
import { constants, closeSync, fstatSync, lstatSync, mkdtempSync, openSync, readSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { readDeskBytes, parseReviewDesk, MAX_DESK_BYTES } from "../src/lib/review-desk";
import { readPolicyDiff, policyDiffSchema } from "../src/lib/policy-diff-contract";

export type Disclosure = "restricted" | "detailed";
export type Validation = "installed" | "closed-only";
export type PairSummary = {
  before:number; after:number; mode:"sites"|"aggregate"; restricted:boolean;
  changedFamilies:number; limitedFamilies:number; beforeIncomplete:boolean; afterIncomplete:boolean;
};
const NAMES = ["README.md","comparison.json","manifest.json","review.html"] as const;
const PUBLIC = ["README.md","comparison.json","review.html"] as const;
const MAX_VIEWER = 2*1024*1024;
const MAX_MANIFEST = 16*1024;
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fixedReadme = "# QuantumSafe local review\n\nOpen review.html locally, then choose comparison.json with the file picker. No server, account or upload is required.\n\nThe comparison shows static evidence, not proof of runtime enforcement, deployment security or migration. Restricted mode omits detailed policy facts; opt-in detailed mode carries only closed policy vocabulary and counts. Limited coverage blocks conclusions. Use the viewer’s explicit count-only summary export, then clear the report.\n\nTo verify these four fixed outputs, from a trusted checkout run the documented verify-review-pair command. Checksums check integrity, not authorship. Do not execute or upload untrusted artifacts.\n";
const fail = ():never => { throw new Error("invalid-review-artifacts"); };
const digest = (bytes:Uint8Array):string => createHash("sha256").update(bytes).digest("hex");
const canonical = (raw:unknown):string => JSON.stringify(raw,null,2)+"\n";
const isRecord = (raw:unknown):raw is Record<string,unknown> => typeof raw==="object" && raw!==null && !Array.isArray(raw);
const exact = (raw:unknown,keys:readonly string[]):raw is Record<string,unknown> =>
  isRecord(raw) && Object.keys(raw).length===keys.length && keys.every(key=>Object.hasOwn(raw,key));
const isCount=(v:unknown):v is number => typeof v==="number" && Number.isSafeInteger(v) && v>=0;
const validSummary=(raw:unknown):raw is PairSummary => {
  if(!exact(raw,["before","after","mode","restricted","changedFamilies","limitedFamilies","beforeIncomplete","afterIncomplete"]))return false;
  return isCount(raw.before) && isCount(raw.after) && (raw.mode==="sites"||raw.mode==="aggregate") &&
    typeof raw.restricted==="boolean" && typeof raw.beforeIncomplete==="boolean" && typeof raw.afterIncomplete==="boolean" &&
    isCount(raw.changedFamilies) && isCount(raw.limitedFamilies) && raw.changedFamilies+raw.limitedFamilies<=9 &&
    (!raw.restricted||(raw.mode==="aggregate"&&raw.changedFamilies===0&&raw.limitedFamilies===9));
};
function version(raw:unknown):raw is string {return typeof raw==="string"&&/^v?\d{1,3}\.\d{1,3}\.\d{1,4}$/.test(raw);}

/** The installed lane uses Ajv and both real contract readers; the dependency-free lane is explicit. */
export async function validateComparison(bytes:Uint8Array, mode:Disclosure, validation:Validation="installed"):Promise<PairSummary> {
  if((mode!=="restricted"&&mode!=="detailed")||(validation!=="installed"&&validation!=="closed-only"))return fail();
  const decoded=readDeskBytes(bytes);
  if(!decoded.ok)return fail();
  const closed=readPolicyDiff(decoded.report);
  const desk=parseReviewDesk(bytes);
  if(!closed||!desk.ok)return fail();
  if(validation==="installed"){
    const {default:Ajv}=await import("ajv");
    if(!new Ajv({allErrors:false}).compile(policyDiffSchema)(closed))return fail();
  }
  const m=desk.model;
  if(m.restricted!==(mode==="restricted"))return fail();
  const summary:PairSummary={before:m.before,after:m.after,mode:m.mode,restricted:m.restricted,
    changedFamilies:m.changedFamilies,limitedFamilies:m.limitedFamilies,
    beforeIncomplete:closed.inventory.before.incomplete,afterIncomplete:closed.inventory.after.incomplete};
  if(!validSummary(summary))return fail();
  return summary;
}

export type PairManifest = {
  format:"quantumsafe-review-pair"; schemaVersion:"1.0"; comparisonVersion:"2.0"; viewerContract:"2.0";
  disclosure:Disclosure; nodeVersion:string; pythonVersion:string; summary:PairSummary;
  files:{name:typeof PUBLIC[number];bytes:number;sha256:string}[];
};
/** Regular, nonlinked, bounded reads. Trusted parent directory assumption; no claim of adversarial race immunity. */
function safeRead(dir:string,name:string,cap:number):Buffer {
  if(basename(name)!==name)return fail();
  const path=join(dir,name), ent=lstatSync(path);
  if(!ent.isFile()||ent.isSymbolicLink()||ent.nlink!==1||ent.size>cap||ent.size<1)return fail();
  const fd=openSync(path,constants.O_RDONLY|(constants.O_NOFOLLOW??0));
  try {
    const stat=fstatSync(fd);
    if(!stat.isFile()||stat.nlink!==1||stat.size!==ent.size||stat.ino!==ent.ino||stat.dev!==ent.dev)return fail();
    const bytes=Buffer.alloc(stat.size);
    let cursor=0;
    while(cursor<bytes.length){
      const n=readSync(fd,bytes,cursor,bytes.length-cursor,cursor);
      if(!n)return fail();
      cursor+=n;
    }
    const extra=Buffer.alloc(1);
    if(readSync(fd,extra,0,1,cursor)!==0)return fail();
    return bytes;
  } finally {closeSync(fd);}
}
function requireNames(dir:string,names:readonly string[]){
  const stat=lstatSync(dir);
  if(!stat.isDirectory()||stat.isSymbolicLink()||JSON.stringify(readdirSync(dir).sort())!==JSON.stringify([...names].sort()))return fail();
}
const cap=(name:string)=>name==="comparison.json"?MAX_DESK_BYTES:name==="review.html"?MAX_VIEWER:MAX_MANIFEST;
function buildManifest(dir:string,summary:PairSummary,mode:Disclosure,nodeVersion:string,pythonVersion:string):PairManifest {
  if(!validSummary(summary)||summary.restricted!==(mode==="restricted")||!version(nodeVersion)||!version(pythonVersion))return fail();
  return {format:"quantumsafe-review-pair",schemaVersion:"1.0",comparisonVersion:"2.0",viewerContract:"2.0",
    disclosure:mode,nodeVersion,pythonVersion,summary,
    files:PUBLIC.map(name=>{const bytes=safeRead(dir,name,cap(name));return {name,bytes:bytes.length,sha256:digest(bytes)};})};
}
export function finalizeArtifacts(dir:string,summary:PairSummary,mode:Disclosure,nodeVersion:string,pythonVersion:string):PairManifest {
  requireNames(dir,["comparison.json","review.html"]);
  writeFileSync(join(dir,"README.md"),fixedReadme,{flag:"wx",mode:0o600});
  const manifest=buildManifest(dir,summary,mode,nodeVersion,pythonVersion);
  writeFileSync(join(dir,"manifest.json"),canonical(manifest),{flag:"wx",mode:0o600});
  return manifest;
}
/** Rebuild the trusted standalone viewer without ever executing imported HTML. */
function checkViewer(dir:string):void {
  const scratch=mkdtempSync(join(tmpdir(),"qs-viewer-verify-"));
  try {
    const target=join(scratch,"review.html");
    const env={...process.env};
    for(const key of Object.keys(env))if(/^(?:NODE_OPTIONS|NODE_PATH|PYTHON.*|TSX_.*|NODE_V8_COVERAGE|NODE_EXTRA_CA_CERTS)$/i.test(key))delete env[key];
    const result=spawnSync(process.execPath,[join(ROOT,"scripts/build-review-desk.mjs"),target],
      {cwd:ROOT,env,shell:false,stdio:"pipe",timeout:30000,maxBuffer:65536,windowsHide:true});
    if(result.error||result.status!==0||!safeRead(scratch,"review.html",MAX_VIEWER).equals(safeRead(dir,"review.html",MAX_VIEWER)))return fail();
  } finally {rmSync(scratch,{recursive:true,force:true});}
}
export async function verifyArtifacts(dir:string,validation:Validation="installed"):Promise<PairManifest> {
  requireNames(dir,NAMES);
  const bytes=safeRead(dir,"manifest.json",MAX_MANIFEST);
  const raw:unknown=JSON.parse(new TextDecoder("utf-8",{fatal:true,ignoreBOM:true}).decode(bytes));
  if(!exact(raw,["format","schemaVersion","comparisonVersion","viewerContract","disclosure","nodeVersion","pythonVersion","summary","files"])||
    raw.format!=="quantumsafe-review-pair"||raw.schemaVersion!=="1.0"||raw.comparisonVersion!=="2.0"||raw.viewerContract!=="2.0"||
    (raw.disclosure!=="restricted"&&raw.disclosure!=="detailed")||!version(raw.nodeVersion)||!version(raw.pythonVersion))return fail();
  const summary=await validateComparison(safeRead(dir,"comparison.json",MAX_DESK_BYTES),raw.disclosure,validation);
  const expected=buildManifest(dir,summary,raw.disclosure,raw.nodeVersion,raw.pythonVersion);
  // Exact canonical bytes reject duplicates, reordered or unexpected fields, and contradictory counts/hashes.
  if(!bytes.equals(Buffer.from(canonical(expected)))||
     !safeRead(dir,"README.md",MAX_MANIFEST).equals(Buffer.from(fixedReadme)))return fail();
  checkViewer(dir);
  return expected;
}

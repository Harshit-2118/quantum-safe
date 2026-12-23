/** Explicit local roots and private staging. No recursive read of source inputs. */
import { chmodSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmdirSync, rmSync, unlinkSync, type Stats } from "node:fs";
import { dirname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";

export const PAIR_ARTIFACTS = ["comparison.json","review.html","README.md","manifest.json"] as const;
export type PairFsCode = "invalid-path"|"output-exists"|"workspace-failed"|"publication-failed";
export class PairFsError extends Error {
  readonly code: PairFsCode;
  constructor(code: PairFsCode) { super(code); this.code=code; this.name="PairFsError"; }
}
export type PairWorkspace = {
  before:string; after:string; out:string; output:string; stage:string; privateDir:string; artifactDir:string;
  publish:(names?:readonly string[])=>void; cleanup:()=>void;
};
const error=(code:PairFsCode):never=>{throw new PairFsError(code);};
function exists(path:string):Stats|undefined {
  try{return lstatSync(path);}catch(e){if((e as NodeJS.ErrnoException).code==="ENOENT")return undefined;throw e;}
}
function identity(a:Stats,b:Stats):boolean{return a.dev===b.dev&&a.ino===b.ino&&a.isDirectory()===b.isDirectory();}
function equal(a:string,b:string):boolean{return process.platform==="win32"?a.toLowerCase()===b.toLowerCase():a===b;}
function within(parent:string,child:string):boolean{
  const r=relative(process.platform==="win32"?parent.toLowerCase():parent,process.platform==="win32"?child.toLowerCase():child);
  return r===""||(!isAbsolute(r)&&r!==".."&&!r.startsWith(".."+sep));
}
function normalize(value:string):string{
  if(typeof value!=="string"||!value.length||value.includes("\0")||value.split(process.platform==="win32"?/[\\/]/:/\//).includes(".."))return error("invalid-path");
  if(process.platform!=="win32"&&(/^[A-Za-z]:/.test(value)||value.includes("\\")))return error("invalid-path");
  // On Windows reject drive-relative, UNC/device, stream syntax, and ambiguous trailing dots/spaces.
  if(process.platform==="win32"&&(/^[A-Za-z]:(?![\\/])/.test(value)||/^[\\/]{2}/.test(value)||value.slice(2).includes(":")||
    value.split(/[\\/]/).some(p=>p!=="."&&(/[. ]$/.test(p)||/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[.]|$)/i.test(p)))))return error("invalid-path");
  return resolve(value);
}
function checkedDir(path:string):string {
  const root=parse(path).root;
  let current=root;
  for(const part of path.slice(root.length).split(sep).filter(Boolean)){
    current=join(current,part);const info=exists(current);
    if(!info||!info.isDirectory()||info.isSymbolicLink())return error("invalid-path");
  }
  const real=realpathSync(path);
  if(!equal(real,path))return error("invalid-path");
  return real;
}
function assertDirIdentity(path:string,original:Stats):void{
  const current=exists(path);
  if(!current||current.isSymbolicLink()||!current.isDirectory()||!identity(current,original))return error("workspace-failed");
}
export function preparePair(beforeArg:string,afterArg:string,outArg:string,
  testHooks?:{linkFile:(source:string,target:string)=>void}):PairWorkspace{
  let before:string,after:string,out:string,parent:string;
  let beforeStat:Stats,afterStat:Stats,parentStat:Stats;
  try{
    before=checkedDir(normalize(beforeArg));after=checkedDir(normalize(afterArg));out=normalize(outArg);
    beforeStat=lstatSync(before);afterStat=lstatSync(after);
    if(before===parse(before).root||after===parse(after).root||identity(beforeStat,afterStat)||within(before,after)||within(after,before))return error("invalid-path");
    if(within(before,out)||within(after,out)||within(out,before)||within(out,after))return error("invalid-path");
    parent=checkedDir(dirname(out));parentStat=lstatSync(parent);
    if(exists(out))return error("output-exists");
  }catch(e){if(e instanceof PairFsError)throw e;return error("invalid-path");}
  let stage:string|undefined, stageStat:Stats|undefined;
  try{
    stage=mkdtempSync(join(parent,".qs-review-pair-"));stageStat=lstatSync(stage);chmodSync(stage,0o700);
    mkdirSync(join(stage,"private"),{mode:0o700});mkdirSync(join(stage,"artifacts"),{mode:0o700});
  }catch{
    if(stage&&stageStat)try{assertDirIdentity(stage,stageStat);rmSync(stage,{recursive:true,force:false});}catch{/* do not delete uncertain paths */}
    return error("workspace-failed");
  }
  const acquiredStage=stage, acquiredStat=stageStat;
  const privateDir=join(acquiredStage,"private"),artifactDir=join(acquiredStage,"artifacts");
  const privateStat=lstatSync(privateDir);
  let finished=false,cleaned=false;
  function cleanup():void{
    if(cleaned)return;
    try{
      assertDirIdentity(parent,parentStat);assertDirIdentity(acquiredStage,acquiredStat);
      rmSync(acquiredStage,{recursive:true,force:false});cleaned=true;
    }catch{return error("workspace-failed");}
  }
  function publish(names:readonly string[]=PAIR_ARTIFACTS):void{
    if(cleaned||finished||names.length!==PAIR_ARTIFACTS.length||!PAIR_ARTIFACTS.every(n=>names.includes(n)))return error("publication-failed");
    let acquiredOutput:Stats|undefined;
    const links:{file:string,stat:Stats}[]=[];
    try{
      assertDirIdentity(parent,parentStat);assertDirIdentity(before,beforeStat);assertDirIdentity(after,afterStat);assertDirIdentity(acquiredStage,acquiredStat);
      checkedDir(artifactDir);
      const actual=readdirSync(artifactDir).sort();
      if(actual.length!==PAIR_ARTIFACTS.length||!PAIR_ARTIFACTS.every(n=>actual.includes(n)))return error("publication-failed");
      const sourceStats=PAIR_ARTIFACTS.map(name=>{
        const file=join(artifactDir,name);const st=lstatSync(file);
        if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1||st.size<=0||st.size>8*1024*1024)return error("publication-failed");
        chmodSync(file,0o600);return st;
      });
      // Raw inventories must be removed before any result becomes visible.
      // A cleanup failure here aborts publication, including on Windows.
      assertDirIdentity(privateDir,privateStat);rmSync(privateDir,{recursive:true,force:false});
      // The completed private artifacts are prepared/validated first. A reserved
      // directory can be visible during link publication. Manifest last is
      // the completeness marker; no claim of atomic directory publication.
      try{mkdirSync(out,{mode:0o700});}catch(e){if((e as NodeJS.ErrnoException).code==="EEXIST")return error("output-exists");throw e;}
      acquiredOutput=lstatSync(out);
      for(const [i,name] of PAIR_ARTIFACTS.entries()){
        assertDirIdentity(parent,parentStat);assertDirIdentity(out,acquiredOutput);assertDirIdentity(acquiredStage,acquiredStat);
        const source=join(artifactDir,name),target=join(out,name);
        if(!identity(lstatSync(source),sourceStats[i]))return error("publication-failed");
        // Hard-link is exclusive: pre-existing targets cannot be replaced.
        (testHooks?.linkFile??linkSync)(source,target);links.push({file:target,stat:sourceStats[i]});
      }
      finished=true;
    }catch(e){
      if(acquiredOutput){
        try{
          assertDirIdentity(parent,parentStat);assertDirIdentity(out,acquiredOutput);
          for(const {file,stat} of links){const current=exists(file);if(current&&identity(current,stat))unlinkSync(file);}
          // rmdir, not recursive removal: leave an intruder's unrelated files intact.
          rmdirSync(out);
        }catch{/* No removal when identity or ownership is uncertain. */}
      }
      if(e instanceof PairFsError&&e.code==="output-exists")throw e;
      return error("publication-failed");
    }
  }
  return {before,after,out,output:out,stage:acquiredStage,privateDir,artifactDir,publish,cleanup};
}

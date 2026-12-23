/** Explicit, bounded, offline project configuration. No filesystem discovery or execution. */
import { parsePqJson } from "./pq-inventory-report";
export type NodePackageKind="runtime"|"type-only"|"browser"|"development"|"ambiguous";
export type NodeProjectConfig={
  roots:string[];
  aliases:Record<string,string[]>;
  packages:Record<string,{entry:string;kind:NodePackageKind}>;
};
export type PqProjectConfig={version:1;pythonRoots:string[];node:NodeProjectConfig};
type RootSummary={selectedRoots:number;rootsWithAdmitted:number;rootsWithoutAdmitted:number};
export type ProjectConfigSummary={python:RootSummary;node:RootSummary;aliases:number;packages:number;sourceUnits:number;incomplete:boolean};
const MAX_BYTES=32*1024,MAX_ROOTS=16,MAX_ALIASES=64,MAX_PACKAGES=32,MAX_TARGETS=8;
const bad=():never=>{throw new Error("invalid project configuration");};
const record=(x:unknown):x is Record<string,unknown>=>!!x&&typeof x==="object"&&!Array.isArray(x)&&Object.getPrototypeOf(x)===Object.prototype;
const keys=(x:unknown,expected:readonly string[]):x is Record<string,unknown>=>record(x)&&Object.keys(x).length===expected.length&&expected.every(k=>Object.hasOwn(x,k));
const cmp=(a:string,b:string)=>a<b?-1:a>b?1:0;
const excluded=/^(?:\.git|\.svn|\.hg|node_modules|\.next|\.nuxt|dist|build|coverage|\.venv|venv|__pycache__|vendor|target|\.idea|\.env(?:[.]|$)|\.npmrc|\.pypirc|\.netrc|\.aws|\.ssh|\.pytest_cache|\.ruff_cache|evaluation|holdouts?|reserved|reservations?|reservation-metadata|private-review(?:s)?|review-drafts|human-labels|evaluation-freeze|\.private)$/i;
const protectedPrefix=/^(?:holdout|reserved|reservation|evaluation-freeze|private-review|human-labels)(?:[-_.]|$)/i;
const device=/^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:[.]|$)/i;
const unsafeKey=(s:string)=>["__proto__","constructor","prototype"].includes(s);
const canonical=(s:string)=>s===s.normalize("NFC")&&!/[\u0000-\u001f\u007f-\u009f\uD800-\uDFFF]/u.test(s);
const stars=(s:string)=>(s.match(/\*/g)||[]).length;
export function safeProjectPath(x:unknown,root=false,wildcard=false):x is string{
  if(typeof x!=="string"||!x||x.length>512||!canonical(x))return false;
  if(root&&x===".")return true;
  if(x.startsWith("/")||/[\\:?#%<>"|]/.test(x)||stars(x)>(wildcard?1:0))return false;
  const parts=x.split("/");
  return parts.length<=24&&parts.every(p=>!!p&&p!=="."&&p!==".."&&!/[. ]$/.test(p)&&!device.test(p)&&!excluded.test(p)&&!protectedPrefix.test(p)&&!/^\.env[.]/i.test(p)&&!unsafeKey(p));
}
function distinct(xs:readonly string[]):boolean{return new Set(xs.map(x=>x.toLowerCase())).size===xs.length;}
function within(root:string,p:string){return root==="."||p===root||p.startsWith(root+"/");}
function roots(x:unknown):string[]{
  if(!Array.isArray(x)||!x.length||x.length>MAX_ROOTS||!x.every(p=>safeProjectPath(p,true))||!distinct(x))return bad();
  const list=[...x].sort(cmp) as string[];
  if(list.some((a,i)=>list.some((b,j)=>i!==j&&within(a.toLowerCase(),b.toLowerCase()))))return bad();
  return list;
}
function spec(s:string,wildcard:boolean):boolean{
  return s.length<=160&&canonical(s)&&!s.startsWith(".")&&!s.startsWith("/")&&!s.includes(":")&&
    /^[A-Za-z0-9@_./*-]+$/.test(s)&&stars(s)<=(wildcard?1:0)&&s.split("/").every(p=>!!p&&p!=="."&&p!==".."&&!unsafeKey(p));
}
export function readPqProjectConfig(value:unknown):PqProjectConfig{
  if(!keys(value,["version","pythonRoots","node"])||value.version!==1||!keys(value.node,["roots","aliases","packages"]))return bad();
  const pythonRoots=roots(value.pythonRoots),nodeRoots=roots(value.node.roots),rawAliases=value.node.aliases,rawPackages=value.node.packages;
  if(!record(rawAliases)||!record(rawPackages))return bad();
  const akeys=Object.keys(rawAliases).sort(cmp),pkeys=Object.keys(rawPackages).sort(cmp);
  if(akeys.length>MAX_ALIASES||pkeys.length>MAX_PACKAGES||!distinct(akeys)||!distinct(pkeys)||
    akeys.some(a=>pkeys.some(b=>a!==b&&a.toLowerCase()===b.toLowerCase())))return bad();
  const aliases:NodeProjectConfig["aliases"]={},packages:NodeProjectConfig["packages"]={};
  for(const k of akeys){
    const v=rawAliases[k];
    if(!spec(k,true)||!Array.isArray(v)||!v.length||v.length>MAX_TARGETS||
      !v.every(p=>safeProjectPath(p,false,stars(k)===1)&&stars(p)===stars(k))||!distinct(v)||
      !v.every(p=>nodeRoots.some(r=>within(r,p))))return bad();
    aliases[k]=[...v].sort(cmp);
  }
  for(const k of pkeys){
    const v=rawPackages[k];
    if(!/^(?:@[A-Za-z0-9_.-]+\/)?[A-Za-z0-9_.-]+$/.test(k)||!spec(k,false)||!keys(v,["entry","kind"])||!safeProjectPath(v.entry)||
      !["runtime","type-only","browser","development","ambiguous"].includes(v.kind as string)||
      !nodeRoots.some(r=>within(r,v.entry as string)))return bad();
    packages[k]={entry:v.entry,kind:v.kind as NodePackageKind};
  }
  return {version:1,pythonRoots,node:{roots:nodeRoots,aliases,packages}};
}
export function readPqProjectConfigBytes(raw:Uint8Array):PqProjectConfig{
  if(raw.byteLength===0||raw.byteLength>MAX_BYTES)return bad();
  try{return readPqProjectConfig(parsePqJson(raw));}catch{return bad();}
}
function summarize(roots:string[],paths:string[]):RootSummary{
  const found=roots.filter(root=>paths.some(p=>within(root,p))).length;
  return {selectedRoots:roots.length,rootsWithAdmitted:found,rootsWithoutAdmitted:roots.length-found};
}
export function projectConfigSummary(config:PqProjectConfig,admittedPaths:string[],incomplete:boolean):ProjectConfigSummary{
  const c=readPqProjectConfig(config);
  if(admittedPaths.length>192||typeof incomplete!=="boolean"||!admittedPaths.every(p=>safeProjectPath(p))||!distinct(admittedPaths))return bad();
  const py=admittedPaths.filter(p=>/\.py$/i.test(p)),node=admittedPaths.filter(p=>/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i.test(p)&&!/\.d\.[cm]?ts$/i.test(p));
  return readPqProjectSummary({python:summarize(c.pythonRoots,py),node:summarize(c.node.roots,node),aliases:Object.keys(c.node.aliases).length,
    packages:Object.keys(c.node.packages).length,sourceUnits:admittedPaths.length,incomplete});
}
const count=(x:unknown,max:number):x is number=>typeof x==="number"&&Number.isSafeInteger(x)&&x>=0&&x<=max;
function rootSummary(x:unknown):x is RootSummary{
  return keys(x,["selectedRoots","rootsWithAdmitted","rootsWithoutAdmitted"])&&
    count(x.selectedRoots,MAX_ROOTS)&&x.selectedRoots>0&&count(x.rootsWithAdmitted,x.selectedRoots)&&count(x.rootsWithoutAdmitted,x.selectedRoots)&&
    x.rootsWithAdmitted+x.rootsWithoutAdmitted===x.selectedRoots;
}
export function readPqProjectSummary(x:unknown):ProjectConfigSummary{
  if(!keys(x,["python","node","aliases","packages","sourceUnits","incomplete"])||!rootSummary(x.python)||!rootSummary(x.node)||
    !count(x.aliases,MAX_ALIASES)||!count(x.packages,MAX_PACKAGES)||!count(x.sourceUnits,192)||typeof x.incomplete!=="boolean"||
    x.python.rootsWithAdmitted+x.node.rootsWithAdmitted>x.sourceUnits)return bad();
  return x as unknown as ProjectConfigSummary;
}

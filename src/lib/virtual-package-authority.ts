// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
/** Opt-in, pathname-only reviewed metadata authority. No filesystem, package
 * resolution, package code, plugins, target execution or runtime authority.
 * The caller must supply inert, already bounded/decoded JSON metadata. */
export type VirtualPackageMode="import"|"require";
export type VirtualPackageStatus="disabled"|"resolved"|"external"|"missing"|"ambiguous"|"unsupported"|"budget";
export type VirtualPackageResolution=Readonly<{status:"resolved";path:string}>|Readonly<{status:Exclude<VirtualPackageStatus,"resolved">}>;
type ConditionTarget={key:"import"|"require"|"default";target:string};
type Package={scope:string;root:string;name:string;exports:Map<string,ConditionTarget[]>};
const LIMITS=Object.freeze({paths:128,packages:32,exports:32,path:512,segments:48,resolutions:512});
const source=/\.(?:[cm]?[tj]s|[tj]sx)$/i,declaration=/\.d\.[cm]?ts$/i;
const scalar=(s:string)=>{for(let i=0;i<s.length;i++){const first=s.charCodeAt(i);if(first>=0xd800&&first<=0xdbff){const next=s.charCodeAt(++i);if(!(next>=0xdc00&&next<=0xdfff))return false;}else if(first>=0xdc00&&first<=0xdfff)return false;}return true;};
const safe=(s:unknown):s is string=>typeof s==="string"&&s.length>0&&s.length<=LIMITS.path&&scalar(s)&&
  !/[\\:\x00-\x1f\x7f?#%]/.test(s)&&!s.startsWith("/")&&s.split("/").length<=LIMITS.segments;
const canonical=(s:unknown):s is string=>safe(s)&&s.split("/").every(p=>p!==""&&p!=="."&&p!==".."&&p.length<=255);
const contains=(root:string,path:string)=>root===""||path===root||path.startsWith(root+"/");
const namePattern=/^(?:@[A-Za-z0-9][A-Za-z0-9._-]*\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/;
const record=(v:unknown):v is Record<string,unknown>=>v!==null&&typeof v==="object"&&!Array.isArray(v)&&
  (Object.getPrototypeOf(v)===Object.prototype||Object.getPrototypeOf(v)===null);
const own=(r:Record<string,unknown>,k:string):unknown=>{
  const d=Object.getOwnPropertyDescriptor(r,k);if(!d||!("value" in d))throw Error("unsupported-metadata");
  return d.value;
};
const keys=(r:Record<string,unknown>,cap:number)=>{
  const out:string[]=[];
  for(const k in r)if(Object.hasOwn(r,k)){if(out.length>=cap)throw Error("metadata-budget");out.push(k);}
  return out;
};
function targetPath(root:string,target:unknown):string|undefined{
  if(!safe(target)||!target.startsWith("./"))return;
  const parts=root.split("/");
  for(const part of target.slice(2).split("/")){
    if(part===""||part==="."||part.toLowerCase()==="node_modules")return;
    if(part==="..")return;
    else {if(part.length>255||parts.length>=LIMITS.segments)return;parts.push(part);}
  }
  const path=parts.join("/");
  if(!canonical(path)||!contains(root,path)||!source.test(path)||declaration.test(path))return;
  return path;
}
function parseSpecifier(specifier:string):{name:string;subpath:string}|undefined{
  if(!safe(specifier)||specifier.startsWith(".")||specifier.includes("*"))return;
  const parts=specifier.split("/");
  if(parts.some(p=>p===""||p==="."||p===".."||p.length>255||p.toLowerCase()==="node_modules"))return;
  const count=specifier.startsWith("@")?2:1,name=parts.slice(0,count).join("/");
  if(!namePattern.test(name)||parts.length<count)return;
  return {name,subpath:parts.length===count?".":"./"+parts.slice(count).join("/")};
}

/** Default disabled. The opt-in can resolve only exact names, exact subpaths,
 * reviewed workspace scopes and import/require/default branch insertion order.
 * Never infer package.json discovery, wildcards, unknown conditions or CJS/ESM
 * interop. Results are internal virtual paths, not evidence of a crypto API. */
export class VirtualPackageAuthority{
  private readonly enabled:boolean;
  private readonly admitted=new Set<string>();
  private readonly packages:Package[]=[];
  private readonly collisions=new Set<string>();
  private status:Exclude<VirtualPackageStatus,"resolved">|undefined;
  private readonly cache=new Map<string,VirtualPackageResolution>();
  constructor(paths:readonly string[], metadata:readonly unknown[], enabled=false){
    this.enabled=enabled===true;
    if(!this.enabled)return;
    if(!Array.isArray(paths)||!Array.isArray(metadata)){this.status="unsupported";return;}
    if(paths.length>LIMITS.paths||metadata.length>LIMITS.packages){this.status="budget";return;}
    const foldedPaths=new Set<string>(), seenPackages=new Set<string>(),roots=new Set<string>();
    try{
      for(const path of paths){
        if(!canonical(path)||!source.test(path)||declaration.test(path)){this.status="unsupported";return;}
        const folded=path.toLowerCase();if(foldedPaths.has(folded)){this.status="ambiguous";return;}
        foldedPaths.add(folded);this.admitted.add(path);
      }
      for(const raw of metadata){
        if(!record(raw)||keys(raw,4).sort().join(",")!=="exports,name,root,scope"){this.status="unsupported";return;}
        const scope=own(raw,"scope"),root=own(raw,"root"),name=own(raw,"name"),exports=own(raw,"exports");
        if(!(scope===""||canonical(scope))||!canonical(root)||!contains(scope,root)||typeof name!=="string"||
            !namePattern.test(name)||!record(exports)){this.status="unsupported";return;}
        const key=scope.toLowerCase()+"\0"+name.toLowerCase();
        if(seenPackages.has(key))this.collisions.add(key);seenPackages.add(key);
        const rootName=root.toLowerCase();
        if(roots.has(rootName)&&!this.collisions.has(key)){this.status="ambiguous";return;}
        roots.add(rootName);
        const map=new Map<string,ConditionTarget[]>();
        for(const subpath of keys(exports,LIMITS.exports)){
          if(subpath!=="."&&(!subpath.startsWith("./")||!canonical(subpath.slice(2))||subpath.includes("*")||
             subpath.split("/").some(part=>part.toLowerCase()==="node_modules"))){this.status="unsupported";return;}
          const rawTarget=own(exports,subpath), branches:ConditionTarget[]=[];
          if(typeof rawTarget==="string"){
            const target=targetPath(root,rawTarget);if(!target){this.status="unsupported";return;}
            branches.push({key:"default",target});
          }else if(record(rawTarget)){
            for(const c of keys(rawTarget,3)){
              if(c!=="import"&&c!=="require"&&c!=="default"){this.status="unsupported";return;}
              const target=targetPath(root,own(rawTarget,c));if(!target){this.status="unsupported";return;}
              branches.push({key:c,target});
            }
            if(!branches.length){this.status="unsupported";return;}
          }else {this.status="unsupported";return;}
          map.set(subpath,branches);
        }
        this.packages.push({scope,root,name,exports:map});
      }
    }catch(e){this.status=e instanceof Error&&e.message==="metadata-budget"?"budget":"unsupported";}
  }
  resolve(from:string,specifier:string,mode:VirtualPackageMode):VirtualPackageResolution{
    if(!this.enabled)return {status:"disabled"};
    if(this.status)return {status:this.status};
    if(!canonical(from)||!this.admitted.has(from)||typeof specifier!=="string"||(mode!=="import"&&mode!=="require"))return {status:"unsupported"};
    if(/^node:[A-Za-z0-9._-]+$/.test(specifier))return {status:"external"};
    const spec=parseSpecifier(specifier);if(!spec)return {status:"unsupported"};
    const key=from+"\0"+mode+"\0"+specifier,cached=this.cache.get(key);if(cached)return cached;
    if(this.cache.size>=LIMITS.resolutions)return {status:"budget"};
    const matches=this.packages.filter(p=>p.name.toLowerCase()===spec.name.toLowerCase()&&contains(p.scope,from));
    let result:VirtualPackageResolution;
    if(!matches.length)result={status:"external"};
    else{
      const longest=Math.max(...matches.map(p=>p.scope.length)),winners=matches.filter(p=>p.scope.length===longest);
      const p=winners[0];
      if(winners.length!==1||this.collisions.has(p.scope.toLowerCase()+"\0"+p.name.toLowerCase()))result={status:"ambiguous"};
      else if(p.name!==spec.name)result={status:"external"};
      else {
        // Insertion order is significant: default is an active fallback
        // condition, not an after-the-fact preference independent of order.
        const branch=p.exports.get(spec.subpath)?.find(b=>b.key===mode||b.key==="default");
        result=branch&&this.admitted.has(branch.target)?{status:"resolved",path:branch.target}:{status:"missing"};
      }
    }
    const frozen=Object.freeze(result);this.cache.set(key,frozen);return frozen;
  }
}

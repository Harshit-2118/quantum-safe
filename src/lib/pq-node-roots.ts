// Copyright (c) 2026 QuantumSafe Scanner Contributors
// SPDX-License-Identifier: MIT
import path from 'node:path';

import {readPqProjectConfig,safeProjectPath,type NodeProjectConfig} from './pq-project-config';
export type {NodeProjectConfig} from './pq-project-config';
export type NodeResolutionStatus='resolved'|'ambiguous'|'missing'|'excluded'|'unsupported'|'out-of-scope'|'malformed'|'limit';
export type NodeResolution={
  status:NodeResolutionStatus;
  origin?:'node-crypto'|'local';
  /** Internal virtual ordinal path only; never serialize this to a report. */
  path?:string;
};
const EXT=['.js','.jsx','.ts','.tsx','.mjs','.mts','.cjs','.cts'];
const DECL=/\.d\.[cm]?ts$/i;
const sourceExtension=/\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/i;
const rootLimit=16,aliasLimit=64,targetLimit=8,packageLimit=32,pathLimit=512,fileLimit=128,lookupLimit=4096;
const outcome=(status:NodeResolutionStatus):NodeResolution=>({status});
const nodeCrypto:NodeResolution={status:'resolved',origin:'node-crypto'};
const local=(value:string):NodeResolution=>({status:'resolved',origin:'local',path:value});
const within=(root:string,target:string)=>root==='.'||target===root||target.startsWith(root+'/');
function plain(value:unknown):value is Record<string,unknown>{
  return !!value&&typeof value==='object'&&!Array.isArray(value)&&
    [Object.prototype,null].includes(Object.getPrototypeOf(value))&&
    Object.getOwnPropertyNames(value).every(k=>Object.hasOwn(Object.getOwnPropertyDescriptor(value,k)!,'value'))&&
    Object.getOwnPropertySymbols(value).length===0;
}
const exact=(v:unknown,keys:string[]):v is Record<string,unknown>=>plain(v)&&Object.keys(v).length===keys.length&&keys.every(k=>Object.hasOwn(v,k));
function dataArray(value:unknown,max:number):value is unknown[]{
  return Array.isArray(value)&&value.length<=max&&Object.keys(value).length===value.length&&
    Array.from({length:value.length},(_,i)=>Object.getOwnPropertyDescriptor(value,String(i))).every(d=>!!d&&Object.hasOwn(d,'value'));
}
const stars=(v:string)=>v.split('*').length-1;
const safePath=safeProjectPath;
function safeSpecifier(value:unknown,allowWildcard=false):value is string{
  return typeof value==='string'&&value.length<=160&&value===value.normalize('NFC')&&
    !value.startsWith('.')&&!value.startsWith('/')&&/^[A-Za-z0-9@_./*-]+$/.test(value)&&
    stars(value)<=(allowWildcard?1:0)&&value.split('/').every(p=>!!p&&p!=='.'&&p!=='..'&&!['__proto__','constructor','prototype'].includes(p));
}
/** Validate only data; shared config reader is authoritative for normalized paths, identifiers and bounds.
 * Preliminary descriptor checks reject accessor objects without invoking them.
 */
export function validateNodeProjectConfig(value:unknown):value is NodeProjectConfig{
  if(!exact(value,['roots','aliases','packages'])||!dataArray(value.roots,rootLimit)||
    !plain(value.aliases)||!plain(value.packages))return false;
  const aliases=Object.entries(value.aliases),packages=Object.entries(value.packages);
  if(aliases.length>aliasLimit||packages.length>packageLimit||
    aliases.some(([,v])=>!dataArray(v,targetLimit))||packages.some(([,v])=>!exact(v,['entry','kind'])))return false;
  try {readPqProjectConfig({version:1,pythonRoots:['.'],node:value});return true;}
  catch{return false;}
}
function matchAlias(key:string,specifier:string):string|undefined{
  const i=key.indexOf('*');
  if(i<0)return key===specifier?'':undefined;
  const prefix=key.slice(0,i),suffix=key.slice(i+1);
  if(!specifier.startsWith(prefix)||!specifier.endsWith(suffix)||specifier.length<prefix.length+suffix.length)return undefined;
  return specifier.slice(prefix.length,specifier.length-suffix.length);
}
/** Build a bounded per-scan virtual resolver; no filesystem, package or config hook access. */
export function createNodeProjectResolver(paths:string[],config:NodeProjectConfig,incomplete=false){
  let invalid:NodeResolutionStatus|undefined;let trusted:NodeProjectConfig|undefined;
  if(!validateNodeProjectConfig(config)||typeof incomplete!=='boolean')invalid='malformed';
  else trusted=readPqProjectConfig({version:1,pythonRoots:['.'],node:config}).node;
  if(!invalid&&(!Array.isArray(paths)||paths.length>fileLimit))invalid='limit';
  const index=new Set<string>(),folded=new Set<string>();
  if(!invalid)for(const file of paths){
    if(!safePath(file)||!sourceExtension.test(file)||folded.has(file.toLowerCase())){invalid='ambiguous';break;}
    index.add(file);folded.add(file.toLowerCase());
  }
  // The caller is responsible for actual filesystem admission, including
  // symlink and excluded-path accounting. Incomplete admission forbids
  // choosing an apparently unique candidate from an incomplete index.
  let calls=0,cacheHits=0,lookups=0;
  const cache=new Map<string,NodeResolution>();
  const has=(name:string)=>{lookups++;return index.has(name);};
  function candidate(base:string,directory=false):NodeResolution{
    if(!safePath(base,true))return outcome('out-of-scope');
    if(DECL.test(base))return outcome('unsupported');
    const choices=new Set<string>();
    const explicit=!directory&&sourceExtension.test(base);
    if(explicit){
      choices.add(base);
      if(base.endsWith('.mjs'))choices.add(base.slice(0,-4)+'.mts');
      if(base.endsWith('.cjs'))choices.add(base.slice(0,-4)+'.cts');
      if(base.endsWith('.js')){choices.add(base.slice(0,-3)+'.ts');choices.add(base.slice(0,-3)+'.tsx');}
    }else if(directory||!path.posix.extname(base)){
      for(const ext of EXT){if(base!=='.'&&!directory)choices.add(base+ext);choices.add((base==='.'?'':base+'/')+'index'+ext);}
    }else return outcome('unsupported');
    const found=[...choices].filter(has);
    if(found.length>1)return outcome('ambiguous');
    if(incomplete)return outcome('excluded');
    if(found.length===1)return local(found[0]);
    const decls=explicit?[base.replace(/\.[cm]?[jt]sx?$/i,'.d.ts'),base.replace(/\.mjs$/i,'.d.mts'),base.replace(/\.cjs$/i,'.d.cts')]:
      [base+'.d.ts',base+'.d.mts',base+'.d.cts',base+'/index.d.ts'];
    return outcome(decls.some(has)?'unsupported':'missing');
  }
  function lookup(from:string,specifier:string):NodeResolution{
    if(invalid)return outcome(invalid);
    if(!index.has(from)||!safePath(from))return outcome('out-of-scope');
    if(specifier==='node:crypto')return nodeCrypto;
    if(typeof specifier!=='string'||!specifier.length||specifier.length>pathLimit)return outcome('limit');
    if(specifier.startsWith('.')){
      if(!/^(?:\.\/|\.\.\/)/.test(specifier)||/[\\\0-\x1f\x7f:?#%*]/.test(specifier))return outcome('unsupported');
      const base=path.posix.normalize(path.posix.join(path.posix.dirname(from),specifier)).replace(/\/$/,'');
      if(!safePath(base,true))return outcome('out-of-scope');
      return candidate(base,specifier.endsWith('/'));
    }
    if(!safeSpecifier(specifier))return outcome('unsupported');
    const aliases=Object.entries(trusted!.aliases).map(([key,targets])=>({key,targets,match:matchAlias(key,specifier)}))
      .filter(x=>x.match!==undefined);
    const pkg=Object.hasOwn(trusted!.packages,specifier)?trusted!.packages[specifier]:undefined;
    if(aliases.length>1||aliases.length&&pkg)return outcome('ambiguous');
    if(aliases.length===1){
      const {targets,match}=aliases[0];
      const results=targets.map(pattern=>{
        const base=pattern.replace('*',()=>match!);
        if(!safePath(base)||!trusted!.roots.some(root=>within(root,base)))return outcome('out-of-scope');
        return candidate(base);
      });
      if(results.length===1)return results[0];
      if(results.every(r=>r.status==='missing'))return outcome('missing');
      // Do not infer TS fallback priority or prefer a visible candidate over an unavailable one.
      return outcome('ambiguous');
    }
    if(pkg){
      if(pkg.kind==='ambiguous')return outcome('ambiguous');
      if(pkg.kind!=='runtime')return outcome('unsupported');
      return candidate(pkg.entry);
    }
    if(specifier==='crypto')return incomplete?outcome('excluded'):nodeCrypto;
    return outcome('unsupported');
  }
  return {
    valid:!invalid,
    resolve(from:string,specifier:string):NodeResolution{
      calls++;
      if(calls>lookupLimit)return outcome('limit');
      if(typeof from!=='string'||typeof specifier!=='string'||from.length>pathLimit||specifier.length>pathLimit)return outcome('limit');
      const key=JSON.stringify([from,specifier]);
      const previous=cache.get(key);
      if(previous){cacheHits++;return {...previous};}
      const result=lookup(from,specifier);
      cache.set(key,result);
      return {...result};
    },
    stats(){return {files:index.size,calls,cacheHits,candidateLookups:lookups};}
  };
}

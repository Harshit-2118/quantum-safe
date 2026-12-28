// Generic bounded project planner. A dependency edge is an index candidate,
// never proof of a provider binding. Only the unchanged language worker can
// establish such a binding within an admitted, dependency-closed work unit.
import { constants } from "node:fs";
import { open, opendir, lstat, realpath } from "node:fs/promises";
import path from "node:path";

const MiB = 1024 * 1024;
export const SCALE_LIMITS = Object.freeze({
  entries: 4096, depth: 24, inventoryBytes: 16 * MiB, readFileBytes: 2 * MiB, perFileBytes: MiB,
  files: 1000, vertices: 10000, edges: 50000, fanOut: 512,
  findingsPerFile: 2048, findingsTotal: 16384,
});
export const compareScalePaths = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const devices = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i;
// Canonical coordinates are project-relative POSIX names. Reject aliases
// conservatively instead of silently normalizing or resolving them.
export function safeScalePath(value) {
  return typeof value === "string" && value.length > 0 &&
    Buffer.byteLength(value) <= 4096 && value.normalize("NFC") === value &&
    !/[\\:\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd<>?"*|]/u.test(value) &&
    value.split("/").every(p => p && p !== "." && p !== ".." &&
      p === p.trimEnd() && !p.endsWith(".") && !devices.test(p)) &&
    value.split("/").length <= SCALE_LIMITS.depth + 1;
}
const collisionKey = p => p.normalize("NFC").toLowerCase();
function integer(x, name, max, min = 1) {
  if (!Number.isSafeInteger(x) || x < min || x > max) throw new Error("Invalid scalability " + name + " limit");
  return x;
}
function cap(options, name, def, max = def, min = 1) {
  return integer(options[name] ?? def, name, max, min);
}
function inc(counts, reason) { counts[reason] = (counts[reason] ?? 0) + 1; }
const sortedCounts = c => Object.fromEntries(Object.entries(c).sort(([a],[b]) => compareScalePaths(a,b)));
function sameFile(a,b) {
  return a.isFile() && b.isFile() && a.dev === b.dev && a.ino === b.ino &&
    a.size === b.size && a.mtimeNs === b.mtimeNs && a.ctimeNs === b.ctimeNs;
}
function sameDirectory(a,b) {
  return a.isDirectory() && b.isDirectory() && a.dev === b.dev && a.ino === b.ino;
}
function inside(root, candidate) {
  const rel = path.relative(root, candidate);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel));
}
// This helper assumes the user's project hierarchy is trusted against
// concurrent hostile renames (Node has no portable descriptor-relative
// openat walk). Final symlinks are refused and pre/post identity is checked.
export class ScaleAdmission {
  constructor(root, options = {}) {
    this.root = path.resolve(root);
    this.limits = Object.freeze({
      entries: cap(options,"entries",SCALE_LIMITS.entries),
      depth: cap(options,"depth",SCALE_LIMITS.depth,SCALE_LIMITS.depth,0),
      inventoryBytes: cap(options,"inventoryBytes",SCALE_LIMITS.inventoryBytes),
      perFileBytes: cap(options,"perFileBytes",SCALE_LIMITS.perFileBytes),
      readFileBytes: cap(options,"readFileBytes",SCALE_LIMITS.readFileBytes),
      files: cap(options,"files",SCALE_LIMITS.files),
    });
    this.entriesRead = 0;
    this.bytesRead = 0;
    this.filesRead = 0;
    this.retainedFiles = 0;
    this.retainedBytes = 0;
    this.limited = false;
    this.reasons = Object.create(null);
    this.reserved=new Set();
  }
  note(reason, incomplete = true) {
    // Internal reasons are closed at the callers; no user path or raw error.
    if (!ADMISSION_REASONS.has(reason)) throw new Error("Invalid scalability admission reason");
    inc(this.reasons, reason);
    if (incomplete) this.limited = true;
  }
  get diagnostics() {
    return { entriesRead:this.entriesRead, bytesRead:this.bytesRead, filesRead:this.filesRead,
      retainedFiles:this.retainedFiles, retainedBytes:this.retainedBytes, limited:this.limited,
      reasonCounts:sortedCounts(this.reasons) };
  }
  reserve(file) {
    if(typeof file!=="string" || !file || this.reserved.size>=16) throw new Error("Invalid reserved scalability output");
    this.reserved.add(path.resolve(file));
  }
  async checkedPath(file) {
    const candidate = path.resolve(file);
    if (!inside(this.root,candidate)) return null;
    const rel = path.relative(this.root,candidate).split(path.sep).join("/");
    if (rel && !safeScalePath(rel)) return null;
    // Resolve the explicit scanner-owned root only. No package search or
    // unadmitted directory enumeration. Refuse linked parents/final names.
    const rootStat=await lstat(this.root,{bigint:true});
    if (!rootStat.isDirectory() || rootStat.isSymbolicLink())return null;
    const actualRoot = await realpath(this.root);
    if (actualRoot !== this.root) return null;
    // Refuse a pre-existing linked ancestor before asking for a realpath
    // of its descendant. This does not claim immunity to hostile races.
    const components=rel?rel.split("/"):[];
    let current=this.root;
    for(let i=0;i<components.length;i++){
      current=path.join(current,components[i]);
      const st=await lstat(current,{bigint:true});
      if(st.isSymbolicLink() || (i+1<components.length && !st.isDirectory()))return null;
    }
    if (await realpath(candidate) !== candidate) return null;
    return candidate;
  }
  async entries(directory,depth) {
    if (!Number.isSafeInteger(depth) || depth < 0 || depth > this.limits.depth) {
      this.note("depth-limit"); return [];
    }
    if (this.entriesRead >= this.limits.entries) {
      this.note("entry-limit"); return [];
    }
    const result = [];
    try {
      const candidate = await this.checkedPath(directory);
      if (!candidate) {this.note("unsafe-path"); return [];}
      const initial = await lstat(candidate,{bigint:true});
      if (!initial.isDirectory() || initial.isSymbolicLink()) {this.note("unsafe-path"); return [];}
      // Once an over-budget entry is observed, discard the entire directory
      // rather than publishing an order-dependent bounded prefix.
      for await (const entry of await opendir(candidate)) {
        if (this.entriesRead >= this.limits.entries) {
          // Charge the single actual overflow observation; no more directory
          // opens are admitted after this witness.
          this.entriesRead++; this.note("entry-limit"); return [];
        }
        this.entriesRead++;
        result.push(entry);
      }
      const after = await lstat(candidate,{bigint:true});
      if (!sameDirectory(initial,after) || await realpath(candidate) !== candidate) {
        this.note("directory-changed"); return [];
      }
      return result.sort((a,b)=>compareScalePaths(a.name,b.name));
    } catch {this.note("directory-unreadable"); return [];}
  }
  async read(file,maxBytes=this.limits.readFileBytes) {
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new Error("Invalid scalability read limit");
    const max = Math.min(maxBytes,this.limits.readFileBytes);
    let handle;
    try {
      const absolute = path.resolve(file);
      if(this.reserved.has(absolute)){this.note("reserved-output",false);return null;}
      if (!inside(this.root,absolute) || !await this.checkedPath(path.dirname(absolute))) {
        this.note("unsafe-path");return null;
      }
      // Parent chain checked first; lstat avoids deliberately following a final link.
      const initial = await lstat(absolute,{bigint:true});
      if (initial.isSymbolicLink()) {this.note("symbolic-link");return null;}
      if (!initial.isFile()) {this.note("special-file");return null;}
      const candidate = await this.checkedPath(absolute);
      if (!candidate) {this.note("unsafe-path");return null;}
      if (initial.size < 0n || initial.size > BigInt(max)) {this.note("file-byte-limit"); return null;}
      // Reserve one byte to detect growth, charge all actually read bytes,
      // including failed or changed inputs. Never read a budget+1 byte.
      const size=Number(initial.size), remaining=this.limits.inventoryBytes-this.bytesRead;
      if (size+1 > remaining) {this.note("inventory-byte-limit");return null;}
      handle=await open(candidate,constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
      const before=await handle.stat({bigint:true});
      if (!sameFile(initial,before)) {this.note("file-changed");return null;}
      const bytes=Buffer.alloc(size+1);
      let offset=0;
      while (offset<bytes.length) {
        const {bytesRead}=await handle.read(bytes,offset,bytes.length-offset,offset);
        if (!Number.isSafeInteger(bytesRead) || bytesRead<0 || bytesRead>bytes.length-offset) throw new Error("Invalid read");
        if (!bytesRead) break;
        offset+=bytesRead; this.bytesRead+=bytesRead;
      }
      const after=await handle.stat({bigint:true});
      const current=await lstat(candidate,{bigint:true});
      if (offset!==size || !sameFile(before,after) || !sameFile(after,current) || await realpath(candidate)!==candidate) {
        this.note("file-changed");return null;
      }
      this.filesRead++;
      return bytes.subarray(0,size);
    } catch {this.note("file-unreadable");return null;}
    finally {if(handle) await handle.close();}
  }
  canRetain(bytes) {
    return Number.isSafeInteger(bytes) && bytes >= 0 && bytes <= this.limits.perFileBytes &&
      this.retainedFiles < this.limits.files && this.retainedBytes + bytes <= this.limits.inventoryBytes;
  }
  retain(bytes) {
    if (!this.canRetain(bytes)) {this.note("retention-limit");return false;}
    this.retainedFiles++; this.retainedBytes+=bytes;return true;
  }
}
const ADMISSION_REASONS = new Set([
  "depth-limit","entry-limit","unsafe-path","directory-changed","directory-unreadable",
  "symbolic-link","special-file","file-byte-limit","inventory-byte-limit",
  "file-changed","file-unreadable","retention-limit","invalid-encoding","reserved-output",
]);
export function decodeScaleUtf8(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.includes(0)) return null;
  try{return new TextDecoder("utf-8",{fatal:true}).decode(bytes);}
  catch{return null;}
}

// Weak components over exact-path index candidates prevent graph cuts through
// cycles, diamonds, or package dependencies. A cheap index may over-connect
// components conservatively; it may never synthesize a cryptographic fact.
// Work is charged once per result owner; no dependency duplication or cache.
export function planScaleUnits(nodes, options = {}) {
  const limits={
    maxFiles:cap(options,"maxFiles",128,128),
    maxBytes:cap(options,"maxBytes",4*MiB,SCALE_LIMITS.inventoryBytes),
    maxFileBytes:cap(options,"maxFileBytes",MiB,SCALE_LIMITS.perFileBytes),
    maxVertices:cap(options,"maxVertices",SCALE_LIMITS.vertices),
    maxEdges:cap(options,"maxEdges",SCALE_LIMITS.edges),
    maxFanOut:cap(options,"maxFanOut",SCALE_LIMITS.fanOut),
    maxWorkFiles:cap(options,"maxWorkFiles",SCALE_LIMITS.files,SCALE_LIMITS.vertices),
    maxWorkBytes:cap(options,"maxWorkBytes",SCALE_LIMITS.inventoryBytes),
  };
  if (!Array.isArray(nodes)) throw new Error("Invalid scalability graph");
  // No unbounded iteration/allocation when called with a hostile array size.
  // Integrators must use the global unavailable flag (units empty) instead of
  // interpreting lack of individual fallback rows as completed coverage.
  if (nodes.length>SCALE_LIMITS.vertices) return {
    units:[],fallback:[],globalUnavailable:true,
    diagnostics:{vertices:nodes.length,edges:0,components:null,plannedFiles:0,plannedBytes:0,
      fallbackFiles:nodes.length,units:0,reasonCounts:{"vertex-budget":nodes.length}}
  };
  const items = new Map();
  const reasons = new Map();
  const aliases = new Map();
  for(const n of nodes) {
    if (!n || typeof n.path!=="string" || n.path.length>4096 || items.has(n.path))
      throw new Error("Malformed or duplicate scalability graph node");
    if (!Number.isSafeInteger(n.bytes) || n.bytes<0 ||
      !Array.isArray(n.dependencies) || (n.unresolved!==undefined && !Array.isArray(n.unresolved)))
      throw new Error("Malformed scalability graph node");
    items.set(n.path,n);
    if (!safeScalePath(n.path)) reasons.set(n.path,"unsafe-path");
    const key=collisionKey(n.path);
    const list=aliases.get(key)??[]; list.push(n.path);aliases.set(key,list);
  }
  const paths=[...items.keys()].sort(compareScalePaths);
  const fallbackAll=(reason,edges=0)=>({
    units:[],fallback:paths.map(path=>({path,reason})),globalUnavailable:true,
    diagnostics:{vertices:paths.length,edges,components:null,plannedFiles:0,plannedBytes:0,
      fallbackFiles:paths.length,units:0,reasonCounts:{[reason]:paths.length}}
  });
  if(paths.length>limits.maxVertices)return fallbackAll("vertex-budget");
  const parent=new Map(paths.map(p=>[p,p]));
  const rank=new Map(paths.map(p=>[p,0]));
  function find(p){let root=p;while(parent.get(root)!==root)root=parent.get(root);
    while(parent.get(p)!==p){const next=parent.get(p);parent.set(p,root);p=next;}return root;}
  function join(a,b){a=find(a);b=find(b);if(a===b)return;
    if(rank.get(a)<rank.get(b) || (rank.get(a)===rank.get(b)&&compareScalePaths(a,b)>0))[a,b]=[b,a];
    parent.set(b,a);if(rank.get(a)===rank.get(b))rank.set(a,rank.get(a)+1);}
  for(const list of aliases.values()) if(list.length>1) {
    for (const p of list){reasons.set(p,"ambiguous-path");join(list[0],p);}
  }
  // Ambiguous directory spelling or a file/directory prefix conflict
  // implicates every descendant, not just same-named leaf files. Collect
  // folded prefix variants in two bounded passes over safe paths.
  const prefixes=new Map();
  for(const p of paths) {
    if(!safeScalePath(p))continue;
    const pieces=p.split("/");
    for(let i=1;i<=pieces.length;i++){
      const name=pieces.slice(0,i).join("/"),key=collisionKey(name),kind=i===pieces.length?"file":"directory";
      const old=prefixes.get(key);
      if(!old)prefixes.set(key,{name,kind,ambiguous:false,owner:null});
      else if(old.name!==name || old.kind!==kind)old.ambiguous=true;
    }
  }
  for(const p of paths) {
    if(!safeScalePath(p))continue;
    const pieces=p.split("/");
    for(let i=1;i<=pieces.length;i++){
      const info=prefixes.get(collisionKey(pieces.slice(0,i).join("/")));
      if(info.ambiguous){reasons.set(p,"ambiguous-path");if(info.owner)join(info.owner,p);else info.owner=p;}
    }
  }
  let edges=0,edgeCandidates=0;
  for(const p of paths) {
    const n=items.get(p);
    if (n.unresolved?.length) reasons.set(p,"unresolved-import");
    if (n.bytes>limits.maxFileBytes) reasons.set(p,"file-byte-limit");
    // Raw duplicate candidates are charged too, so repetition cannot escape
    // the total index budget. Never consume a partial dependency list.
    if(n.dependencies.length>limits.maxFanOut)return fallbackAll("fan-out-budget",edges);
    if(n.dependencies.length>limits.maxEdges-edgeCandidates)return fallbackAll("edge-budget",edges);
    edgeCandidates+=n.dependencies.length;
    const unique=new Set();
    for(const dep of n.dependencies) {
      if(typeof dep!=="string")throw new Error("Malformed scalability dependency candidate");
      if(dep.length>4096){reasons.set(p,"unresolved-import");continue;}
      if(unique.has(dep))continue;
      unique.add(dep);
      if(items.has(dep)){join(p,dep);edges++;continue;}
      const maybe=aliases.get(collisionKey(dep));
      if(maybe?.length){for(const target of maybe)join(p,target);reasons.set(p,"ambiguous-path");}
      else reasons.set(p,"unresolved-import");
    }
  }
  const grouped=new Map();
  for(const p of paths){const root=find(p),list=grouped.get(root)??[];list.push(p);grouped.set(root,list);}
  const components=[...grouped.values()].sort((a,b)=>compareScalePaths(a[0],b[0]));
  const units=[],fallback=[],reasonCounts=Object.create(null);
  let plannedFiles=0,plannedBytes=0;
  const omit=(members,reason)=>{for(const path of members){fallback.push({path,reason});inc(reasonCounts,reason);}};
  for(const members of components){
    let total=0,reason=null;
    for(const p of members) {
      // Saturate byte arithmetic before it exceeds the bounded limit.
      total=Math.min(limits.maxWorkBytes+1,total+Math.min(limits.maxWorkBytes+1,items.get(p).bytes));
      const issue=reasons.get(p);if(issue && (!reason || reason>issue))reason=issue;
    }
    if(reason){omit(members,reason);continue;}
    if(members.length>limits.maxFiles || total>limits.maxBytes){omit(members,"component-limit");continue;}
    if(plannedFiles+members.length>limits.maxWorkFiles || plannedBytes+total>limits.maxWorkBytes){
      omit(members,"work-budget");continue;
    }
    const previous=units.at(-1);
    // Sequential deterministic packing of independent components. Every
    // component belongs to exactly one unit, and every node has one owner.
    if(previous && previous.paths.length+members.length<=limits.maxFiles && previous.bytes+total<=limits.maxBytes){
      previous.paths.push(...members);previous.bytes+=total;
    }else units.push({paths:[...members],bytes:total});
    plannedFiles+=members.length;plannedBytes+=total;
  }
  for(const u of units)u.paths.sort(compareScalePaths);
  fallback.sort((a,b)=>compareScalePaths(a.path,b.path));
  return {units,fallback,globalUnavailable:false,
    diagnostics:{vertices:paths.length,edges,edgeCandidates,components:components.length,
      plannedFiles,plannedBytes,fallbackFiles:fallback.length,units:units.length,
      reasonCounts:sortedCounts(reasonCounts)}};
}

/** Source-first structural sanity of all inert sealed project inputs; no detector predictions inspected. */
import {readFileSync} from 'node:fs';import{createHash}from'node:crypto';import{createRequire}from'node:module';import{resolve}from'node:path';
const ts=createRequire(resolve(process.env.QS_PHASE1_RUNTIME,'phase1-kit-entry.cjs'))('typescript');
const [fixture,sealPath,generator]=process.argv.slice(2),sha=x=>createHash('sha256').update(x).digest('hex'),buf=readFileSync(fixture),seal=JSON.parse(readFileSync(sealPath));
if(sha(buf)!==seal.truthAndFixturesSha256||sha(readFileSync(generator))!==seal.generatorSha256)throw Error('seal mismatch');
const all=JSON.parse(buf).rows,ids=new Set,byFamily=new Map,diagnostics=[],allBytes=new Set,locations=[];
for(const row of all){
 if(ids.has(row.id))throw Error('duplicate row');ids.add(row.id);
 const g=byFamily.get(row.familyId)||[];g.push(row);byFamily.set(row.familyId,g);
 let total=0;
 for(const[p,s]of Object.entries(row.files)){
  if(sha(s)!==row.fileDigests[p]||!/^[-./A-Za-z0-9_]+$/.test(p)||p.startsWith('/')||p.split('/').includes('..'))throw Error('unsafe/hash mismatch path');
  total+=Buffer.byteLength(s);
  if(p.endsWith('.json')){JSON.parse(s);continue}
  const f=ts.createSourceFile(p,s,ts.ScriptTarget.Latest,true,/\.[cm]?ts$/.test(p)?ts.ScriptKind.TS:ts.ScriptKind.JS);
  for(const d of f.parseDiagnostics)diagnostics.push({id:row.id,path:p,code:d.code,start:d.start,length:d.length});
 }
 const source=row.files[row.main];if(!/^[\x00-\x7f]+$/.test(source)||sha(source)!==row.mainSha256)throw Error('codepoint/byte locator precondition');
 for(const loc of [row.target,row.sentinel,row.contextualTarget].filter(Boolean)){
  if(loc.file!==row.main||loc.startByte<0||loc.endByte<=loc.startByte||loc.endByte>source.length||source.slice(0,loc.startByte).split('\n').length!==loc.startLine||source.slice(0,loc.endByte).split('\n').length!==loc.endLine)throw Error('locator mismatch');
 }
 if(row.target.startByte<row.sentinel.endByte&&row.target.endByte>row.sentinel.startByte)throw Error('sentinel overlaps target');
 if(row.contextualTarget && row.contextualTarget.startByte<row.target.endByte&&row.contextualTarget.endByte>row.target.startByte)throw Error('secondary overlaps target');
 allBytes.add(sha(JSON.stringify(row.fileDigests)));locations.push(row.id);
}
for(const[g,rs]of byFamily){
 if(rs.length!==4||new Set(rs.map(r=>r.condition)).size!==4||new Set(rs.map(r=>r.mainSha256)).size!==1||new Set(rs.map(r=>r.split)).size!==1)throw Error('family invariants');
 const by=Object.fromEntries(rs.map(r=>[r.condition,r]));if(Object.keys(by['source-only'].files).length!==1)throw Error('source-only context unexpectedly present');
 if(sha(JSON.stringify(by['wrong-provider'].fileDigests))===sha(JSON.stringify(by['opaque-binding'].fileDigests)))throw Error('duplicate adverse mechanism');
}
console.log(JSON.stringify({rows:all.length,families:byFamily.size,locations:locations.length,uniqueFixtureSets:allBytes.size,syntaxDiagnostics:diagnostics}));
if(all.length!==1024||byFamily.size!==256||diagnostics.length)process.exitCode=1;

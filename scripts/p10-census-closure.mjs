// Offline source-only closure inventory. Exact pinned manifest, no dependency
// fetching, target imports or scanner predictions. Record requests as digests.
import fs from 'node:fs';import path from 'node:path';import {createHash} from 'node:crypto';import {createRequire} from 'node:module';
const [scanner,manifest,out]=process.argv.slice(2).map(x=>path.resolve(x));
const ts=createRequire(path.join(scanner,'package.json'))('typescript'),M=JSON.parse(fs.readFileSync(manifest,'utf8'));
const sha=s=>createHash('sha256').update(s).digest('hex');
const bygroup=new Map();
for(const m of M){if(!bygroup.has(m.group))bygroup.set(m.group,new Map());bygroup.get(m.group).set(m.relativePath,m.id);}
const rows=[],files=[];
for(const m of M){
 const raw=fs.readFileSync(m.localPath);if(sha(raw)!==m.sha256)throw Error('source mismatch');
 const s=raw.toString('utf8'),sf=ts.createSourceFile(m.relativePath,s,ts.ScriptTarget.Latest,true,m.relativePath.endsWith('.js')?ts.ScriptKind.JS:ts.ScriptKind.TS);
 let ordinal=0;
 const file=[];
 const record=(n,kind,literal,erased=false)=>{
  let category='opaque-request',projectTargets=[];
  const request=literal===null?null:literal;
  if(request!==null){
   if(request.startsWith('./')||request.startsWith('../')){
    const rel=path.posix.normalize(path.posix.join(path.posix.dirname(m.relativePath),request));
    if(rel.startsWith('../')||rel.startsWith('/'))category='outside-field-root';
    else{
     const options=[rel,rel+'.ts',rel+'.js',rel+'.d.ts',rel+'/index.ts',rel+'/index.js',rel+'/index.d.ts'];
     if(/\.js$/.test(rel))options.push(rel.slice(0,-3)+'.ts',rel.slice(0,-3)+'.d.ts');
     if(/\.mjs$/.test(rel))options.push(rel.slice(0,-4)+'.mts');
     if(/\.cjs$/.test(rel))options.push(rel.slice(0,-4)+'.cts');
     projectTargets=[...new Set(options.filter(p=>bygroup.get(m.group).has(p)).map(p=>bygroup.get(m.group).get(p)))];
     category=projectTargets.length===1?'supplied-relative':projectTargets.length>1?'ambiguous-field-counterpart':'missing-relative-context';
    }
   }else if(request.startsWith('internal/')||request.startsWith('internal:')||kind==='internalBinding')category='privileged-internal-request';
   else if(request.startsWith('node:')||['crypto','util','buffer','stream','fs','path','url','assert','events','os','perf_hooks','worker_threads','child_process','process','semver'].includes(request))category=request==='semver'?'external-package-source-absent':'builtin-module-request';
   else category='external-package-source-absent';
  }
  const rr={id:'E-'+sha(JSON.stringify([m.id,ordinal++,kind,request])).slice(0,32),fileId:m.id,sourceSha256:m.sha256,kind,erased,requestDigest:request===null?null:sha(request),spanDigest:sha(s.slice(n.getStart(sf),n.getEnd())),projectCategory:category,isolatedCategory:category==='supplied-relative'?'missing-relative-context':category,projectTargets:projectTargets.sort(),scope:'source request syntax only; parser/product completion not inferred'};
  rows.push(rr);file.push(rr);
 };
 const walk=n=>{
  if(ts.isImportDeclaration(n)&&ts.isStringLiteral(n.moduleSpecifier)){
   const c=n.importClause,b=c?.namedBindings;
   const erased=!!c&&(!!c.isTypeOnly||!c.name&&b&&ts.isNamedImports(b)&&b.elements.length>0&&b.elements.every(x=>x.isTypeOnly));
   record(n,'import',n.moduleSpecifier.text,erased);
  }else if(ts.isExportDeclaration(n)&&n.moduleSpecifier&&ts.isStringLiteral(n.moduleSpecifier)){
   const e=n.exportClause,erased=!!n.isTypeOnly||e&&ts.isNamedExports(e)&&e.elements.length>0&&e.elements.every(x=>x.isTypeOnly);
   record(n,'reexport',n.moduleSpecifier.text,!!erased);
  }else if(ts.isImportEqualsDeclaration(n)&&ts.isExternalModuleReference(n.moduleReference)){
   const x=n.moduleReference.expression;record(n,'require-equals',x&&ts.isStringLiteral(x)?x.text:null,!!n.isTypeOnly);
  }else if(ts.isCallExpression(n)){
   const f=n.expression,a=n.arguments[0];
   if(ts.isIdentifier(f)&&['require','internalBinding'].includes(f.text))record(n,f.text,a&&ts.isStringLiteral(a)?a.text:null,false);
   else if(f.kind===ts.SyntaxKind.ImportKeyword)record(n,'dynamic-import',a&&ts.isStringLiteral(a)?a.text:null,false);
  }
  ts.forEachChild(n,walk);
 };walk(sf);
 const counted={};for(const r of file){const k=(r.erased?'erased-':'runtime-')+r.projectCategory;counted[k]=(counted[k]??0)+1;}
 files.push({id:m.id,sourceSha256:m.sha256,parserDiagnostics:sf.parseDiagnostics.length,sourceRequestCounts:counted,scope:'source-only hypotheses; no claims about actual admission, parser or product status'});
}
fs.writeFileSync(out,JSON.stringify({files,rows}),{flag:'wx',mode:0o600});
console.log(JSON.stringify({files:files.length,edgeRequests:rows.length,counts:Object.fromEntries([...new Set(rows.map(r=>(r.erased?'erased-':'runtime-')+r.projectCategory))].sort().map(k=>[k,rows.filter(r=>(r.erased?'erased-':'runtime-')+r.projectCategory===k).length]))}));

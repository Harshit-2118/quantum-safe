// Native TS parser + general scanner and TLS; test-only source declaration projection.
// Never execute/import fixture code or framework packages.
import {readFileSync, writeFileSync} from 'node:fs';
import {resolve,posix} from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {createHash} from 'node:crypto';
const args=process.argv.slice(2), arg=k=>args[args.indexOf(k)+1];
const local=fileURLToPath(new URL('../',import.meta.url)),root=resolve(arg('--scanner-root')||local);
const out=arg('--output');if(!out)throw Error('output is required');
const planRaw=readFileSync(new URL('./fixtures/fieldproof-framework-plan.json',import.meta.url));
const plan=JSON.parse(planRaw);const digest=createHash('sha256').update(planRaw).digest('hex');
const req=createRequire(pathToFileURL(resolve(root,'package.json')));
let ts;try{ts=req('typescript');}catch{}
const get=n=>import(pathToFileURL(resolve(root,'src/lib',n)).href);
const actual={};
const key=(file,name)=>file+'\0'+name;
function parse(files){return new Map(files.map((f,i)=>[f.path,{...f,ordinal:i+1,sf:ts.createSourceFile(f.path,f.source,ts.ScriptTarget.Latest,true,f.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS)}]));}
const modulePath=(from,spec,known)=>{
 if(!spec.startsWith('.'))return null;
 const p=posix.normalize(posix.join(posix.dirname(from),spec));if(p.startsWith('../')||p==='..'||p.startsWith('/'))return null;
 const matches=[p,p+'.js',p+'.ts',p+'/index.js',p+'/index.ts'].filter(x=>known.has(x));return matches.length===1?matches[0]:null;
};
const expMod=n=>n.modifiers?.some(x=>x.kind===ts.SyntaxKind.ExportKeyword);
const asyncMod=n=>n.modifiers?.some(x=>x.kind===ts.SyntaxKind.AsyncKeyword);
const id=n=>ts.isIdentifier(n)?n.text:null;
const str=n=>n&&(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n))?n.text:null;
function declarations(files,framework){
 const known=parse(files);const facts=[];const byFile=new Map();const exports=new Map();
 let dynamicHash=false,literalHash=false;
 const fact=(f,node,role,detail={})=>{let p=f.sf.getLineAndCharacterOfPosition(node.getStart(f.sf));facts.push({role,fileId:f.ordinal,line:p.line+1,column:p.character+1,certainty:'source-declaration',detail});};
 // Pass 1: source imports and direct lexical declarations in selected fixture subset.
 for(const [path,f] of known){
  const names=new Map(),localImports=[];
  for(const s of f.sf.statements){
   if(ts.isImportDeclaration(s)){
    let spec=str(s.moduleSpecifier),cl=s.importClause;if(!cl||cl.isTypeOnly)continue;
    if(spec==='express'&&cl.name)names.set(cl.name.text,'express-factory');
    if(spec==='express'&&cl.namedBindings&&ts.isNamespaceImport(cl.namedBindings))names.set(cl.namedBindings.name.text,'express-factory');
    if(spec==='node:crypto'||spec==='crypto'){
     if(cl.namedBindings&&ts.isNamedImports(cl.namedBindings))for(const el of cl.namedBindings.elements){if(!el.isTypeOnly&&(el.propertyName?.text??el.name.text)==='createHash')names.set(el.name.text,'bound-hash');}
    }
    const target=modulePath(path,spec||'',known);
    if(target&&cl.namedBindings&&ts.isNamedImports(cl.namedBindings))for(const el of cl.namedBindings.elements)if(!el.isTypeOnly)localImports.push({name:el.name.text,target,exportName:el.propertyName?.text??el.name.text});
   }
   if(ts.isFunctionDeclaration(s)&&s.name){
    names.delete(s.name.text);
    if(expMod(s)&&s.body&&s.body.statements.some(x=>ts.isReturnStatement(x)&&x.expression&&(ts.isArrowFunction(x.expression)||ts.isFunctionExpression(x.expression))))
      exports.set(key(path,s.name.text),{kind:'factory',site:s,file:f});
   }
   if(ts.isVariableStatement(s))for(const d of s.declarationList.declarations){
    const name=id(d.name);if(!name)continue;names.delete(name);
    const v=d.initializer;if(!v||!ts.isCallExpression(v))continue;
    let kind;
    if(ts.isIdentifier(v.expression)&&names.get(v.expression.text)==='express-factory')kind='app';
    if(ts.isPropertyAccessExpression(v.expression)&&names.get(id(v.expression.expression))==='express-factory'&&v.expression.name.text==='Router')kind='router';
    if(kind){names.set(name,kind);if(expMod(s))exports.set(key(path,name),{kind,site:v,file:f});if(framework==='express')fact(f,v,'express:'+kind+'-declaration');}
   }
  }
  byFile.set(path,{names,localImports});
 }
 for(const [path,f] of known){
  const {names,localImports}=byFile.get(path), bindings=new Map(names);
  for(const x of localImports){const e=exports.get(key(x.target,x.exportName));if(e)bindings.set(x.name,e.kind);}
  let order=0;
  const walk=n=>{
   if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&bindings.get(n.expression.text)==='bound-hash'){
    if(str(n.arguments[0])===null)dynamicHash=true;else literalHash=true;
   }
   if(framework==='express'&&ts.isCallExpression(n)&&ts.isPropertyAccessExpression(n.expression)){
    const obj=id(n.expression.expression), kind=bindings.get(obj), method=n.expression.name.text;
    if((kind==='app'||kind==='router')&&method==='use'){
     const target=n.arguments.at(-1);let binding='unknown';
     if(target&&ts.isIdentifier(target)&&bindings.get(target.text)==='router')binding='router';
     if(target&&ts.isCallExpression(target)&&ts.isIdentifier(target.expression)&&bindings.get(target.expression.text)==='factory'){
      binding='factory';fact(f,target,'express:middleware-factory-declaration',{binding:'local-explicit-returned-function'});
     }
     fact(f,n,'express:mount-declaration',{declarationOrder:++order,target:binding,activation:'unknown'});
    }
    if((kind==='app'||kind==='router')&&['get','post','put','delete','patch','all'].includes(method))fact(f,n,'express:route-declaration',{container:kind,activation:'unknown'});
   }
   ts.forEachChild(n,walk);
  };
  walk(f.sf);
  if(framework==='next'){
   const first=f.sf.statements[0];let context='unclassified';
   if(first&&ts.isExpressionStatement(first)&&str(first.expression)==='use server'){context='server';fact(f,first,'next:server-module');}
   if(first&&ts.isExpressionStatement(first)&&str(first.expression)==='use client'){context='client';fact(f,first,'next:client-module');}
   const route=/^app\/.+\/route\.(?:js|ts)$/.test(path);
   for(const s of f.sf.statements){
    if(ts.isFunctionDeclaration(s)&&s.name&&expMod(s)){
     if(route&&['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].includes(s.name.text))fact(f,s,'next:route-handler-declaration',{activation:'unknown',async:!!asyncMod(s)});
     else if(context==='server'&&asyncMod(s))fact(f,s,'next:server-action-declaration',{activation:'unknown'});
     else fact(f,s,'next:export-declaration',{activation:'unknown'});
    }
    if(/^next\.config\.(?:js|ts)$/.test(path)&&ts.isExportAssignment(s)&&ts.isObjectLiteralExpression(s.expression)){
     const env=s.expression.properties.find(x=>ts.isPropertyAssignment(x)&&x.name.getText(f.sf)==='env');
     let state='unknown';
     if(env&&ts.isObjectLiteralExpression(env.initializer)&&env.initializer.properties.every(x=>ts.isPropertyAssignment(x)&&str(x.initializer)!==null))state='literal-build-declaration';
     fact(f,s,'next:build-config-declaration',{state,runtime:'unknown'});
    }
   }
  }
 }
 return {facts,dynamicHash,literalHash,syntaxErrors:[...known.values()].reduce((s,f)=>s+f.sf.parseDiagnostics.length,0)};
}
if(ts){
 const {annotateJavaScriptProject}=await get('javascript-project.ts');const {scanText}=await get('scanner.ts');
 const {analyzeJavaScriptTls}=await get('javascript-tls.ts');const {TlsProjectGraph}=await get('tls-project-graph.ts');
 for(const service of plan.services){
  if(!['express','next'].includes(service.framework))continue;
  for(const state of service.states){
   try{
    const decl=declarations(state.files,service.framework);const roleCounts={};
    for(const f of decl.facts)roleCounts[f.role]=(roleCounts[f.role]||0)+1;
    let projection='absent',projectionCount=0,totalRecords=0,reasonCodes=[],nativeStatus='parsed',knownFacts=[],mode='native-ts-general+test-only-declaration-projection';
    if(service.id==='FP06-EX2'){
     const entries=state.files.map(f=>({path:f.path,source:f.source}));
     const scan=analyzeJavaScriptTls(entries,{project:new TlsProjectGraph(entries.map(f=>f.path))});
     const rows=scan.observations.flatMap(o=>{const v=o.settings.find(s=>s.name==='trust-chain')?.value;return v?[{trust:v,provider:o.consumer,declaredOnly:!o.invocation}]:[];});
     const vals=[...new Set(rows.map(v=>v.trust))];projection=vals.length===1?vals[0]:vals.length?'unknown':'absent';projectionCount=rows.length;totalRecords=scan.observations.length;
     reasonCodes=scan.projectReasons||[];nativeStatus=scan.limited?'partial':'parsed';knownFacts=rows;mode='native-ts-tls+test-only-declaration-projection';
    }else{
     const scan=annotateJavaScriptProject(state.files.map(f=>({path:f.path,source:f.source,findings:scanText(f.source,f.path)})));
     const facts=scan.files.flatMap(f=>f.findings.flatMap((v,i)=>v.dataFlow?[{rule:v.rule.name,callee:v.dataFlow.resolvedCallee,role:v.dataFlow.operation??(/node:crypto\.(?:createHash|hash)$/.test(v.dataFlow.resolvedCallee)?'digest':'unknown')}]:[]));
     const rows=facts.filter(v=>/node:crypto\.(?:createHash|hash)$/.test(v.callee)&&['MD5','SHA-1','SHA-224','SHA-256','SHA-384','SHA-512'].includes(v.rule));
     const vals=[...new Set(rows.map(v=>v.rule))];projection=vals.length===1?vals[0]:vals.length?'unknown':decl.literalHash?'missing':decl.dynamicHash?'unknown':'absent';
     projectionCount=rows.length;totalRecords=facts.length;knownFacts=rows;reasonCodes=scan.issues.map(x=>x.reason);nativeStatus=scan.files.every(f=>f.status==='parsed')?'parsed':'partial';
     if(!rows.length&&decl.dynamicHash)mode+='; source-only dynamic member unknown, no definite scanner fact';
    }
    actual[state.id]={projection,projectionCount,totalRecords,roleCounts,nativeStatus,reasonCodes,knownFacts,declarationRecords:decl.facts,mode,parserVersion:ts.version,syntaxErrors:decl.syntaxErrors,runtimeEvidence:'not-collected'};
   }catch{actual[state.id]={projection:'unavailable',projectionCount:0,totalRecords:0,roleCounts:{},nativeStatus:'partial',reasonCodes:['safe-parser-error'],mode:'unavailable'};}
  }
 }
}else for(const s of plan.services.filter(x=>['express','next'].includes(x.framework)))for(const state of s.states)actual[state.id]={projection:'unavailable',projectionCount:0,totalRecords:0,roleCounts:{},nativeStatus:'unavailable',reasonCodes:['typescript-unavailable'],mode:'unavailable'};
writeFileSync(out,JSON.stringify({version:1,planSha256:digest,actual,scope:'Native general crypto/TLS parser with distinct test-only static source declaration projection, not runtime or production framework model'},null,2)+'\n');
console.log(JSON.stringify({states:Object.keys(actual).length,parser:ts?.version||null}));

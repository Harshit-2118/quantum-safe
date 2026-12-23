import {readFileSync} from'node:fs';import {resolve} from'node:path';import{fileURLToPath,pathToFileURL}from'node:url';import{createRequire}from'node:module';import assert from'node:assert/strict';
const root=resolve(process.env.FIELD_SCANNER_ROOT??fileURLToPath(new URL('../',import.meta.url)));
const plan=JSON.parse(readFileSync(new URL('./fieldproof-package-authority-plan.json',import.meta.url),'utf8')),records=[];
let Authority;try{({VirtualPackageAuthority:Authority}=await import(pathToFileURL(resolve(root,'src/lib/virtual-package-authority.ts')).href))}catch(e){if(e.code!=='ERR_MODULE_NOT_FOUND'&&e.code!=='MODULE_NOT_FOUND')throw e;}
const req=createRequire(pathToFileURL(resolve(root,'package.json')));let ts;try{ts=req('typescript')}catch(e){if(e.code!=='MODULE_NOT_FOUND')throw e}
const A='apps/a/main.mts',C='apps/a/main.cts',B='apps/b/main.mts',F='apps/foreign/main.mts';
const ar='apps/a/pkg',br='apps/b/pkg';
const paths=[A,C,B,F,ar+'/esm.mts',ar+'/cjs.cts',ar+'/sub.mts',br+'/esm.mts'];
const pkg=(scope='apps/a',root=ar,name='pkg',exports={'.':{import:'./esm.mts',require:'./cjs.cts'},'./sub':'./sub.mts'})=>({scope,root,name,exports});
const base=[pkg(),pkg('apps/b',br,'pkg',{'.':'./esm.mts'})];
const cases=[
 [false,base,A,'pkg','import','disabled'],
 [true,base,A,'pkg','import','resolved',ar+'/esm.mts'],
 [true,base,C,'pkg','require','resolved',ar+'/cjs.cts'],
 [true,base,A,'pkg/sub','import','resolved',ar+'/sub.mts'],
 [true,[pkg('apps/a',ar,'pkg',{'.':{default:'./sub.mts',import:'./esm.mts'}})],A,'pkg','import','resolved',ar+'/sub.mts'],
 [true,[pkg('apps/a',ar,'pkg',{'.':{browser:'./esm.mts',default:'./sub.mts'}})],A,'pkg','import','unsupported'],
 [true,base,A,'pkg/hidden','import','missing'],
 [true,base,A,'pkg','import','resolved',ar+'/esm.mts'],
 [true,base,B,'pkg','import','resolved',br+'/esm.mts'],
 [true,base,F,'pkg','import','external'],
 [true,[pkg(),pkg('apps/a','apps/a/duplicate','pkg')],A,'pkg','import','ambiguous'],
 [true,[pkg(),pkg('apps/a','apps/a/duplicate','PKG')],A,'pkg','import','ambiguous'],
 [true,[pkg('apps/a',ar,'pkg',{'.':'./../main.mts'})],A,'pkg','import','unsupported'],
 [true,[pkg('apps/a',ar,'pkg',{'.':'./sub/../esm.mts'})],A,'pkg','import','unsupported'],
 [true,[pkg('apps/a',ar,'pkg',{'.':'./absent.mts'})],A,'pkg','import','missing'],
 [true,[pkg('apps/a',ar,'pkg',{'./*':'./esm.mts'})],A,'pkg','import','unsupported'],
 [true,base,A,'node:crypto','import','external'],
 [true,base,A,'pkg','runtime','unsupported'],
];
assert.equal(cases.length,plan.cases.length);
for(let i=0;i<cases.length;i++){
 const id=plan.cases[i].id,[enabled,meta,from,spec,mode,status,path]=cases[i];
 if(!Authority){records.push({id,state:'skip',mode:'unavailable',reason:'authority-sidecar-not-present'});continue}
 const actual=new Authority(paths,meta,enabled).resolve(from,spec,mode);
 const pass=actual.status===status&&(path===undefined||actual.path===path);
 records.push({id,state:pass?'pass':'fail',mode:'native-node-pure-metadata',expectedStatus:status,actualStatus:actual.status,targetMatched:path===undefined?null:actual.path===path});
}
const native=[
 [true,base,A,'pkg','import',ar+'/esm.mts'],
 [true,base,C,'pkg','require',ar+'/cjs.cts'],
 [true,base,A,'pkg/sub','import',ar+'/sub.mts'],
 [false,base,A,'pkg','import',null],
 [true,[pkg(),pkg('apps/a','apps/a/duplicate','pkg')],A,'pkg','import',null],
 [true,[pkg('apps/a',ar,'pkg',{'.':'./../main.mts'})],A,'pkg','import',null],
 [true,base,F,'pkg','import',null],
 [true,base,A,'node:crypto','import',null]
];
assert.equal(native.length,plan.nativeCases.length);
if(!Authority||!ts){
 for(const c of plan.nativeCases)records.push({id:c.id,state:'skip',mode:'unavailable',reason:!Authority?'authority-sidecar-not-present':'missing-typescript'});
}else for(let i=0;i<native.length;i++){
 const id=plan.nativeCases[i].id,[enabled,meta,entry,spec,mode,want]=native[i];
 // The .cts fixture uses explicit import-equals require syntax, while .mts
 // uses an explicit ESM import. No claim of general compiler condition inference.
 const main=mode==='require'?'import lib = require('+JSON.stringify(spec)+');const x=lib.value;':'import {value as x} from '+JSON.stringify(spec)+';';
 const code=new Map(paths.map(path=>[path,path===entry?main:'export const value=1;']));
 if(mode==='require')code.set(ar+'/cjs.cts','export const value=1;');
 const authority=new Authority([...code.keys()],meta,enabled);
 const units=new Map([...code].map(([path,text])=>[path,ts.createSourceFile(path,text,ts.ScriptTarget.Latest,true)]));
 const resolutions=[];let unknownProbe=0;
 const host={getSourceFile:n=>{if(!units.has(n))unknownProbe++;return units.get(n);},getDefaultLibFileName:()=>"",
  writeFile:()=>{throw Error('write prohibited')},getCurrentDirectory:()=>"",getDirectories:()=>[],
  fileExists:n=>units.has(n),readFile:n=>code.get(n),directoryExists:()=>false,
  getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>"\n",
  resolveModuleNames:(names,from)=>names.map(name=>{
   const r=authority.resolve(from,name,mode);resolutions.push(r.status);
   if(r.status!=='resolved')return undefined;
   return{resolvedFileName:r.path,extension:r.path.endsWith('.cts')?ts.Extension.Cts:ts.Extension.Mts};
  })};
 let target=null,status='error';
 try{
  const program=ts.createProgram([entry],{noLib:true,allowJs:true,module:ts.ModuleKind.NodeNext,moduleResolution:ts.ModuleResolutionKind.NodeNext},host);
  const checker=program.getTypeChecker(),stmt=program.getSourceFile(entry)?.statements[0];
  const alias=stmt&&ts.isImportEqualsDeclaration(stmt)?stmt.name:stmt&&ts.isImportDeclaration(stmt)&&stmt.importClause?.namedBindings&&ts.isNamedImports(stmt.importClause.namedBindings)?stmt.importClause.namedBindings.elements[0].name:undefined;
  const sym=alias&&checker.getSymbolAtLocation(alias);
  const actual=sym&&sym.flags&ts.SymbolFlags.Alias?checker.getAliasedSymbol(sym):undefined;
  const pathsFound=new Set((actual?.declarations??[]).map(d=>d.getSourceFile().fileName));
  if(pathsFound.size===1)target=[...pathsFound][0];
  status=target===want?'pass':'fail';
 }catch{status='fail';}
 records.push({id,state:status,mode:'actual-typescript-checker-virtual-host',expected:want===null?'no-linked-symbol':'exact-symbol-target',matched:target===want,resolutionStatuses:resolutions,unknownProbeCount:unknownProbe,nativeOperationCredit:0});
}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:plan.version,summary,parserVersion:ts?.version??null,records,mainBinderIntegrated:false,nativeOperationCredit:0},null,2));if(summary.fail)process.exitCode=1;

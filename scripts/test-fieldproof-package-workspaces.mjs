// Additional actual TypeScript checker identity test, standalone API only.
import ts from'typescript';import{VirtualPackageAuthority}from'../src/lib/virtual-package-authority.ts';
const files={
 'apps/a/main.mts':'import { value as alias } from "@demo/pkg";',
 'apps/b/main.mts':'import { value as alias } from "@demo/pkg";',
 'apps/foreign/main.mts':'import { value as alias } from "@demo/pkg";',
 'apps/a/vendor/pkg/index.mts':'export const value=1;',
 'apps/b/vendor/pkg/index.mts':'export const value=2;',
};
const authority=new VirtualPackageAuthority(Object.keys(files),[
 {scope:'apps/a',root:'apps/a/vendor/pkg',name:'@demo/pkg',exports:{'.':'./index.mts'}},
 {scope:'apps/b',root:'apps/b/vendor/pkg',name:'@demo/pkg',exports:{'.':'./index.mts'}},
],true);
const units=new Map(Object.entries(files).map(([path,source])=>[path,ts.createSourceFile(path,source,ts.ScriptTarget.Latest,true)]));
const host={getSourceFile:n=>units.get(n),getDefaultLibFileName:()=>'',writeFile:()=>{throw Error('write prohibited')},getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>Object.hasOwn(files,n),readFile:n=>files[n],directoryExists:()=>false,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>String.fromCharCode(10),resolveModuleNames:(names,from)=>names.map(name=>{const r=authority.resolve(from,name,'import');return r.status==='resolved'?{resolvedFileName:r.path,extension:ts.Extension.Mts}:undefined;})};
const cases=[['FP04-PKG-TS-WORKSPACE-A','apps/a/main.mts','apps/a/vendor/pkg/index.mts'],['FP04-PKG-TS-WORKSPACE-B','apps/b/main.mts','apps/b/vendor/pkg/index.mts'],['FP04-PKG-TS-WORKSPACE-FOREIGN','apps/foreign/main.mts',null]];
const program=ts.createProgram(cases.map(c=>c[1]),{noLib:true,module:ts.ModuleKind.NodeNext,moduleResolution:ts.ModuleResolutionKind.NodeNext},host),checker=program.getTypeChecker();
const rows=cases.map(([id,file,want])=>{const d=program.getSourceFile(file)?.statements[0],name=d&&ts.isImportDeclaration(d)&&d.importClause?.namedBindings&&ts.isNamedImports(d.importClause.namedBindings)?d.importClause.namedBindings.elements[0].name:undefined;
 const symbol=name&&checker.getSymbolAtLocation(name),target=symbol&&symbol.flags&ts.SymbolFlags.Alias?checker.getAliasedSymbol(symbol):undefined,paths=new Set((target?.declarations??[]).map(d=>d.getSourceFile().fileName));const actual=paths.size===1?[...paths][0]:null;
 return{id,state:actual===want?'pass':'fail',mode:'actual-typescript-checker-virtual-host',expected:want===null?'no-linked-symbol':'exact-scoped-symbol',matched:actual===want,nativeOperationCredit:0};
});
const summary={pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length,skip:0};console.log(JSON.stringify({rows,summary,mainBinderIntegrated:false,compilerVersion:ts.version}));if(summary.fail)process.exitCode=1;

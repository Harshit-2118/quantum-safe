/** Opt-in native TypeScript source/checker audit. No target imports, emit, package loading, or runtime security claims. */
import ts from 'typescript';
import {createHash} from 'node:crypto';
import {readFileSync,statSync,realpathSync} from 'node:fs';
import {dirname,join,basename,posix} from 'node:path';
const ROOT='/virtual',LIB='/compiler-lib';
export const LIMITS=Object.freeze({files:64,configs:16,fileBytes:262144,totalBytes:2097152,pathLength:256,configDepth:8,paths:32,targets:8,astNodes:50000,diagnostics:4096,resolutions:512,libraryFiles:80,libraryBytes:4194304,facts:8192});
const SRC=/\.(?:[cm]?[jt]s|[jt]sx)$/i,DECL=/\.d\.[cm]?ts$/i,JSONFILE=/\.json$/i;
const sha=v=>createHash('sha256').update(v).digest('hex');
const reject=(x,reason)=>{if(!x)throw new Error(reason);};
const keys=(x,allowed)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).every(k=>allowed.includes(k));
const known=(x,allowed)=>keys(x,allowed)&&Object.keys(x).length===allowed.length;
const canonical=n=>typeof n==='string'&&n.length>0&&n.length<=LIMITS.pathLength&&/^[A-Za-z0-9_@.+-]+(?:\/[A-Za-z0-9_@.+-]+)*$/.test(n)&&!n.split('/').some(v=>v==='.'||v==='..');
const virtual=n=>ROOT+'/'+n;
const relative=(base,raw)=>{
 if(typeof raw!=='string'||!raw.length||raw.length>LIMITS.pathLength||raw.startsWith('/')||/[:\\%?#\u0000-\u001f]/.test(raw))return null;
 const stack=base?base.split('/'):[];for(const s of raw.split('/')){if(s==='.'||s==='')continue;if(s==='..'){if(!stack.length)return null;stack.pop();}else{if(!/^[A-Za-z0-9_@.+*-]+$/.test(s))return null;stack.push(s);}}
 const n=stack.join('/');return n.length<=LIMITS.pathLength?n:null;
};
const sourceKind=n=>DECL.test(n)?'declaration':/\.(?:[cm]?ts|tsx)$/i.test(n)?'typescript':'javascript';
const diagCodes=d=>{let c=new Map();for(const x of d)c.set(x.code,(c.get(x.code)||0)+1);return [...c].sort((a,b)=>a[0]-b[0]).map(([code,count])=>({code,count}));};
const info=(s,at)=>{const p=s.getLineAndCharacterOfPosition(at);return {line:p.line+1,column:p.character+1};};
const fact=(s,n,kind,extra={})=>({kind,...info(s,n.getStart(s)),...extra});
const declared=(s,n)=>s.isDeclarationFile||!!(ts.getCombinedModifierFlags(n)&ts.ModifierFlags.Ambient);
const pluginOptions=['plugins','typeRoots','types','outDir','outFile','rootDir','rootDirs','emitDeclarationOnly','declaration','declarationMap','sourceMap','incremental','composite','tsBuildInfoFile','moduleSuffixes','customConditions','allowImportingTsExtensions','resolveJsonModule'];
const OPT=['target','module','moduleResolution','baseUrl','paths','jsx','allowJs','checkJs','strict','noLib','lib','experimentalDecorators','esModuleInterop','allowSyntheticDefaultImports','skipLibCheck','noImplicitAny','strictNullChecks'];
export function parseStrictJson(text){
 const json=JSON.parse(text);const ast=ts.parseJsonText("inert.json",text);let duplicate=false;const walk=n=>{if(ts.isObjectLiteralExpression(n)){const seen=new Set();for(const prop of n.properties){if(ts.isPropertyAssignment(prop)){const name=prop.name.text;if(seen.has(name))duplicate=true;seen.add(name);}}}ts.forEachChild(n,walk);};walk(ast);if(duplicate)throw Error("duplicate-json-key");return json;
}
function parseConfig(text){
 // Strict JSON only. No executable configuration, JSONC or package-based extends.
 let c;try{c=parseStrictJson(text);}catch{throw Error('invalid-config-json');}
 reject(keys(c,['extends','references','compilerOptions','files']),'unsupported-config-key');
 return c;
}
function readInputs(req){
 reject(known(req,['version','files','config','generatedPairs'])&&req.version===1&&Array.isArray(req.files)&&req.files.length>0&&req.files.length<=LIMITS.files,'invalid-envelope');
 reject(req.config===null||canonical(req.config)&&JSONFILE.test(req.config),'invalid-config-path');
 reject(Array.isArray(req.generatedPairs)&&req.generatedPairs.length<=LIMITS.files,'invalid-generated-pairs');
 const files=new Map(),fold=new Set();let bytes=0,configs=0;
 for(let i=0;i<req.files.length;i++){
  const r=req.files[i];reject(known(r,['path','source'])&&canonical(r.path)&&typeof r.source==='string'&&(SRC.test(r.path)||JSONFILE.test(r.path)),'invalid-file');
  reject(!fold.has(r.path.toLowerCase())&&!r.path.toLowerCase().split('/').some(v=>['node_modules','.git','holdout','evaluation','frozen-evaluation'].includes(v)),'ambiguous-or-forbidden-path');fold.add(r.path.toLowerCase());
  const b=Buffer.byteLength(r.source);bytes+=b;reject(b<=LIMITS.fileBytes&&bytes<=LIMITS.totalBytes&&!r.source.includes('\0'),'source-budget');
  if(JSONFILE.test(r.path))configs++;reject(configs<=LIMITS.configs,'config-budget');
  files.set(r.path,{...r,ordinal:i+1,sha256:sha(r.source)});
 }
 const suppressed=new Map();for(const pair of req.generatedPairs){reject(known(pair,['generated','source'])&&files.has(pair.generated)&&files.has(pair.source)&&sourceKind(pair.generated)==='javascript'&&sourceKind(pair.source)==='typescript'&&!suppressed.has(pair.generated),'invalid-generated-pair');
  const stem=n=>n.replace(/\.[^.]+$/,'');reject(stem(pair.generated)===stem(pair.source),'unrelated-generated-pair');suppressed.set(pair.generated,pair.source);}
 return {files,suppressed};
}
function configs(files,selected){
 let traversal=0;const visited=new Set(),visiting=new Set();const reasons=new Set(),selectedFiles=new Set();let referenceCount=0;
 function pathOf(owner,spec){reject(typeof spec==='string'&&/^\.{1,2}(?:\/|$)/.test(spec),'nonlocal-config-reference');const p=relative(posix.dirname(owner)==='.'?'':posix.dirname(owner),spec);reject(p!==null,'config-root-escape');const candidates=[p,p+'.json',p+'/tsconfig.json'].filter(n=>JSONFILE.test(n)&&files.has(n));reject(candidates.length===1,'missing-or-ambiguous-config');return candidates[0];}
 function walk(n,depth){
  reject(depth<=LIMITS.configDepth&&++traversal<=LIMITS.configs*4,'config-depth-budget');reject(!visiting.has(n),'circular-config');reject(files.has(n)&&JSONFILE.test(n),'config-not-admitted');visiting.add(n);visited.add(n);
  const c=parseConfig(files.get(n).source);let options={},roots=null;
  if(c.extends!==undefined){reject(typeof c.extends==='string','unsupported-config-extends');const base=walk(pathOf(n,c.extends),depth+1);options={...base.options};roots=base.roots;}
  if(c.compilerOptions!==undefined){const o=c.compilerOptions;reject(keys(o,OPT)&&!pluginOptions.some(k=>Object.hasOwn(o,k)),'unsupported-compiler-option');const dir=posix.dirname(n)==='.'?'':posix.dirname(n);
   if(o.baseUrl!==undefined){const b=relative(dir,o.baseUrl);reject(b!==null&&!o.baseUrl.includes("*"),'baseurl-root-escape');}
   if(o.paths!==undefined){reject(o.paths&&typeof o.paths==='object'&&!Array.isArray(o.paths)&&Object.keys(o.paths).length<=LIMITS.paths,'path-map-budget');for(const [k,targets]of Object.entries(o.paths)){
     reject(/^[A-Za-z0-9_@.+*/-]+$/.test(k)&&!['__proto__','prototype','constructor'].includes(k)&&!k.startsWith('/')&&!k.split('/').includes('..')&&k.split('*').length<=2&&Array.isArray(targets)&&targets.length>0&&targets.length<=LIMITS.targets,'invalid-path-map');
     for(const target of targets){const base=o.baseUrl!==undefined?relative(dir,o.baseUrl):options.baseUrl?.startsWith(ROOT+'/')?options.baseUrl.slice(ROOT.length+1):dir;reject(typeof target==='string'&&target.split('*').length<=2&&relative(base,target)!==null,'path-map-root-escape');}
   }}
   const converted=ts.convertCompilerOptionsFromJson(o,virtual(dir));reject(!converted.errors.length,'invalid-compiler-option');options={...options,...converted.options};
   if(o.paths&&!o.baseUrl&&!options.baseUrl)options.pathsBasePath=virtual(dir);
  }
  if(c.files!==undefined){reject(Array.isArray(c.files)&&c.files.length<=LIMITS.files,'invalid-config-files');roots=[];const dir=posix.dirname(n)==='.'?'':posix.dirname(n);for(const name of c.files){const p=relative(dir,name);reject(p!==null&&files.has(p)&&SRC.test(p),'unadmitted-config-source');roots.push(p);}reject(new Set(roots).size===roots.length,'duplicate-config-source');}
  if(c.references!==undefined){reject(Array.isArray(c.references)&&c.references.length<=LIMITS.configs,'reference-budget');for(const ref of c.references){reject(known(ref,['path']),'invalid-project-reference');const refPath=typeof ref.path==='string'&&!ref.path.startsWith('.')&&canonical(ref.path)?'./'+ref.path:ref.path;const child=walk(pathOf(n,refPath),depth+1);referenceCount++;for(const v of child.roots||[])selectedFiles.add(v);}reasons.add('project-references-not-built');}
  visiting.delete(n);return {options,roots};
 }
 let result=selected===null?{options:{},roots:null}:walk(selected,0);
 let roots=result.roots??[...files.keys()].filter(n=>SRC.test(n));for(const n of roots)selectedFiles.add(n);
 return {options:result.options,roots:[...selectedFiles],configCount:visited.size,referenceCount,reasons};
}
function symbolSummary(checker,node){
 let s=checker.getSymbolAtLocation(node);if(!s)return {authority:'unresolved',declaration:'unresolved'};
 const typeOnly=ds=>ds.some(d=>ts.isTypeOnlyImportOrExportDeclaration(d)||ts.isImportSpecifier(d)&&(d.isTypeOnly||d.parent.parent.parent.isTypeOnly)||ts.isImportClause(d)&&d.isTypeOnly);
 const aliasSeen=new Set();let ds=s.declarations||[];
 for(let depth=0;s.flags&ts.SymbolFlags.Alias;depth++){
  if(typeOnly(ds))return {authority:'type-only',declaration:'type-only'};
  if(depth>=16||aliasSeen.has(s))return {authority:'unresolved',declaration:'unresolved'};aliasSeen.add(s);
  try{s=checker.getImmediateAliasedSymbol(s);if(!s)return {authority:'unresolved',declaration:'unresolved'};ds=s.declarations||[];}catch{return {authority:'unresolved',declaration:'unresolved'};}
 }
 if(typeOnly(ds))return {authority:'type-only',declaration:'type-only'};
 if(!ds.length)return {authority:'unresolved',declaration:'unresolved'};
 const typeShape=d=>ts.isMethodSignature(d)||ts.isPropertySignature(d)||ts.isCallSignatureDeclaration(d)||ts.isConstructSignatureDeclaration(d)||ts.isIndexSignatureDeclaration(d)||ts.isInterfaceDeclaration(d)||ts.isTypeAliasDeclaration(d);
 if(ds.every(typeShape))return {authority:'type-shape-only',declaration:'signature-only'};
 if(!(s.flags&ts.SymbolFlags.Value)&&!ds.some(d=>ts.isFunctionLike(d)||ts.isVariableDeclaration(d)))return {authority:'type-only',declaration:'type-only'};
 const ambient=d=>{for(let v=d;v&&!ts.isSourceFile(v);v=v.parent)if(declared(v.getSourceFile(),v))return true;return d.getSourceFile().isDeclarationFile;};
 const runtime=ds.filter(d=>!typeShape(d)&&!ambient(d)&&d.getSourceFile().fileName.startsWith(ROOT+'/'));
 if(!runtime.length)return {authority:'ambient-only',declaration:'declaration-only'};
 const decorated=runtime.some(d=>ts.canHaveDecorators(d)&&!!ts.getDecorators(d)?.length||d.parent&&ts.canHaveDecorators(d.parent)&&!!ts.getDecorators(d.parent)?.length);
 if(decorated)return {authority:'decorator-uncertain',declaration:'runtime-symbol'};
 const implementation=runtime.some(d=>ts.isFunctionLike(d)&&!!d.body);const overload=runtime.some(d=>ts.isFunctionLike(d)&&!d.body);
 return {authority:'local-runtime-binding',declaration:implementation&&overload?'overload-with-implementation':implementation?'implementation':overload?'signature-only':'runtime-symbol'};
}
function typeClass(checker,node){try{const t=checker.getTypeAtLocation(node);if(t.flags&(ts.TypeFlags.Any|ts.TypeFlags.Unknown|ts.TypeFlags.TypeParameter))return 'unknown';if(t.isUnion()&&t.types.length>1&&t.types.length<=16&&t.types.every(x=>x.isStringLiteral()||x.isNumberLiteral()))return 'finite-literal-union';if(t.isStringLiteral()||t.isNumberLiteral())return 'literal';return 'nonliteral-type';}catch{return 'unknown';}}
export function analyzeVirtualTypeScriptProject(req){
 const reasons=new Set(),outFiles=[],resolutions=[];let optionsHash=null,configCount=0,referenceCount=0,suppressedCount=0,mode='unsupported',scope='syntax-only';const rejectResult=reason=>({version:1,status:'rejected',parserVersion:ts.version,reasonCodes:[reason],files:[],resolutions:[],configCount:0,referenceCount:0,suppressedGenerated:0,mode:'unsupported',checkerScope:'unavailable',fingerprint:null,score:null,readiness:null,deploymentEvidence:'not-collected'});
 let files,suppressed,config;try{({files,suppressed}=readInputs(req));config=configs(files,req.config);configCount=config.configCount;referenceCount=config.referenceCount;suppressedCount=suppressed.size;for(const r of config.reasons)reasons.add(r);}catch(e){const safe=new Set(['invalid-envelope','invalid-config-path','invalid-generated-pairs','invalid-file','ambiguous-or-forbidden-path','source-budget','config-budget','invalid-generated-pair','unrelated-generated-pair','invalid-config-json','unsupported-config-key','nonlocal-config-reference','config-root-escape','missing-or-ambiguous-config','config-depth-budget','circular-config','config-not-admitted','unsupported-config-extends','unsupported-compiler-option','baseurl-root-escape','path-map-budget','invalid-path-map','path-map-root-escape','invalid-compiler-option','invalid-config-files','unadmitted-config-source','duplicate-config-source','reference-budget','invalid-project-reference']);return rejectResult(safe.has(e.message)?e.message:'invalid-request');}
 const options={target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.NodeNext,moduleResolution:ts.ModuleResolutionKind.NodeNext,allowJs:true,checkJs:true,strict:false,skipLibCheck:true,...config.options,noEmit:true,noResolve:false,types:[],allowNonTsExtensions:false};
 mode=options.moduleResolution===ts.ModuleResolutionKind.NodeNext?'nodenext':options.moduleResolution===ts.ModuleResolutionKind.Bundler?'bundler':'other';if(mode==='other')reasons.add('unsupported-resolution-mode');
 optionsHash=sha(JSON.stringify([...files.entries()].map(([n,v])=>[n,v.sha256]).sort())+JSON.stringify(req.config)+JSON.stringify([...suppressed].sort()));
 const admitted=new Map([...files].filter(([n])=>SRC.test(n)&&!suppressed.has(n)).map(([n,v])=>[virtual(n),v]));
 const roots=config.roots.filter(n=>admitted.has(virtual(n))).map(virtual);if(!roots.length)reasons.add('no-source-roots');
 const trustedLib=realpathSync(dirname(ts.getDefaultLibFilePath(options)));let libBytes=0;const libCache=new Map(),sfCache=new Map();const resolutionKeys=new Set();let astNodes=0,facts=0,checkerFactCount=0;
 const libRead=n=>{if(options.noLib||!/^\/compiler-lib\/lib(?:\.[A-Za-z0-9-]+)*\.d\.ts$/.test(n))return undefined;const key=basename(n);if(libCache.has(key))return libCache.get(key);if(libCache.size>=LIMITS.libraryFiles){reasons.add('compiler-library-budget');return undefined;}try{const p=realpathSync(join(trustedLib,key));if(dirname(p)!==trustedLib)return undefined;const size=statSync(p).size;if(libBytes+size>LIMITS.libraryBytes){reasons.add('compiler-library-budget');return undefined;}const text=readFileSync(p,'utf8');libBytes+=size;libCache.set(key,text);return text;}catch{return undefined;}};
 const read=n=>admitted.get(n)?.source??libRead(n);
 const exists=n=>admitted.has(n)||libRead(n)!==undefined;
 const directories=new Set([ROOT,LIB]);for(const key of admitted.keys()){let x=posix.dirname(key);while(x.startsWith(ROOT)&&!directories.has(x)){directories.add(x);x=posix.dirname(x);}}
 const host={getSourceFile(n,lv){if(sfCache.has(n))return sfCache.get(n);const s=read(n);if(s===undefined)return undefined;const sf=ts.createSourceFile(n,s,lv,true);sfCache.set(n,sf);return sf;},getDefaultLibFileName:o=>LIB+'/'+ts.getDefaultLibFileName(o),getDefaultLibLocation:()=>LIB,writeFile(){throw Error('emit-forbidden');},getCurrentDirectory:()=>ROOT,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>"\n",fileExists:exists,readFile:read,directoryExists:n=>directories.has(n),getDirectories:n=>[...directories].filter(x=>posix.dirname(x)===n),realpath:n=>n};
 host.resolveModuleNameLiterals=(literals,from,redirect,opts,sf)=>literals.map(lit=>{
  const name=lit.text,src=admitted.get(from);if(!src)return {resolvedModule:undefined};const k=from+'\0'+name+'\0'+String(ts.getModeForUsageLocation(sf,lit,opts));
  if(!resolutionKeys.has(k)&&resolutionKeys.size>=LIMITS.resolutions){reasons.add('resolution-budget');return {resolvedModule:undefined};}
  const first=!resolutionKeys.has(k);resolutionKeys.add(k);
  let r;try{if(typeof name!=='string'||name.length>LIMITS.pathLength||/[:\\%?#\u0000-\u001f]/.test(name)&&!name.startsWith('node:')||name.startsWith('/'))throw Error('invalid');r=ts.resolveModuleName(name,from,opts,host,undefined,redirect,ts.getModeForUsageLocation(sf,lit,opts));}catch{r={resolvedModule:undefined};}
  const target=r.resolvedModule&&admitted.get(r.resolvedModule.resolvedFileName);if(first)resolutions.push({from:src.ordinal,to:target?.ordinal??null,status:target?'resolved-admitted':name.startsWith('.')?'unresolved-local':'unresolved-external-or-alias'});if(!target){reasons.add('unresolved-module');return {resolvedModule:undefined};}return r;
 });
 const syntactic=new Map();for(const [n,v]of admitted){const sf=host.getSourceFile(n,options.target),list=[];let local=0;const visit=node=>{if(++astNodes>LIMITS.astNodes){reasons.add('ast-node-budget');return;}if(++local>LIMITS.astNodes)return;
  const put=(kind,extra={})=>{if(++facts<=LIMITS.facts)list.push(fact(sf,node,kind,extra));else reasons.add('fact-budget');};
  if(ts.isCallExpression(node)&&!sf.isDeclarationFile)put('call');
  if(ts.isPropertyDeclaration(node)&&node.initializer&&!sf.isDeclarationFile)put('field-initializer');
  if(ts.isParameter(node)&&node.modifiers?.some(x=>[ts.SyntaxKind.PublicKeyword,ts.SyntaxKind.PrivateKeyword,ts.SyntaxKind.ProtectedKeyword,ts.SyntaxKind.ReadonlyKeyword].includes(x.kind)))put('parameter-property');
  if(ts.isEnumMember(node))put('enum-member');
  if(ts.isDecorator(node))put('decorator');
  if(ts.isJsxAttribute(node)&&node.initializer&&ts.isJsxExpression(node.initializer)&&/^on[A-Z]/.test(node.name.getText(sf)))put('jsx-handler-reference');
  ts.forEachChild(node,visit);
 };visit(sf);syntactic.set(n,{sf,list});}
 let program,checker;try{if(roots.length&&!reasons.has('ast-node-budget')){program=ts.createProgram(roots,options,host);checker=program.getTypeChecker();scope='checker-backed-static';const opts=program.getOptionsDiagnostics();if(opts.length)reasons.add('compiler-options-diagnostics');if(program.getGlobalDiagnostics().length)reasons.add('global-checker-diagnostics');}}catch{reasons.add('checker-unavailable');}
 for(const [n,v]of files){if(!SRC.test(n))continue;const vn=virtual(n),entry=syntactic.get(vn);if(!entry){outFiles.push({ordinal:v.ordinal,language:sourceKind(n),status:'suppressed-generated',sha256:v.sha256,syntaxDiagnostics:[],checkerDiagnostics:[],syntaxFacts:[],checkerFacts:[]});continue;}
  const sf=entry.sf,parsed=program.getSyntacticDiagnostics(sf);if(parsed.length)reasons.add('syntax-diagnostics');let semantic=[],checkerFacts=[],state=parsed.length?'partial':'parsed';
  if(checker&&program.getSourceFile(vn)){try{semantic=program.getSemanticDiagnostics(sf);if(semantic.length>LIMITS.diagnostics){semantic=semantic.slice(0,LIMITS.diagnostics);reasons.add('diagnostic-budget');}if(semantic.length){reasons.add('checker-diagnostics');state='partial';}
    if(!parsed.length&&!sf.isDeclarationFile){const walk=node=>{if(ts.isCallExpression(node)){let target=ts.isPropertyAccessExpression(node.expression)?node.expression.name:node.expression;let summary=symbolSummary(checker,target);if(summary.authority==='local-runtime-binding'&&semantic.some(d=>typeof d.start==='number'&&d.start<node.end&&d.start+(d.length??1)>node.getStart(sf)))summary={authority:'diagnostic-uncertain',declaration:summary.declaration};if(++checkerFactCount<=LIMITS.facts)checkerFacts.push(fact(sf,node,'call',{...summary,argumentTypes:node.arguments.slice(0,16).map(arg=>typeClass(checker,arg))}));else reasons.add('checker-fact-budget');}else if(ts.isPropertyAccessExpression(node)||ts.isIdentifier(node)){const s=checker.getSymbolAtLocation(ts.isPropertyAccessExpression(node)?node.name:node);if(s?.flags&ts.SymbolFlags.EnumMember){const d=s.declarations?.find(ts.isEnumMember);if(d&&!ts.isEnumMember(node.parent)&&!(ts.isPropertyAccessExpression(node.parent)&&node.parent.name===node)){if(++checkerFactCount<=LIMITS.facts)checkerFacts.push(fact(sf,node,'enum-reference',{authority:d.parent.modifiers?.some(x=>x.kind===ts.SyntaxKind.ConstKeyword)?'const-enum-reference':'enum-reference'}));else reasons.add('checker-fact-budget');}}}ts.forEachChild(node,walk);};walk(sf);}
  }catch{state='partial';reasons.add('checker-file-unavailable');}}else{state='partial';reasons.add('checker-file-unavailable');}
  outFiles.push({ordinal:v.ordinal,language:sourceKind(n),status:state,sha256:v.sha256,syntaxDiagnostics:diagCodes(parsed.slice(0,LIMITS.diagnostics)),checkerDiagnostics:diagCodes(semantic),syntaxFacts:entry.list,checkerFacts});
 }
 return {version:1,status:reasons.size?'partial':'complete',parserVersion:ts.version,reasonCodes:[...reasons].sort(),files:outFiles,resolutions,configCount,referenceCount,suppressedGenerated:suppressedCount,mode,checkerScope:scope,fingerprint:optionsHash,score:null,readiness:null,deploymentEvidence:'not-collected'};
}

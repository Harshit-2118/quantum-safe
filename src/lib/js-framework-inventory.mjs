/** Opt-in, bounded, non-executing framework declaration inventory.
 * Parsed source describes declarations, not loaded packages, live routing,
 * injection activation, crypto execution or deployed protection.
 */
import ts from 'typescript';
import {createHash} from 'node:crypto';
const LIMITS=Object.freeze({files:64,fileBytes:262144,totalBytes:2097152,nodes:50000,facts:4096,path:256,objectFields:32});
const safePath=p=>typeof p==='string'&&p.length>0&&p.length<=LIMITS.path&&/^[a-zA-Z0-9_.@+-]+(?:\/[a-zA-Z0-9_.@+-]+)*$/.test(p)&&p.split('/').every(x=>!['.','..','node_modules','.git','holdout','evaluation','frozen-evaluation'].includes(x.toLowerCase()))&&/\.(?:[cm]?[jt]s|[jt]sx)$/.test(p)&&!/\.d\.[cm]?ts$/.test(p);
const own=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const mod=(n,k)=>n.modifiers?.some(m=>m.kind===k)??false;
const exported=n=>mod(n,ts.SyntaxKind.ExportKeyword);
const str=n=>n&&ts.isStringLiteralLike(n)?n.text:null;
const id=n=>n&&ts.isIdentifier(n)?n.text:null;
const bool=n=>n?.kind===ts.SyntaxKind.TrueKeyword?true:n?.kind===ts.SyntaxKind.FalseKeyword?false:null;
const unwrap=n=>{for(let d=0;n&&d<12;d++){if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isSatisfiesExpression(n)||ts.isNonNullExpression(n))n=n.expression;else break;}return n;};
const fn=n=>n&&(ts.isFunctionExpression(n)||ts.isArrowFunction(n)||ts.isFunctionDeclaration(n));
const props=n=>{n=unwrap(n);if(!n||!ts.isObjectLiteralExpression(n)||n.properties.length>LIMITS.objectFields)return;const fields=new Map();for(const p of n.properties){if(!ts.isPropertyAssignment(p)||!ts.isIdentifier(p.name)&&!ts.isStringLiteral(p.name)||['__proto__','prototype','constructor'].includes(p.name.text)||fields.has(p.name.text))return;fields.set(p.name.text,p.initializer);}return fields;};
const publicStatus=(status,reasons,files=[],facts=[])=>({version:1,status,parserVersion:ts.version,reasonCodes:[...reasons].sort(),files,facts,deploymentEvidence:'not-collected',readiness:null,score:null});
export function analyzeJavaScriptFrameworks(request){
 const reasons=new Set(),files=[],facts=[],units=new Map(),folded=new Set();let bytes=0,nodes=0;
 const reject=reason=>publicStatus('rejected',[reason]);
 if(!own(request,['version','files'])||request.version!==1||!Array.isArray(request.files)||request.files.length<1||request.files.length>LIMITS.files)return reject('invalid-envelope');
 for(let i=0;i<request.files.length;i++){
  const file=request.files[i];
  if(!own(file,['path','source'])||!safePath(file.path)||typeof file.source!=='string'||file.source.includes('\0')||folded.has(file.path.toLowerCase()))return reject('invalid-source');
  const size=Buffer.byteLength(file.source);bytes+=size;if(size>LIMITS.fileBytes||bytes>LIMITS.totalBytes)return reject('source-budget');folded.add(file.path.toLowerCase());
  const sf=ts.createSourceFile(file.path,file.source,ts.ScriptTarget.Latest,true);sf.externalModuleIndicator ||= true;
  const lex=[];const walk=n=>{if(++nodes>LIMITS.nodes)return;lex.push(n);ts.forEachChild(n,walk);};walk(sf);
  if(nodes>LIMITS.nodes)return reject('node-budget');
  const row={ordinal:i+1,sha256:createHash('sha256').update(file.source).digest('hex'),status:sf.parseDiagnostics.length?'partial':'parsed'};
  if(sf.parseDiagnostics.length)reasons.add('syntax-diagnostics');files.push(row);units.set(file.path,{sf,row,lex});
 }
 // Compiler sees only supplied text; no project plugins, resolver or target execution.
 const host={getSourceFile:n=>units.get(n)?.sf,getDefaultLibFileName:()=>'',getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>units.has(n),readFile:n=>units.get(n)?.sf.text,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',writeFile(){throw Error('emit-forbidden');},resolveModuleNames:names=>names.map(()=>undefined)};
 let checker;try{checker=ts.createProgram([...units.keys()],{noLib:true,noEmit:true,allowJs:true,target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext,experimentalDecorators:true},host).getTypeChecker();}catch{return publicStatus('partial',['checker-unavailable'],files);}
 const sym=n=>n&&checker.getSymbolAtLocation(n),mods=new Map(),invalid=new Set();
 const imported=n=>{const s=sym(unwrap(n));return s&&!invalid.has(s)?mods.get(s):undefined;};
 const member=n=>{n=unwrap(n);return n&&ts.isPropertyAccessExpression(n)&&!n.questionDotToken?{base:unwrap(n.expression),name:n.name.text}:undefined;};
 const exact=(n,pkg,name)=>{const direct=imported(n);if(direct?.pkg===pkg&&direct.name===name)return true;const m=member(n);const owner=m&&imported(m.base);return owner?.pkg===pkg&&owner.name==='*'&&m.name===name;};
 const importedCall=(n,pkg,name)=>{n=unwrap(n);return n&&ts.isCallExpression(n)&&!n.questionDotToken&&!n.arguments.some(ts.isSpreadElement)&&exact(n.expression,pkg,name)?n:undefined;};
 const apps=new Map(),routeMethods=new Set(['get','post','put','delete','patch','all','head','options']);
 const selected=(s,pkg,n)=>s?.pkg===pkg&&s.name===n;
 const emit=(u,n,role,detail={})=>{if(facts.length>=LIMITS.facts){reasons.add('fact-budget');return;}const at=u.sf.getLineAndCharacterOfPosition(n.getStart(u.sf));facts.push({file:u.row.ordinal,line:at.line+1,column:at.character+1,role,certainty:'source-declaration',activation:'unknown',detail});};
 for(const u of units.values()){
  if(u.row.status!=='parsed')continue;
  for(const st of u.sf.statements){
   if(!ts.isImportDeclaration(st)||!ts.isStringLiteral(st.moduleSpecifier)||!st.importClause||st.importClause.isTypeOnly)continue;
   const pkg=st.moduleSpecifier.text,cl=st.importClause;
   if(!['express','express-session','express-jwt','jsonwebtoken','node:https','https','node:crypto','crypto','next/server','@nestjs/common','@nestjs/testing'].includes(pkg))continue;
   const bind=(node,name)=>{const s=sym(node);if(s&&s.declarations?.length===1)mods.set(s,{pkg,name});};
   if(cl.name)bind(cl.name,'default');
   if(cl.namedBindings&&ts.isNamespaceImport(cl.namedBindings))bind(cl.namedBindings.name,'*');
   if(cl.namedBindings&&ts.isNamedImports(cl.namedBindings))for(const el of cl.namedBindings.elements)if(!el.isTypeOnly)bind(el.name,el.propertyName?.text??el.name.text);
  }
 }
 // Every explicit symbol write invalidates that binding globally. Unknown
 // computed or destructive paths never become more precise.
 for(const u of units.values())for(const n of u.lex){
  let target;
  if(ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment)target=n.left;
  else if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))target=n.operand;
  else if(ts.isDeleteExpression(n))target=n.expression;
  if(target){const erase=x=>{x=unwrap(x);if(ts.isPropertyAccessExpression(x)||ts.isElementAccessExpression(x))erase(x.expression);else if(ts.isIdentifier(x)){const s=sym(x);if(s)invalid.add(s);}else ts.forEachChild(x,erase);};erase(target);}
 }
 // Exact recognized module replacement is only a source-level uncertainty.
 // Direct eval and with suppress lexical authority for that file.
 for(const u of units.values()){
  if(u.row.status!=='parsed')continue;
  let replacement=false,dynamic=false;
  for(const n of u.lex){
   if(ts.isWithStatement(n))dynamic=true;
   if(ts.isCallExpression(n)){
    const base=unwrap(n.expression),m=member(base);
    if(id(base)==='eval'&&!sym(base)?.declarations?.length)dynamic=true;
    if(m&&['jest','vi'].includes(id(m.base))&&!sym(m.base)?.declarations?.length&&m.name==='mock'&&['express','express-session','express-jwt','@nestjs/common'].includes(str(n.arguments[0]))){replacement=true;emit(u,n,'framework:test-replacement');}
   }
  }
  if(dynamic||replacement){u.uncertain=true;u.row.status='partial';reasons.add(dynamic?'dynamic-scope':'test-replacement');}
 }
 for(const u of units.values()){
  if(u.row.status!=='parsed'||u.uncertain)continue;
  for(const st of u.sf.statements)if(ts.isVariableStatement(st)&&(st.declarationList.flags&ts.NodeFlags.Const))for(const d of st.declarationList.declarations){
   if(!ts.isIdentifier(d.name)||!d.initializer)continue;
   const s=sym(d.name),v=unwrap(d.initializer);if(!s||s.declarations?.length!==1||invalid.has(s)||!ts.isCallExpression(v)||v.questionDotToken||v.arguments.some(ts.isSpreadElement))continue;
   const imp=imported(v.expression),m=member(v.expression),owner=m&&imported(m.base);
   const kind=selected(imp,'express','default')?'app':exact(v.expression,'express','Router')||selected(owner,'express','default')&&m.name==='Router'?'router':undefined;
   if(kind){apps.set(s,kind);emit(u,v,'express:'+kind+'-declaration');}
  }
 }
 const receiver=n=>{const s=sym(unwrap(n));return s&&!invalid.has(s)?apps.get(s):undefined;};
 const providerNames=new Set(['createHash','createHmac','createSign','createVerify','generateKeyPair','generateKeyPairSync','createCipheriv','createDecipheriv']);
 const provider=n=>[...providerNames].some(name=>exact(n,'node:crypto',name)||exact(n,'crypto',name));
 for(const u of units.values()){
  if(u.row.status!=='parsed'||u.uncertain)continue;
  const {sf}=u;let order=0;
  for(const st of sf.statements)if(ts.isExpressionStatement(st)&&ts.isCallExpression(unwrap(st.expression))){
   const n=unwrap(st.expression),m=member(n.expression),kind=m&&receiver(m.base);if(!kind||n.questionDotToken||n.arguments.some(ts.isSpreadElement))continue;
   if(m.name==='set'&&n.arguments.length===2&&str(n.arguments[0])!==null)emit(u,n,'express:app-config-declaration',{container:kind,valueState:str(n.arguments[1])!==null||bool(n.arguments[1])!==null||ts.isNumericLiteral(n.arguments[1])?'literal':'unknown'});
   if(m.name==='use'){
    order++;const target=n.arguments.at(-1),targetKind=receiver(target);emit(u,n,'express:mount-declaration',{container:kind,order,target:targetKind??'unknown'});
    if(target&&fn(target)&&target.parameters.length===4)emit(u,target,'express:error-handler-declaration');
    const session=importedCall(target,'express-session','default');if(session){const object=props(session.arguments[0]),cookie=object&&props(object.get('cookie'));emit(u,session,'express:session-cookie-declaration',{settings:cookie?'literal-object':'unknown',secure:bool(cookie?.get('secure')),httpOnly:bool(cookie?.get('httpOnly'))});}
    const jwt=importedCall(target,'express-jwt','expressjwt');if(jwt){const object=props(jwt.arguments[0]),alg=object&&unwrap(object.get('algorithms'));emit(u,jwt,'express:jwt-middleware-declaration',{algorithmState:alg&&ts.isArrayLiteralExpression(alg)&&alg.elements.length&&alg.elements.every(e=>str(e)!==null)?'literal-list':'unknown'});}
   }
   if(routeMethods.has(m.name)){
    emit(u,n,'express:route-declaration',{container:kind,method:m.name});
    // Direct callback body call sites only, never infer middleware execution order.
    for(const arg of n.arguments){if(!fn(arg)||!arg.body)continue;const visit=x=>{if(x!==arg.body&&fn(x))return;if(ts.isCallExpression(x)&&provider(x.expression)&&!x.questionDotToken)emit(u,x,'express:route-provider-reference',{provider:'node:crypto'});ts.forEachChild(x,visit);};visit(arg.body);}
   }
  }
  const hasApp=[...u.lex].some(n=>ts.isIdentifier(n)&&receiver(n));
  if(hasApp)for(const n of u.lex)if(ts.isNewExpression(n)&&['https','node:https'].some(p=>exact(n.expression,p,'Agent'))){const o=props(n.arguments?.[0]);emit(u,n,'express:tls-agent-declaration',{trustChain:bool(o?.get('rejectUnauthorized'))});}
  // Next conventions: recognize declaration syntax, never infer build or
  // deployment. Strict first directive prologue; conflict is partial.
  const directives=new Set();for(const st of sf.statements){if(!ts.isExpressionStatement(st)||str(st.expression)===null)break;directives.add(str(st.expression));}
  const server=directives.has('use server'),client=directives.has('use client');
  const route=/^(?:src\/)?app\/(?:[^/]+\/)*route\.[jt]s$/.test(sf.fileName),api=/^(?:src\/)?pages\/api\/.+\.[jt]s$/.test(sf.fileName);
  const functionDeclaration=(node,name,f,isDefault=false)=>{
    if(route&&!isDefault&&['GET','POST','PUT','PATCH','DELETE','HEAD','OPTIONS'].includes(name))emit(u,node,'next:route-handler-declaration',{method:name});
    if(api&&isDefault)emit(u,node,'next:api-route-declaration');
    const first=f.body&&ts.isBlock(f.body)&&f.body.statements[0];
    if(!client&&mod(f,ts.SyntaxKind.AsyncKeyword)&&(server||first&&ts.isExpressionStatement(first)&&str(first.expression)==='use server'))emit(u,node,'next:server-action-declaration');
  };
  if(server&&client){reasons.add('conflicting-next-directives');u.row.status='partial';}
  else{
   if(server||client)emit(u,sf.statements.find(st=>ts.isExpressionStatement(st)&&str(st.expression)===(server?'use server':'use client')),server?'next:server-module':'next:client-module');
   for(const st of sf.statements){
    if(ts.isImportDeclaration(st)&&!st.importClause&&str(st.moduleSpecifier)==='server-only')emit(u,st,'next:server-only-declaration');
    if(ts.isFunctionDeclaration(st)&&st.name&&st.body&&exported(st)){
     const name=st.name.text;functionDeclaration(st,name,st,mod(st,ts.SyntaxKind.DefaultKeyword));
     if(/^(?:src\/)?middleware\.[jt]s$/.test(sf.fileName)&&name==='middleware')for(const item of st.body.statements)if(ts.isReturnStatement(item)&&item.expression&&ts.isCallExpression(item.expression)){
      const m=member(item.expression.expression);if(m&&m.name==='redirect'&&exact(m.base,'next/server','NextResponse'))emit(u,item.expression,'next:middleware-redirect-declaration');
     }
    }
    if(ts.isVariableStatement(st)&&exported(st)&&(st.declarationList.flags&ts.NodeFlags.Const))for(const d of st.declarationList.declarations){
     if(id(d.name)==='runtime'&&str(d.initializer)==='edge'&&/^(?:src\/)?app\/(?:[^/]+\/)*(?:route|page|layout)\.[jt]sx?$/.test(sf.fileName))emit(u,d,'next:edge-runtime-declaration');
     const f=unwrap(d.initializer);if(id(d.name)&&fn(f))functionDeclaration(d,id(d.name),f);
    }
    if(ts.isExportAssignment(st)&&!st.isExportEquals&&fn(unwrap(st.expression)))functionDeclaration(st,'default',unwrap(st.expression),true);
    if(/^next\.config\.[jt]s$/.test(sf.fileName)&&ts.isExportAssignment(st)&&!st.isExportEquals){const o=props(st.expression),env=o&&props(o.get('env'));if(env){let literal=0,dynamic=0;for(const v of env.values()){if(str(v)!==null||bool(v)!==null||ts.isNumericLiteral(v))literal++;else dynamic++;}if(literal)emit(u,st,'next:build-constant-declaration',{count:literal});if(dynamic)emit(u,st,'next:dynamic-setting-declaration',{count:dynamic});}else if(o?.has('env'))emit(u,st,'next:dynamic-setting-declaration',{count:null});}
   }
  }
  // Nest declarations require exact @nestjs imports and direct closed
  // object metadata. No DI graph execution, token values or raw names.
  const decorators=n=>ts.canHaveDecorators(n)?ts.getDecorators(n)||[]:[];
  for(const st of sf.statements)if(ts.isClassDeclaration(st)){
   for(const dec of decorators(st)){
    const call=importedCall(dec.expression,'@nestjs/common','Module');
    if(call){const o=props(call.arguments[0]);if(!o){emit(u,call,'nest:module-metadata-unknown');continue;}const imports=unwrap(o.get('imports'));if(imports&&ts.isArrayLiteralExpression(imports)&&!imports.elements.some(ts.isSpreadElement))emit(u,call,'nest:module-imports-declaration',{count:imports.elements.length});
     const providers=unwrap(o.get('providers'));if(providers&&ts.isArrayLiteralExpression(providers))for(const p of providers.elements){
      const fields=props(p);if(!fields){if(!ts.isIdentifier(p))emit(u,p,'nest:provider-unknown');continue;}
      const token=fields.get('provide'),factory=unwrap(fields.get('useFactory')),value=fields.get('useValue'),klass=fields.get('useClass'),existing=fields.get('useExisting');
      if(!token||!(str(token)!==null||ts.isIdentifier(token))||[factory,value,klass,existing].filter(x=>x!==undefined).length!==1){emit(u,p,'nest:provider-unknown');continue;}
      emit(u,p,'nest:custom-provider-declaration',{strategy:factory?'factory':value?'value':klass?'class':'existing'});
      if(factory&&fn(factory))emit(u,factory,mod(factory,ts.SyntaxKind.AsyncKeyword)?'nest:async-factory-declaration':'nest:factory-declaration');
      else if(factory)emit(u,factory,'nest:provider-unknown');
     }
    }
    if(importedCall(dec.expression,'@nestjs/common','Global')&&decorators(st).some(d=>importedCall(d.expression,'@nestjs/common','Module')))emit(u,dec,'nest:global-module-declaration');
    const injectable=importedCall(dec.expression,'@nestjs/common','Injectable');if(injectable){const o=props(injectable.arguments[0]),scope=o&&member(o.get('scope'));if(scope&&scope.name==='REQUEST'&&exact(scope.base,'@nestjs/common','Scope'))emit(u,injectable,'nest:request-scope-declaration');}
   }
   for(const m of st.members){for(const p of ts.isConstructorDeclaration(m)?m.parameters:[m])for(const dec of decorators(p)){
    const injected=importedCall(dec.expression,'@nestjs/common','Inject');if(injected)emit(u,dec,'nest:injection-token-declaration',{tokenState:str(injected.arguments[0])!==null||id(injected.arguments[0])!==null?'static-reference':'unknown'});
   }}
  }
  for(const n of u.lex)if(ts.isCallExpression(n)){
   const override=member(n.expression),factory=override&&unwrap(override.base);
   if(override?.name==='overrideProvider'&&factory&&ts.isCallExpression(factory)){
    const create=member(factory.expression);if(create?.name==='createTestingModule'&&exact(create.base,'@nestjs/testing','Test'))emit(u,n,'nest:test-override-declaration');
   }
  }
 }
 return publicStatus(reasons.size?'partial':'complete',reasons,files,facts);
}

/** Opt-in, bounded, non-executing framework declaration inventory.
 * Parsed source describes declarations, not loaded packages, live routing,
 * injection activation, crypto execution or deployed protection.
 */
import ts from 'typescript';
import {createHash} from 'node:crypto';
const LIMITS=Object.freeze({files:64,fileBytes:262144,totalBytes:2097152,nodes:50000,facts:4096,path:256,objectFields:32});
const safePath=p=>typeof p==='string'&&p.length>0&&p.length<=LIMITS.path&&p.split('/').every(x=>(/^[a-zA-Z0-9_.@+-]+$/.test(x)||/^\[(?:\.\.\.)?[A-Za-z0-9_-]+\]$/.test(x)||/^\[\[\.\.\.[A-Za-z0-9_-]+\]\]$/.test(x))&&!['.','..','node_modules','.git','holdout','evaluation','frozen-evaluation'].includes(x.toLowerCase()))&&/\.(?:[cm]?[jt]s|[jt]sx)$/.test(p)&&!/\.d\.[cm]?ts$/.test(p);
const own=(x,keys)=>x&&typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
const mod=(n,k)=>n.modifiers?.some(m=>m.kind===k)??false;
const exported=n=>mod(n,ts.SyntaxKind.ExportKeyword);
const str=n=>n&&ts.isStringLiteralLike(n)?n.text:null;
const id=n=>n&&ts.isIdentifier(n)?n.text:null;
const bool=n=>n?.kind===ts.SyntaxKind.TrueKeyword?true:n?.kind===ts.SyntaxKind.FalseKeyword?false:null;
const unwrap=n=>{for(let d=0;n&&d<12;d++){if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isTypeAssertionExpression(n)||ts.isSatisfiesExpression(n)||ts.isNonNullExpression(n))n=n.expression;else break;}return n;};
const fn=n=>n&&(ts.isFunctionExpression(n)||ts.isArrowFunction(n)||ts.isFunctionDeclaration(n));
const props=n=>{n=unwrap(n);if(!n||!ts.isObjectLiteralExpression(n)||n.properties.length>LIMITS.objectFields)return;const fields=new Map();for(const p of n.properties){if(!ts.isPropertyAssignment(p)||!ts.isIdentifier(p.name)&&!ts.isStringLiteral(p.name)||['__proto__','prototype','constructor'].includes(p.name.text)||fields.has(p.name.text))return;fields.set(p.name.text,p.initializer);}return fields;};
const publicStatus=(status,reasons,files=[],facts=[],version=1)=>({version,status,parserVersion:ts.version,reasonCodes:[...reasons].sort(),files,facts,deploymentEvidence:'not-collected',readiness:null,score:null});
export function analyzeJavaScriptFrameworks(request){
 const reasons=new Set(),files=[],facts=[],units=new Map(),folded=new Set();let bytes=0,nodes=0;
 const version=request?.version===2?2:1;
 const reject=reason=>publicStatus('rejected',[reason],[],[],version);
 if(!own(request,['version','files'])||![1,2].includes(request.version)||!Array.isArray(request.files)||request.files.length<1||request.files.length>LIMITS.files)return reject('invalid-envelope');
 for(let i=0;i<request.files.length;i++){
  const file=request.files[i];
  if(!own(file,['path','source'])||!safePath(file.path)||typeof file.source!=='string'||file.source.includes('\0')||Buffer.from(file.source,'utf8').toString('utf8')!==file.source||folded.has(file.path.toLowerCase()))return reject('invalid-source');
  const size=Buffer.byteLength(file.source);bytes+=size;if(size>LIMITS.fileBytes||bytes>LIMITS.totalBytes)return reject('source-budget');folded.add(file.path.toLowerCase());
  let sf;try{sf=ts.createSourceFile(file.path,file.source,ts.ScriptTarget.Latest,true);}catch{return reject('safe-parser-error');}sf.externalModuleIndicator ||= true;
  const lex=[],todo=[[sf,0]];while(todo.length){const [n,depth]=todo.pop();if(++nodes>LIMITS.nodes||depth>128)return reject('node-budget');lex.push(n);const children=[];ts.forEachChild(n,x=>{children.push(x);});for(let j=children.length-1;j>=0;j--)todo.push([children[j],depth+1]);}
  const row={ordinal:i+1,sha256:createHash('sha256').update(file.source).digest('hex'),status:sf.parseDiagnostics.length?'partial':'parsed'};
  if(sf.parseDiagnostics.length)reasons.add('syntax-diagnostics');files.push(row);units.set(file.path,{sf,row,lex});
 }
 // Compiler sees only supplied text; no project plugins, resolver or target execution.
 const host={getSourceFile:n=>units.get(n)?.sf,getDefaultLibFileName:()=>'',getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>units.has(n),readFile:n=>units.get(n)?.sf.text,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',writeFile(){throw Error('emit-forbidden');},resolveModuleNames:names=>names.map(()=>undefined)};
 let checker;try{const program=ts.createProgram([...units.keys()],{noLib:true,noEmit:true,noResolve:true,types:[],allowJs:true,target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext,experimentalDecorators:true},host);for(const u of units.values())if(program.getSyntacticDiagnostics(u.sf).length){u.row.status='partial';reasons.add('syntax-diagnostics');}checker=program.getTypeChecker();}catch{return publicStatus('partial',['checker-unavailable'],files,[],version);}
 const sym=n=>n&&ts.isIdentifier(n)&&ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):n&&checker.getSymbolAtLocation(n),mods=new Map(),invalid=new Set();
 const references=new Map();for(const u of units.values())for(const n of u.lex)if(ts.isIdentifier(n)){const s=sym(n);if(s){let a=references.get(s);if(!a)references.set(s,a=[]);if(a.length<=256)a.push(n);}}
 const outer=n=>{for(let d=0;d<12&&n?.parent&&(ts.isParenthesizedExpression(n.parent)||ts.isAsExpression(n.parent)||ts.isTypeAssertionExpression(n.parent)||ts.isNonNullExpression(n.parent)||ts.isSatisfiesExpression(n.parent))&&n.parent.expression===n;d++)n=n.parent;return n;};
 const declaredConst=d=>d&&ts.isVariableDeclaration(d)&&ts.isIdentifier(d.name)&&d.initializer&&ts.isVariableDeclarationList(d.parent)&&(d.parent.flags&ts.NodeFlags.Const)!==0;
 const topConst=d=>declaredConst(d)&&ts.isVariableStatement(d.parent.parent)&&ts.isSourceFile(d.parent.parent.parent);
 const rawMember=n=>{n=unwrap(n);if(!n||ts.isOptionalChain(n))return;return ts.isPropertyAccessExpression(n)?{base:unwrap(n.expression),name:n.name.text}:ts.isElementAccessExpression(n)&&ts.isStringLiteral(n.argumentExpression)?{base:unwrap(n.expression),name:n.argumentExpression.text}:undefined;};
 const imported=n=>{n=unwrap(n);const s=sym(n),d=s?.declarations?.[0];return s&&!invalid.has(s)&&(!d||!ts.isVariableDeclaration(d)||d.end<n.getStart())?mods.get(s):undefined;};
 const member=rawMember;
 const exact=(n,pkg,name)=>{const direct=imported(n);if(direct?.pkg===pkg&&direct.name===name)return true;const m=member(n);const owner=m&&imported(m.base);return owner?.pkg===pkg&&(owner.name==='*'||owner.name==='default'&&['crypto','node:crypto','https','node:https'].includes(pkg))&&m.name===name;};
 const importedCall=(n,pkg,name)=>{n=unwrap(n);return n&&ts.isCallExpression(n)&&!n.questionDotToken&&!n.arguments.some(ts.isSpreadElement)&&exact(n.expression,pkg,name)?n:undefined;};
 const apps=new Map(),routeMethods=new Set(['get','post','put','delete','patch','all','head','options']);
 const providerNames=new Set(['hash','createHash','createHmac','createSign','createVerify','sign','verify','generateKey','generateKeySync','generateKeyPair','generateKeyPairSync','createCipheriv','createDecipheriv','createPublicKey','createPrivateKey','createSecretKey','randomBytes','randomFill','randomFillSync','randomInt','randomUUID','pbkdf2','pbkdf2Sync','scrypt','scryptSync','hkdf','hkdfSync','timingSafeEqual','encapsulate','decapsulate']);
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
  else if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer))target=n.initializer;
  if(target){const erase=x=>{x=unwrap(x);if(ts.isPropertyAccessExpression(x)||ts.isElementAccessExpression(x))erase(x.expression);else if(ts.isIdentifier(x)){const s=sym(x);if(s)invalid.add(s);}else ts.forEachChild(x,erase);};erase(target);}
 }
 // Imported objects and callable aliases must not escape into an unknown
 // holder before a claimed member call. An ordinary direct member call,
 // constructor, or const function snapshot is closed; arbitrary passing,
 // reflective writes, nested property mutation and constructor alias races
 // are not proved. Scope-specific invalidation preserves unrelated imports.
 const importAliases=new Map(),bindingDepth=8;
 const closeImport=(symbol,depth=0,chain=new Set())=>{
  if(!symbol||invalid.has(symbol)||depth>bindingDepth||chain.has(symbol))return false;
  const d=symbol.declarations?.length===1?symbol.declarations[0]:null,refs=references.get(symbol)??[];
  if(!d||refs.length>256)return false;
  const imp=mods.get(symbol)??importAliases.get(symbol);if(!imp)return false;
  const next=new Set(chain);next.add(symbol);
  const acceptsImportUse=(expr,methodHint)=>{
   expr=outer(expr);const p=expr?.parent;
   if(p&&(ts.isCallExpression(p)||ts.isNewExpression(p))&&p.expression===expr&&!ts.isOptionalChain(p)&&!p.arguments?.some(ts.isSpreadElement))return true;
   if(p&&topConst(p)&&p.initializer===expr&&!exported(p.parent.parent)){
    const linked=sym(p.name);if(!linked||linked.declarations?.length!==1)return false;
    importAliases.set(linked,{...imp,name:methodHint});return closeImport(linked,depth+1,next);
   }
   return false;
  };
  for(const r of refs){if(r===d.name)continue;const expr=outer(r),p=expr?.parent,m=member(p);
   if(acceptsImportUse(expr,imp.name))continue;
   if(m&&m.base===unwrap(expr)&&!['__proto__','prototype','constructor'].includes(m.name)){
    if(['crypto','node:crypto'].includes(imp.pkg)&&(imp.name==='*'||imp.name==='default')&&!providerNames.has(m.name))return false;
    const q=outer(p),parent=q.parent;
    if(parent&&(ts.isCallExpression(parent)||ts.isNewExpression(parent))&&parent.expression===q&&!ts.isOptionalChain(parent)&&!parent.arguments?.some(ts.isSpreadElement))continue;
    if((imp.name==='*'||imp.name==='default'&&['express','crypto','node:crypto','https','node:https'].includes(imp.pkg))&&acceptsImportuse(p,m.name))continue;
    // Closed enum and builder member references used by pre-existing Nest
    // and Next roles are not callable providers themselves. No authority is
    // inferred from these names; still reject assignment targets.
    if(imp.pkg==='@nestjs/common'&&imp.name==='Scope'&&m.name==='REQUEST'&&ts.isPropertyAssignment(p.parent)&&p.parent.initializer===p)continue;
   }
   return false;
  }
  return true;
 };
 for(const [symbol,imp]of mods){
  if(!closeImport(symbol))invalid.add(symbol);
 }
 // Aliases are only installed after complete provenance validation of their
 // root. If any root escaped, conservatively withdraw its descendants too.
 for(const [symbol,alias]of importAliases){const d=symbol.declarations?.[0],v=unwrap(d?.initializer),m=member(v),source=sym(m?m.base:v);if(!source||invalid.has(source)||!closeImport(symbol))invalid.add(symbol);else mods.set(symbol,alias);}
 // Exact recognized module replacement is only a source-level uncertainty.
 // Direct eval and with suppress lexical authority for that file.
 for(const u of units.values()){
  if(u.row.status!=='parsed')continue;
  let replacement=false,dynamic=false;
  const globalId=(n,key)=>n&&ts.isIdentifier(n)&&n.text===key&&!sym(n)?.declarations?.length;
  const mockGlobals=['jest','vi'],mockMembers=['mock','doMock','unstable_mockModule'];
  const dynamicMember=n=>{if(!n)return null;if(ts.isPropertyAccessExpression(n))return {base:unwrap(n.expression),name:n.name.text};if(ts.isElementAccessExpression(n)&&ts.isStringLiteral(n.argumentExpression))return {base:unwrap(n.expression),name:n.argumentExpression.text};return null;};
  for(const n of u.lex){
   if(ts.isWithStatement(n))dynamic=true;
   const m0=dynamicMember(n);if(m0&&globalId(m0.base,'globalThis')&&m0.name==='eval')dynamic=true;
   if(m0&&mockGlobals.some(g=>globalId(m0.base,g))&&mockMembers.includes(m0.name)){const x=outer(n),p=x.parent;if(!p||!ts.isCallExpression(p)||p.expression!==x||ts.isOptionalChain(p))dynamic=true;}
   if(ts.isIdentifier(n)&&mockGlobals.some(g=>globalId(n,g))){const p=outer(n).parent,m=dynamicMember(p);if(!(m&&m.base===n)&&!(p&&ts.isPropertyAccessExpression(p)&&p.name===n))dynamic=true;}
   if(ts.isIdentifier(n)&&n.text==='eval'&&!sym(n)?.declarations?.length&&(!ts.isPropertyAccessExpression(n.parent)||n.parent.expression===n||ts.isIdentifier(n.parent.expression)&&n.parent.expression.text==='globalThis'&&!sym(n.parent.expression)?.declarations?.length))dynamic=true;
   if(ts.isCallExpression(n)){
    const base=unwrap(n.expression),m=member(base);
    if(id(base)==='eval'&&!sym(base)?.declarations?.length)dynamic=true;
    if(m&&['jest','vi'].includes(id(m.base))&&!sym(m.base)?.declarations?.length&&['mock','doMock','unstable_mockModule'].includes(m.name)&&['express','express-session','express-jwt','jsonwebtoken','node:crypto','crypto','node:https','https','next/server','@nestjs/common','@nestjs/testing',null].includes(str(n.arguments[0]))){replacement=true;emit(u,n,'framework:test-replacement');}
   }
  }
  if(dynamic||replacement){u.uncertain=true;u.row.status='partial';reasons.add(dynamic?'dynamic-scope':'test-replacement');}
 }
 for(const u of units.values()){
  if(u.row.status!=='parsed'||u.uncertain)continue;
  for(const st of u.sf.statements)if(ts.isVariableStatement(st)&&(st.declarationList.flags&ts.NodeFlags.Const))for(const d of st.declarationList.declarations){
   if(!ts.isIdentifier(d.name)||!d.initializer)continue;
   const s=sym(d.name),v=unwrap(d.initializer);if(!s||s.declarations?.length!==1||invalid.has(s))continue;
   if(ts.isIdentifier(v)){const other=apps.get(sym(v));if(other&&other.declaration.getSourceFile()===u.sf&&other.declaration.end<v.getStart(u.sf))apps.set(s,{kind:other.kind,declaration:d,root:other.root});continue;}
   if(!ts.isCallExpression(v)||ts.isOptionalChain(v)||v.arguments.some(ts.isSpreadElement))continue;
   const imp=imported(v.expression),m=member(v.expression),owner=m&&imported(m.base);
   const kind=selected(imp,'express','default')?'app':exact(v.expression,'express','Router')||selected(owner,'express','default')&&m.name==='Router'?'router':undefined;
   if(kind){apps.set(s,{kind,declaration:d,root:s});emit(u,v,'express:'+kind+'-declaration');}
  }
 }
 // One mutable application/router object can have several const bindings.
 // Close the alias class before declaring route ownership. Only direct
 // registration calls, admitted mount targets and exact HTTPS listeners may
 // use it. Arbitrary obj escapes or writes withdraw that root, not every app.
 const badRoots=new Set();
 for(const [symbol,app]of apps){
  const refs=references.get(symbol)??[];
  if(refs.length>256||invalid.has(symbol)||exported(app.declaration.parent.parent)){badRoots.add(app.root);continue;}
  for(const r of refs){if(r===app.declaration.name)continue;const x=outer(r),p=x.parent,m=member(p);
   if(p&&topConst(p)&&p.initializer===x&&apps.get(sym(p.name))?.root===app.root)continue;
   if(m&&m.base===unwrap(x)&&['set','use','listen','enable','disable','enabled','disabled','engine','param','route',...routeMethods].includes(m.name)&&ts.isCallExpression(p.parent)&&p.parent.expression===p&&!ts.isOptionalChain(p.parent)&&!p.parent.arguments.some(ts.isSpreadElement))continue;
   if(ts.isCallExpression(p)&&!ts.isOptionalChain(p)&&!p.arguments.some(ts.isSpreadElement)){
    const method=member(p.expression),dest=method&&apps.get(sym(method.base));
    if(method?.name==='use'&&dest&&p.arguments.at(-1)===x)continue;
    if(p.arguments.length===2&&p.arguments[1]===x&&['https','node:https'].some(pkg=>exact(p.expression,pkg,'createServer')))continue;
   }
   badRoots.add(app.root);break;
  }
 }
 for(const [symbol,app]of apps)if(badRoots.has(app.root))invalid.add(symbol);
 // Separate each app/router declaration, and never resolve a later lexical
 // declaration at an earlier call site (including a pre-initialization use).
 const receiverBinding=n=>{const v=unwrap(n),s=sym(v),app=s&&!invalid.has(s)?apps.get(s):undefined;
  return app&&app.declaration.getSourceFile()===v.getSourceFile()&&app.declaration.end<=v.getStart()?{symbol:app.root,kind:app.kind}:undefined;};
 const receiver=n=>receiverBinding(n)?.kind;
 const provider=n=>[...providerNames].some(name=>exact(n,'node:crypto',name)||exact(n,'crypto',name));
 for(const u of units.values()){
  if(u.row.status!=='parsed'||u.uncertain)continue;
  const {sf}=u;const order=new Map();
  for(const st of sf.statements)if(ts.isExpressionStatement(st)&&ts.isCallExpression(unwrap(st.expression))){
   const n=unwrap(st.expression),m=member(n.expression),binding=m&&receiverBinding(m.base),kind=binding?.kind;if(!kind||n.questionDotToken||n.arguments.some(ts.isSpreadElement))continue;
   if(m.name==='set'&&n.arguments.length===2&&str(n.arguments[0])!==null)emit(u,n,'express:app-config-declaration',{container:kind,valueState:str(n.arguments[1])!==null||bool(n.arguments[1])!==null||ts.isNumericLiteral(n.arguments[1])?'literal':'unknown'});
   if(m.name==='use'){
    const sequence=(order.get(binding.symbol)||0)+1;order.set(binding.symbol,sequence);const target=n.arguments.at(-1),targetKind=receiver(target);emit(u,n,'express:mount-declaration',{container:kind,order:sequence,target:targetKind??'unknown'});
    if(target&&fn(target)&&target.parameters.length===4)emit(u,target,'express:error-handler-declaration');
    const session=importedCall(target,'express-session','default');if(session){const object=props(session.arguments[0]),cookie=object&&props(object.get('cookie'));emit(u,session,'express:session-cookie-declaration',{settings:cookie?'literal-object':'unknown',secure:bool(cookie?.get('secure')),httpOnly:bool(cookie?.get('httpOnly'))});}
    const jwt=importedCall(target,'express-jwt','expressjwt');if(jwt){const object=props(jwt.arguments[0]),alg=object&&unwrap(object.get('algorithms'));emit(u,jwt,'express:jwt-middleware-declaration',{algorithmState:alg&&ts.isArrayLiteralExpression(alg)&&alg.elements.length&&alg.elements.every(e=>str(e)!==null)?'literal-list':'unknown'});}
   }
   if(routeMethods.has(m.name)&&n.arguments.length>=2){
    emit(u,n,'express:route-declaration',{container:kind,method:m.name});
    // Direct callback body call sites only, never infer middleware execution order.
    for(const arg of n.arguments.slice(1)){if(!fn(arg)||!arg.body)continue;const todo=[arg.body];while(todo.length){const x=todo.pop();if(x!==arg.body&&(ts.isFunctionLike(x)||ts.isClassLike(x)))continue;
      if(ts.isCallExpression(x)&&provider(x.expression)&&!ts.isOptionalChain(x)&&!x.arguments.some(ts.isSpreadElement))emit(u,x,'express:route-provider-reference',{provider:'node:crypto'});
      if(ts.isIfStatement(x)&&bool(unwrap(x.expression))!==null){todo.push(x.expression);const branch=bool(unwrap(x.expression))?x.thenStatement:x.elseStatement;if(branch)todo.push(branch);continue;}
      if(ts.isConditionalExpression(x)&&bool(unwrap(x.condition))!==null){todo.push(x.condition,bool(unwrap(x.condition))?x.whenTrue:x.whenFalse);continue;}
      if(ts.isWhileStatement(x)&&bool(unwrap(x.expression))===false){todo.push(x.expression);continue;}
      if(ts.isForStatement(x)&&bool(unwrap(x.condition))===false){if(x.condition)todo.push(x.condition);if(x.initializer)todo.push(x.initializer);continue;}
      if(ts.isBinaryExpression(x)){const b=bool(unwrap(x.left)),op=x.operatorToken.kind;if(op===ts.SyntaxKind.AmpersandAmpersandToken&&b===false||op===ts.SyntaxKind.BarBarToken&&b===true){todo.push(x.left);continue;}}
      const children=[];ts.forEachChild(x,c=>{children.push(c);});for(let j=children.length-1;j>=0;j--)todo.push(children[j]);}}

   }
  }
  const hasApp=[...apps.entries()].some(([s,app])=>!invalid.has(s)&&app.declaration.getSourceFile()===sf);
  if(hasApp)for(const n of u.lex)if(ts.isNewExpression(n)&&['https','node:https'].some(p=>exact(n.expression,p,'Agent'))){const o=props(n.arguments?.[0]);emit(u,n,'express:tls-agent-declaration',{trustChain:bool(o?.get('rejectUnauthorized'))});}
  // v2: direct HTTPS server constructor with an explicit admitted app.
  // requestCert and rejectUnauthorized concern client certificate policy,
  // not proof of client authentication or negotiated TLS.
  if(version===2&&hasApp)for(const n of u.lex)if(ts.isCallExpression(n)&&
    !n.questionDotToken&&!n.arguments.some(ts.isSpreadElement)&&n.arguments.length===2&&receiver(n.arguments[1])&&
    ['https','node:https'].some(p=>exact(n.expression,p,'createServer'))){
    const fields=props(n.arguments[0]);
    emit(u,n,'express:tls-server-declaration',{clientCertificateRequested:bool(fields?.get('requestCert')),
      clientTrustChain:bool(fields?.get('requestCert'))===true?bool(fields?.get('rejectUnauthorized')):null});
  }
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
    if(version===2&&/^(?:src\/)?middleware\.[jt]s$/.test(sf.fileName)&&ts.isVariableStatement(st)&&exported(st)&&
       (st.declarationList.flags&ts.NodeFlags.Const))for(const d of st.declarationList.declarations){
      if(id(d.name)==='middleware'&&sym(d.name)?.declarations?.length===1&&!invalid.has(sym(d.name))&&
         d.initializer&&ts.isArrowFunction(d.initializer)){
        const fn=d.initializer,call=fn.body;
        if(ts.isCallExpression(call)&&!ts.isOptionalChain(call)&&!call.arguments.some(ts.isSpreadElement)){
          const m=member(call.expression);
          if(m?.name==='redirect'&&exact(m.base,'next/server','NextResponse'))
            emit(u,call,'next:middleware-redirect-declaration');
        }
      }
      if(id(d.name)!=='config'||sym(d.name)?.declarations?.length!==1||invalid.has(sym(d.name)))continue;
      const fields=props(d.initializer),matcher=fields&&unwrap(fields.get('matcher'));
      if(fields&&!fields.has('matcher'))continue;
      const literal=matcher&&ts.isArrayLiteralExpression(matcher)&&matcher.elements.length>0&&
        matcher.elements.length<=LIMITS.objectFields&&matcher.elements.every(e=>str(e)!==null);
      const single=str(matcher)!==null;
      emit(u,d,'next:middleware-matcher-declaration',{matcherState:single?'literal-string':literal?'literal-list':'unknown'});
    }
    if(ts.isVariableStatement(st)&&exported(st)&&(st.declarationList.flags&ts.NodeFlags.Const))for(const d of st.declarationList.declarations){
     if(id(d.name)==='runtime'&&sym(d.name)?.declarations?.length===1&&!invalid.has(sym(d.name))&&str(d.initializer)==='edge'&&/^(?:src\/)?app\/(?:[^/]+\/)*(?:route|page|layout)\.[jt]sx?$/.test(sf.fileName))emit(u,d,'next:edge-runtime-declaration');
     const f=unwrap(d.initializer);if(id(d.name)&&fn(f))functionDeclaration(d,id(d.name),f);
    }
    if(ts.isExportAssignment(st)&&!st.isExportEquals&&fn(unwrap(st.expression)))functionDeclaration(st,'default',unwrap(st.expression),true);
    if(/^next\.config\.[jt]s$/.test(sf.fileName)&&ts.isExportAssignment(st)&&!st.isExportEquals){const o=props(st.expression),env=o&&props(o.get('env'));if(env){let literal=0,dynamic=0;for(const v of env.values()){if(str(v)!==null||bool(v)!==null||ts.isNumericLiteral(v))literal++;else dynamic++;}if(literal)emit(u,st,'next:build-constant-declaration',{count:literal});if(dynamic)emit(u,st,'next:dynamic-setting-declaration',{count:dynamic});}else if(o?.has('env'))emit(u,st,'next:dynamic-setting-declaration',{count:null});}
   }
  }
  if(version===2&&client&&!server&&/^(?:src\/)?(?:app|pages|components)\//.test(sf.fileName))for(const n of u.lex){
    const outer=member(n),env=outer&&member(outer.base);
    if(outer&&env?.name==='env'&&id(env.base)==='process'&&!sym(env.base)?.declarations?.length&&
       /^NEXT_PUBLIC_[A-Za-z0-9_]+$/.test(outer.name)){
      // Never capture names, values or host process environment. Ignore
      // writes/deletes: they are not references to an input value.
      const p=n.parent;
      if(ts.isBinaryExpression(p)&&p.left===n&&p.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&p.operatorToken.kind<=ts.SyntaxKind.LastAssignment||
         ts.isDeleteExpression(p)||(ts.isPrefixUnaryExpression(p)||ts.isPostfixUnaryExpression(p))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(p.operator))continue;
      emit(u,n,'next:public-env-reference');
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
 return publicStatus(reasons.size?'partial':'complete',reasons,files,facts,version);
}

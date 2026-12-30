/** Exact, opt-in JOSE source declarations and direct call chains only.
 * No target module import, token processing, endpoint contact or runtime claim. */
import ts from 'typescript';
const JWS=['none','HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','ES256K','EdDSA'];
const JWE=['dir','RSA-OAEP','RSA-OAEP-256','RSA-OAEP-384','RSA-OAEP-512','A128KW','A192KW','A256KW','A128GCMKW','A192GCMKW','A256GCMKW','ECDH-ES','ECDH-ES+A128KW','ECDH-ES+A192KW','ECDH-ES+A256KW','PBES2-HS256+A128KW','PBES2-HS384+A192KW','PBES2-HS512+A256KW'];
const ENC=['A128GCM','A192GCM','A256GCM','A128CBC-HS256','A192CBC-HS384','A256CBC-HS512'];
const APIs=['SignJWT','CompactSign','FlattenedSign','CompactEncrypt','jwtVerify','compactVerify','flattenedVerify','generalVerify','compactDecrypt','importJWK','createRemoteJWKSet','createLocalJWKSet',
 'importSPKI','importPKCS8','importX509','exportSPKI','exportPKCS8','exportJWK','generateKeyPair','generateSecret','decodeJwt','decodeProtectedHeader','calculateJwkThumbprint','calculateJwkThumbprintUri'];
const names=n=>n&&ts.isStringLiteralLike(n)?n.text:null;
const unwrap=n=>{for(let i=0;n&&i<12;i++){if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n)||ts.isTypeAssertionExpression(n))n=n.expression;else break;}return n;};
const member=n=>{n=unwrap(n);if(!n||ts.isOptionalChain(n))return null;if(ts.isPropertyAccessExpression(n))return {base:unwrap(n.expression),name:n.name.text};if(ts.isElementAccessExpression(n)&&ts.isStringLiteral(n.argumentExpression))return {base:unwrap(n.expression),name:n.argumentExpression.text};return null;};
// Literal-only reachability. Do not evaluate target expressions or infer a
// runtime call from lexical control flow. Exact false branches are absent;
// unknown conditions remain conditional source evidence.
const bool=n=>{n=unwrap(n);return n?.kind===ts.SyntaxKind.TrueKeyword?true:n?.kind===ts.SyntaxKind.FalseKeyword?false:null;};
function rhsReachability(n){
 if(!ts.isBinaryExpression(n))return null;
 const op=n.operatorToken.kind,left=unwrap(n.left),known=bool(left);
 if(op===ts.SyntaxKind.AmpersandAmpersandToken)return known===null?'unknown':known?'always':'never';
 if(op===ts.SyntaxKind.BarBarToken)return known===null?'unknown':known?'never':'always';
 if(op===ts.SyntaxKind.QuestionQuestionToken){
  if(left?.kind===ts.SyntaxKind.NullKeyword)return 'always';
  if(known!==null)return 'never';
  return 'unknown';
 }
 return null;
}
function unreachable(node){
 for(let child=node,parent=child.parent;parent&&!ts.isSourceFile(parent);child=parent,parent=parent.parent){
  if(ts.isIfStatement(parent)){
   const literal=bool(parent.expression);
   if(literal===false&&parent.thenStatement===child||literal===true&&parent.elseStatement===child)return true;
  }else if(ts.isConditionalExpression(parent)){
   const literal=bool(parent.condition);
   if(literal===false&&parent.whenTrue===child||literal===true&&parent.whenFalse===child)return true;
  }else if((ts.isWhileStatement(parent)&&bool(parent.expression)===false||ts.isForStatement(parent)&&bool(parent.condition)===false)&&parent.statement===child)return true;
  else if(ts.isBinaryExpression(parent)&&parent.right===child&&rhsReachability(parent)==='never')return true;
 }
 return false;
}
const readObject=n=>{if(n===undefined)return new Map();n=unwrap(n);if(!n||!ts.isObjectLiteralExpression(n)||n.properties.length>32)return null;const o=new Map();for(const p of n.properties){if(!ts.isPropertyAssignment(p)||!ts.isIdentifier(p.name)&&!ts.isStringLiteral(p.name)||['__proto__','prototype','constructor'].includes(p.name.text)||o.has(p.name.text))return null;o.set(p.name.text,p.initializer);}return o;};
const single=(o,k,allowed)=>{if(!o)return {state:'unknown',values:[]};if(!o.has(k))return {state:'omitted',values:[]};const name=names(o.get(k));return allowed.includes(name)?{state:'explicit',values:[name]}:{state:'unknown',values:[]};};
const many=(o,k,allowed)=>{if(!o)return {state:'unknown',values:[]};if(!o.has(k))return {state:'omitted',values:[]};const values=unwrap(o.get(k));if(!values||!ts.isArrayLiteralExpression(values)||values.elements.length>32)return {state:'unknown',values:[]};const all=values.elements.map(names),known=[...new Set(all.filter(v=>allowed.includes(v)))].sort();return {state:all.every(v=>allowed.includes(v))?'explicit':'unknown',values:known};};
const present=(o,k)=>o?o.has(k)?'present':'omitted':'unknown';
const num=(o,k)=>{const n=o&&unwrap(o.get(k));if(n&&ts.isNumericLiteral(n)){const x=Number(n.text);if(Number.isSafeInteger(x)&&x>=0&&x<=2147483647)return x;}};
const validPath=p=>typeof p==='string'&&p.length>0&&p.length<=1024&&!p.startsWith('/')&&!p.includes('\\')&&!p.includes(':')&&p.split('/').every(s=>s&&s!=='.'&&s!=='..'&&!['holdout','evaluation','frozen-evaluation','.git','node_modules'].includes(s.toLowerCase()))&&/\.(?:[cm]?tsx?|[cm]?jsx?)$/.test(p)&&!/\.d\.[cm]?ts$/.test(p);
const language=p=>/\.[cm]?tsx?$/.test(p)?'typescript':'javascript';
export function analyzeJoseDeclarations(inputs){
 if(!Array.isArray(inputs)||inputs.length>128)return {version:1,status:'rejected',rows:[]};
 let allBytes=0;const seen=new Set(),paths=new Set(),rows=[];
 for(const f of inputs){
  if(!f||!Number.isSafeInteger(f.ordinal)||f.ordinal<1||f.ordinal>128||seen.has(f.ordinal)||!validPath(f.path)||paths.has(f.path.toLowerCase())||typeof f.source!=='string'||f.source.includes('\0')||Buffer.from(f.source,'utf8').toString('utf8')!==f.source||Buffer.byteLength(f.source)>262144||(allBytes+=Buffer.byteLength(f.source))>2097152)return {version:1,status:'rejected',rows:[]};
  seen.add(f.ordinal);paths.add(f.path.toLowerCase());const row={ordinal:f.ordinal,status:'parsed',reason:null,facts:[]};rows.push(row);
  const fail=reason=>{row.status='partial';row.reason=reason;row.facts=[];};
  let sf;try{sf=ts.createSourceFile(f.path,f.source,ts.ScriptTarget.Latest,true);}catch{fail('partial-source');continue;}if(sf.parseDiagnostics.length){fail('partial-source');continue;}
  // Bound hostile shape before compiler binding/semantic traversal.
  const nodes=[],todo=[[sf,0]];while(todo.length){const [n,depth]=todo.pop();if(nodes.length>=50000||depth>128){fail('limit');break;}nodes.push(n);const children=[];ts.forEachChild(n,x=>{children.push(x);});for(let i=children.length-1;i>=0;i--)todo.push([children[i],depth+1]);}
  if(row.status!=='parsed')continue;
  const imports=sf.statements.filter(n=>ts.isImportDeclaration(n)&&names(n.moduleSpecifier)==='jose'&&n.importClause&&!n.importClause.isTypeOnly);
  const host={getSourceFile:n=>n===f.path?sf:undefined,getDefaultLibFileName:()=>'',getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>n===f.path,readFile:n=>n===f.path?f.source:undefined,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',writeFile(){throw Error('emit forbidden');},resolveModuleNames:n=>n.map(()=>undefined)};
  let checker;try{const program=ts.createProgram([f.path],{target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext,allowJs:true,noLib:true,noEmit:true,noResolve:true,types:[]},host);if(program.getSyntacticDiagnostics(sf).length){fail('partial-source');continue;}checker=program.getTypeChecker();}catch{fail('missing-parser');continue;}
  if(!imports.length)continue;
  const syms=new Map(),sym=n=>n&&ts.isIdentifier(n)&&ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):n&&checker.getSymbolAtLocation(n),imported=n=>syms.get(sym(unwrap(n)));
  const transparent=n=>n&&(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n)||ts.isTypeAssertionExpression(n));
  const surrounding=n=>{for(let d=0;d<12&&n?.parent&&transparent(n.parent)&&n.parent.expression===n;d++)n=n.parent;return n;};
  for(const n of imports){const c=n.importClause,b=c.namedBindings;if(b&&ts.isNamespaceImport(b)&&sym(b.name)?.declarations?.length===1)syms.set(sym(b.name),'*');if(b&&ts.isNamedImports(b))for(const x of b.elements)if(!x.isTypeOnly&&APIs.includes(x.propertyName?.text??x.name.text)&&sym(x.name)?.declarations?.length===1)syms.set(sym(x.name),x.propertyName?.text??x.name.text);}
  // Bounded source-only closure. Track all references to admitted import
  // and immutable alias identities; a write, reflective member escape or
  // imported class passed to another object invalidates the affected origin.
  const refs=new Map();for(const n of nodes)if(ts.isIdentifier(n)){const symbol=sym(n);if(symbol){let xs=refs.get(symbol);if(!xs)refs.set(symbol,xs=[]);if(xs.length<=256)xs.push(n);}}
  const unit=n=>{for(let x=n;x&&!ts.isSourceFile(x);x=x.parent)if(ts.isFunctionLike(x))return x;return sf;};
  const constDecl=d=>d&&ts.isVariableDeclaration(d)&&ts.isIdentifier(d.name)&&d.initializer&&ts.isVariableDeclarationList(d.parent)&&(d.parent.flags&ts.NodeFlags.Const)!==0;
  const topConst=d=>constDecl(d)&&ts.isVariableStatement(d.parent.parent)&&d.parent.parent.parent===sf&&!d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword);
  const callUse=n=>{n=surrounding(n);const p=n?.parent;return p&&(ts.isCallExpression(p)||ts.isNewExpression(p))&&p.expression===n&&!ts.isOptionalChain(p)&&!p.arguments?.some(ts.isSpreadElement);};
  const resolveMemo=new Map(),safeMemo=new Map();
  const safeRefs=(symbol,namespace,depth=0,active=new Set())=>{
   if(!symbol||depth>8||active.has(symbol))return false;
   const all=refs.get(symbol)??[],d=symbol.declarations?.[0];if(!d||all.length>256)return false;
   const key=namespace?'namespace':'member';let memo=safeMemo.get(symbol);if(memo?.has(key))return memo.get(key);
   const next=new Set(active);next.add(symbol);
   let safe=true;
   for(const r of all){if(r===d.name||unreachable(r))continue;const expr=surrounding(r),p=expr?.parent;
    if(namespace){const m=member(p);if(!m||m.base!==unwrap(expr)||!APIs.includes(m.name)){safe=false;break;}const q=surrounding(p),parent=q.parent;
     if(callUse(q))continue;
     if(parent&&topConst(parent)&&parent.initializer===q&&safeRefs(sym(parent.name),false,depth+1,next))continue;
    }else{
     if(callUse(expr))continue;
     if(p&&topConst(p)&&p.initializer===expr&&safeRefs(sym(p.name),false,depth+1,next))continue;
    }
    safe=false;break;
   }
   if(!memo)safeMemo.set(symbol,memo=new Map());memo.set(key,safe);return safe;
  };
  // Keep alias chains closed and lexical; no imported function/receiver is
  // evaluated, and unknown facade calls stay unknown.
  const exact=(n,depth=0)=>{if(depth>8)return null;n=unwrap(n);if(!n)return null;const owner=sym(n);const own=imported(n);
   if(own&&own!=='*')return safeRefs(owner,false)?own:null;
   const m=member(n);if(m&&imported(m.base)==='*'&&APIs.includes(m.name))return safeRefs(sym(m.base),true)?m.name:null;
   if(ts.isIdentifier(n)&&owner?.declarations?.length===1){const d=owner.declarations[0];
    if(topConst(d)&&d.end<n.getStart(sf)&&safeRefs(owner,false)){
     if(resolveMemo.has(owner))return resolveMemo.get(owner);
     const v=exact(d.initializer,depth+1);resolveMemo.set(owner,v);return v;
    }
   }return null;
  };
  const globalId=(n,id)=>n&&ts.isIdentifier(n)&&n.text===id&&!sym(n)?.declarations?.length;
  const mockGlobals=['jest','vi'],mockMembers=['mock','doMock','unstable_mockModule'];
  const dynamicMember=n=>{if(!n)return null;if(ts.isPropertyAccessExpression(n))return {base:unwrap(n.expression),name:n.name.text};if(ts.isElementAccessExpression(n)&&ts.isStringLiteral(n.argumentExpression))return {base:unwrap(n.expression),name:n.argumentExpression.text};return null;};
  let unsafe=false;
  for(const n of nodes){
   if(unreachable(n))continue;
   if(ts.isWithStatement(n))unsafe=true;
   const dynamic=dynamicMember(n);
   if(dynamic&&globalId(dynamic.base,'globalThis')&&dynamic.name==='eval')unsafe=true;
   if(dynamic&&mockGlobals.some(g=>globalId(dynamic.base,g))&&mockMembers.includes(dynamic.name)&&!callUse(n))unsafe=true;
   if(ts.isIdentifier(n)&&mockGlobals.some(g=>globalId(n,g))){const p=surrounding(n).parent,m=dynamicMember(p);if(!(m&&m.base===n)&&!(ts.isPropertyAccessExpression(p)&&p.name===n))unsafe=true;}
   if(ts.isIdentifier(n)&&n.text==='eval'&&!sym(n)?.declarations?.length&&(!ts.isPropertyAccessExpression(n.parent)||n.parent.expression===n||ts.isIdentifier(n.parent.expression)&&n.parent.expression.text==='globalThis'&&!sym(n.parent.expression)?.declarations?.length))unsafe=true; // includes indirect eval aliases
   if(ts.isCallExpression(n)){
    const m=member(n.expression);
    if(m&&mockMembers.includes(m.name)&&mockGlobals.some(g=>globalId(m.base,g))&&['jose',null].includes(names(n.arguments[0])))unsafe=true;
   }
  }
  if(unsafe){fail('ambiguous-binding');continue;}
  // Externally controlled/mutated imports withdraw evidence for that origin;
  // other independently explained providers in the file remain analyzable.
  const ambiguous=[...syms].some(([s,api])=>!safeRefs(s,api==='*'));
  const closedObject=(n,use,depth=0)=>{
   n=unwrap(n);if(depth>8)return null;
   if(n&&ts.isIdentifier(n)){const s=sym(n),d=s?.declarations?.length===1?s.declarations[0]:null,rs=refs.get(s)??[];
    // A single direct use of an immutable local object proves the authored
    // initializer without general heap analysis. Anything that could mutate
    // or share the object (including preceding calls) remains unknown.
    if(!constDecl(d)||unit(d)!==unit(use)||d.end>=n.getStart(sf)||rs.length!==2||!rs.includes(d.name)||!rs.includes(n)||d.parent.parent.modifiers?.some(x=>x.kind===ts.SyntaxKind.ExportKeyword))return null;
    return closedObject(d.initializer,d,depth+1);
   }
   return readObject(n);
  };
  const directStatement=call=>{
   if(!call||!ts.isCallExpression(call))return null;let n=surrounding(call);if(n.parent&&ts.isAwaitExpression(n.parent)&&n.parent.expression===n)n=surrounding(n.parent);
   const p=n.parent;
   if(ts.isExpressionStatement(p)||ts.isReturnStatement(p)&&p.expression===n)return p;
   if(ts.isVariableDeclaration(p)&&p.initializer===n&&ts.isVariableStatement(p.parent.parent)&&p.parent.declarations.length===1)return p.parent.parent;
   return null;
  };
  const builder=(target,use,depth=0)=>{
   if(depth>8)return null;target=unwrap(target);if(!target)return null;
   if(ts.isNewExpression(target)&&target.arguments?.length===1&&!target.arguments.some(ts.isSpreadElement)){
    const api=exact(target.expression);return ['SignJWT','CompactSign','FlattenedSign','CompactEncrypt'].includes(api)?{api,headers:0,header:null}:null;
   }
   if(ts.isIdentifier(target)){
    const s=sym(target),d=s?.declarations?.length===1?s.declarations[0]:null,rs=refs.get(s)??[];
    // A sole local snapshot, or precisely one contiguous direct setter
    // followed by a direct terminal call, in the same statement list.
    // Never model a builder that was exported, reassigned or reused.
    if(!constDecl(d)||unit(d)!==unit(use)||d.end>=target.getStart(sf)||!rs.includes(d.name)||!rs.includes(target)||d.parent.parent.modifiers?.some(x=>x.kind===ts.SyntaxKind.ExportKeyword))return null;
    const v=builder(d.initializer,d,depth+1);if(!v)return null;
    if(rs.length===2)return v;
    if(rs.length!==3||v.headers!==0)return null;
    const ref=rs.find(r=>r!==d.name&&r!==target),p=surrounding(ref).parent,m=member(p),setter=p?.parent;
    if(!m||m.base!==unwrap(ref)||m.name!=='setProtectedHeader'||!ts.isCallExpression(setter)||setter.expression!==p||ts.isOptionalChain(setter)||setter.arguments.length!==1||setter.arguments.some(ts.isSpreadElement))return null;
    const prev=setter.parent,stmt=directStatement(use),block=d.parent.parent.parent;
    if(!ts.isExpressionStatement(prev)||prev.expression!==setter||!stmt||prev.parent!==block||stmt.parent!==block||!block.statements||!ts.isVariableStatement(d.parent.parent))return null;
    const pos=block.statements.indexOf(prev),start=block.statements.indexOf(d.parent.parent);
    if(start<0||pos<=start||block.statements[pos+1]!==stmt)return null;
    return {...v,headers:1,header:setter.arguments[0]};
   }
   if(!ts.isCallExpression(target)||ts.isOptionalChain(target)||target.arguments.some(ts.isSpreadElement))return null;
   const m=member(target.expression);if(!m)return null;
   const v=builder(m.base,use,depth+1);if(!v)return null;
   if(m.name==='setProtectedHeader'&&target.arguments.length===1&&!v.headers)return {...v,headers:1,header:target.arguments[0]};
   // JWT issuance metadata setters preserve this documented receiver; the
   // specific claims are not emitted or assumed valid. Do not accept unknown
   // methods, alternate header setters or duplicate protected headers.
   if(v.api==='SignJWT'&&['setIssuedAt','setIssuer','setSubject','setAudience','setJti','setExpirationTime','setNotBefore'].includes(m.name)&&target.arguments.length<=1&&(target.arguments.length===1||m.name==='setIssuedAt'))return v;
   return null;
  };
  const context=n=>{for(let child=n,x=child.parent;x&&!ts.isSourceFile(x);child=x,x=x.parent){
   if(ts.isFunctionLike(x)||ts.isIfStatement(x)||ts.isConditionalExpression(x)||ts.isTryStatement(x)||ts.isIterationStatement(x,false)||ts.isSwitchStatement(x)||
      ts.isBinaryExpression(x)&&x.right===child&&rhsReachability(x)==='unknown')return 'conditional';
  }return 'application-or-unknown';};
  const emit=(n,operation,role,a,b,o,extras={})=>{
   if(row.facts.length>=256){fail('limit');return;}
   const at=sf.getLineAndCharacterOfPosition(n.getStart(sf)),ctx=context(n);
   const detail={kind:'jose',role,algorithmState:a.state,algorithms:a.values,contentEncryptionState:b.state,contentEncryptionAlgorithms:b.values,keyIdState:present(o,'kid'),...extras};
   const evidence=operation==='configuration'?'configured':ctx==='conditional'?'conditional-call':'bound-call';
   row.facts.push({ordinal:f.ordinal,line:at.line+1,column:at.character+1,language:language(f.path),family:'JWT',parameter:null,provider:'node-jose',library:'node-jose',operation,evidence,reason:null,context:ctx,detail});
  };
  const empty={state:'omitted',values:[]};
  for(const n of nodes){if(row.status!=='parsed')break;if(unreachable(n)||!ts.isCallExpression(n)||n.questionDotToken||n.arguments.some(ts.isSpreadElement))continue;
   const api=exact(n.expression);
   if(['jwtVerify','compactVerify','flattenedVerify','generalVerify','compactDecrypt'].includes(api)&&n.arguments.length>=2&&n.arguments.length<=3){
    const o=closedObject(n.arguments[2],n),decrypt=api==='compactDecrypt',a=many(o,decrypt?'keyManagementAlgorithms':'algorithms',decrypt?JWE:JWS),b=decrypt?many(o,'contentEncryptionAlgorithms',ENC):empty;
    const extras=api==='jwtVerify'?{issuerState:present(o,'issuer'),audienceState:present(o,'audience')}:{};const clock=num(o,'clockTolerance');if(api==='jwtVerify'&&clock!==undefined)extras.clockToleranceSeconds=clock;
    emit(n,decrypt?'decryption':'verification',decrypt?'jwe-decryption':api==='jwtVerify'?'jwt-verification':'jws-verification',a,b,o,extras);continue;
   }
   if(api==='importJWK'&&n.arguments.length>=1&&n.arguments.length<=2){const a=n.arguments.length===2?single(new Map([['alg',n.arguments[1]]]),'alg',[...JWS,...JWE]):empty;emit(n,'key-import','jwk-import',a,empty,null);continue;}
   if((api==='createRemoteJWKSet'||api==='createLocalJWKSet')&&n.arguments.length>=1&&n.arguments.length<=2){
    const options=closedObject(n.arguments[1],n),extras={resolver:api==='createRemoteJWKSet'?'remote-declaration':'local-declaration'};const cache=num(options,'cacheMaxAge');if(cache!==undefined&&api==='createRemoteJWKSet')extras.cacheMaxAgeMs=cache;
    emit(n,'configuration','jwks-resolver',empty,empty,null,extras);continue;
   }
   const end=member(n.expression);if(!end||!['sign','encrypt'].includes(end.name)||n.arguments.length<1||n.arguments.length>2)continue;
   const v=builder(end.base,n),encrypt=end.name==='encrypt';if(!v||v.headers!==1||(encrypt?v.api!=='CompactEncrypt':!['SignJWT','CompactSign','FlattenedSign'].includes(v.api)))continue;
   const o=closedObject(v.header,n),alg=single(o,'alg',encrypt?JWE:JWS),enc=encrypt?single(o,'enc',ENC):empty;
   emit(n,encrypt?'encryption':'signing',encrypt?'jwe-encryption':v.api==='SignJWT'?'jwt-signing':'jws-signing',alg,enc,o);

  }
  if(ambiguous&&row.status==='parsed'){row.status='partial';row.reason='ambiguous-binding';}
 }
 return {version:1,status:rows.every(r=>r.status==='parsed')?'complete':'partial',rows};
}

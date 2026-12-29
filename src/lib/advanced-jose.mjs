import {invalidSyntax} from "./javascript-syntax.mjs";
/** Exact, opt-in JOSE source declarations and direct call chains only.
 * No target module import, token processing, endpoint contact or runtime claim. */
import ts from 'typescript';
const JWS=['none','HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES384','ES512','ES256K','EdDSA'];
const JWE=['dir','RSA-OAEP','RSA-OAEP-256','RSA-OAEP-384','RSA-OAEP-512','A128KW','A192KW','A256KW','A128GCMKW','A192GCMKW','A256GCMKW','ECDH-ES','ECDH-ES+A128KW','ECDH-ES+A192KW','ECDH-ES+A256KW','PBES2-HS256+A128KW','PBES2-HS384+A192KW','PBES2-HS512+A256KW'];
const ENC=['A128GCM','A192GCM','A256GCM','A128CBC-HS256','A192CBC-HS384','A256CBC-HS512'];
const APIs=['SignJWT','CompactSign','CompactEncrypt','jwtVerify','compactVerify','compactDecrypt','importJWK','createRemoteJWKSet','createLocalJWKSet'];
const names=n=>n&&ts.isStringLiteralLike(n)?n.text:null;
const unwrap=n=>{for(let i=0;n&&i<12;i++){if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n))n=n.expression;else break;}return n;};
const member=n=>{n=unwrap(n);return n&&ts.isPropertyAccessExpression(n)&&!n.questionDotToken?{base:unwrap(n.expression),name:n.name.text}:null;};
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
 let allBytes=0;const seen=new Set(),rows=[];
 for(const f of inputs){
  if(!f||!Number.isSafeInteger(f.ordinal)||f.ordinal<1||f.ordinal>128||seen.has(f.ordinal)||!validPath(f.path)||typeof f.source!=='string'||Buffer.byteLength(f.source)>262144||(allBytes+=Buffer.byteLength(f.source))>2097152)return {version:1,status:'rejected',rows:[]};
  seen.add(f.ordinal);const row={ordinal:f.ordinal,status:'parsed',reason:null,facts:[]};rows.push(row);
  const fail=reason=>{row.status='partial';row.reason=reason;row.facts=[];};
  const sf=ts.createSourceFile(f.path,f.source,ts.ScriptTarget.Latest,true);if(invalidSyntax(ts,sf)){fail('partial-source');continue;}
  const imports=sf.statements.filter(n=>ts.isImportDeclaration(n)&&names(n.moduleSpecifier)==='jose'&&n.importClause&&!n.importClause.isTypeOnly);
  if(!imports.length)continue;
  const host={getSourceFile:n=>n===f.path?sf:undefined,getDefaultLibFileName:()=>'',getCurrentDirectory:()=>'',getDirectories:()=>[],fileExists:n=>n===f.path,readFile:n=>n===f.path?f.source:undefined,getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',writeFile(){throw Error('emit forbidden');},resolveModuleNames:n=>n.map(()=>undefined)};
  let checker;try{checker=ts.createProgram([f.path],{target:ts.ScriptTarget.Latest,module:ts.ModuleKind.ESNext,allowJs:true,noLib:true,noEmit:true},host).getTypeChecker();}catch{fail('missing-parser');continue;}
  const syms=new Map(),sym=n=>n&&checker.getSymbolAtLocation(n),imported=n=>syms.get(sym(unwrap(n)));
  for(const n of imports){const c=n.importClause,b=c.namedBindings;if(b&&ts.isNamespaceImport(b)&&sym(b.name)?.declarations?.length===1)syms.set(sym(b.name),'*');if(b&&ts.isNamedImports(b))for(const x of b.elements)if(!x.isTypeOnly&&APIs.includes(x.propertyName?.text??x.name.text)&&sym(x.name)?.declarations?.length===1)syms.set(sym(x.name),x.propertyName?.text??x.name.text);}
  const written=new Set();
  // Closed direct const aliases of named imported callables; no arbitrary
  // helper returns, mutable aliases, module re-export or cross-file linkage.
  const exact=(n,depth=0)=>{if(depth>8)return null;n=unwrap(n);const owner=sym(n);
   if(written.has(owner))return null;
   const own=imported(n);if(own&&own!=='*')return own;
   const m=member(n);if(m&&imported(m.base)==='*'&&APIs.includes(m.name))return m.name;
   if(n&&ts.isIdentifier(n)&&owner?.declarations?.length===1){
    const d=owner.declarations[0];
    if(ts.isVariableDeclaration(d)&&d.initializer&&ts.isVariableDeclarationList(d.parent)&&(d.parent.flags&ts.NodeFlags.Const)&&
       ts.isVariableStatement(d.parent.parent)&&ts.isSourceFile(d.parent.parent.parent)&&d.getEnd()<n.getStart(sf))return exact(d.initializer,depth+1);
   }
   return null;
  };
  const nodes=[];let exceeded=false;const walk=n=>{if(nodes.length>=50000){exceeded=true;return;}nodes.push(n);ts.forEachChild(n,walk);};walk(sf);if(exceeded){fail('limit');continue;}
  let unsafe=false;
  for(const n of nodes){
   if(unreachable(n))continue;
   if(ts.isWithStatement(n))unsafe=true;
   if(ts.isCallExpression(n)){
    const x=unwrap(n.expression),m=member(x);
    if(ts.isIdentifier(x)&&x.text==='eval'&&!sym(x)?.declarations?.length)unsafe=true;
    if(m&&m.name==='mock'&&ts.isIdentifier(m.base)&&['jest','vi'].includes(m.base.text)&&names(n.arguments[0])==='jose')unsafe=true;
   }
   if(ts.isIdentifier(n)&&syms.has(sym(n))&&syms.get(sym(n))==='*'&&!ts.isNamespaceImport(n.parent)){
    const parent=n.parent;if(!ts.isPropertyAccessExpression(parent)||parent.expression!==n)unsafe=true;
   }
   const mutate=(ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment)?n.left:(ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator)?n.operand:ts.isDeleteExpression(n)?n.expression:null;
   if(mutate){let x=unwrap(mutate);while(x&&(ts.isPropertyAccessExpression(x)||ts.isElementAccessExpression(x)))x=unwrap(x.expression);const target=sym(x);if(target)written.add(target);if(syms.has(target))unsafe=true;}
  }
  if(unsafe){fail('ambiguous-binding');continue;}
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
   if(['jwtVerify','compactVerify','compactDecrypt'].includes(api)&&n.arguments.length>=2&&n.arguments.length<=3){
    const o=readObject(n.arguments[2]),decrypt=api==='compactDecrypt',a=many(o,decrypt?'keyManagementAlgorithms':'algorithms',decrypt?JWE:JWS),b=decrypt?many(o,'contentEncryptionAlgorithms',ENC):empty;
    const extras=api==='jwtVerify'?{issuerState:present(o,'issuer'),audienceState:present(o,'audience')}:{};const clock=num(o,'clockTolerance');if(api==='jwtVerify'&&clock!==undefined)extras.clockToleranceSeconds=clock;
    emit(n,decrypt?'decryption':'verification',decrypt?'jwe-decryption':api==='jwtVerify'?'jwt-verification':'jws-verification',a,b,o,extras);continue;
   }
   if(api==='importJWK'&&n.arguments.length>=1&&n.arguments.length<=2){const a=n.arguments.length===2?single(new Map([['alg',n.arguments[1]]]),'alg',[...JWS,...JWE]):empty;emit(n,'key-import','jwk-import',a,empty,null);continue;}
   if((api==='createRemoteJWKSet'||api==='createLocalJWKSet')&&n.arguments.length>=1&&n.arguments.length<=2){
    const options=readObject(n.arguments[1]),extras={resolver:api==='createRemoteJWKSet'?'remote-declaration':'local-declaration'};const cache=num(options,'cacheMaxAge');if(cache!==undefined&&api==='createRemoteJWKSet')extras.cacheMaxAgeMs=cache;
    emit(n,'configuration','jwks-resolver',empty,empty,null,extras);continue;
   }
   const end=member(n.expression);if(!end||!['sign','encrypt'].includes(end.name)||n.arguments.length!==1)continue;
   const hdr=unwrap(end.base),hm=hdr&&ts.isCallExpression(hdr)&&member(hdr.expression);if(!hm||hm.name!=='setProtectedHeader'||hdr.arguments.length!==1||hdr.questionDotToken)continue;
   const construct=unwrap(hm.base);if(!construct||!ts.isNewExpression(construct)||construct.arguments?.length!==1)continue;
   const owner=exact(construct.expression),encrypt=end.name==='encrypt';if(encrypt?owner!=='CompactEncrypt':!['SignJWT','CompactSign'].includes(owner))continue;
   const o=readObject(hdr.arguments[0]),alg=single(o,'alg',encrypt?JWE:JWS),enc=encrypt?single(o,'enc',ENC):empty;
   emit(n,encrypt?'encryption':'signing',encrypt?'jwe-encryption':owner==='SignJWT'?'jwt-signing':'jws-signing',alg,enc,o);
  }
 }
 return {version:1,status:rows.every(r=>r.status==='parsed')?'complete':'partial',rows};
}

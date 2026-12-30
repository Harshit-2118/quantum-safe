// Configuration syntax only, intentionally independent of scoring and reference data.
// The existing recovery scanner is used solely as an exact lexical binding gate.
// New field/slot extraction is from TypeScript AST nodes; no runtime values,
// arbitrary names, fragments, filesystem resolution or target execution escape.
import ts from 'typescript';
import {scanRecoveryJavaScript} from './recovery-javascript.mjs';
import {scanPolicySyntax} from './configproof-policy.mjs';

const MAX_BYTES=512*1024, MAX_NODES=50000, MAX_FACTS=2000, MAX_DEPTH=8, MAX_OBJECT_PROPERTIES=64, MAX_SYMBOL_REFS=256;
const CMP=(a,b)=>a<b?-1:a>b?1:0;
const spanKey=(s,e,a,b)=>[s,e,a,b].join(':');
const isAssign=n=>ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment;
const transparent=n=>n&&(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isTypeAssertionExpression(n)||ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n));
const unwrap=n=>{let d=0;while(transparent(n)&&d++<MAX_DEPTH)n=n.expression;return transparent(n)?null:n;};
const simpleString=n=>n&&(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n))?n.text:null;
const own=(o,k)=>Object.hasOwn(o,k)?o[k]:null;
const VALIDATION_ROLE=Object.freeze({
 'key-type-check':['key-type-check','key-validation'],
 'key-usage-validation':['validate-key-usage','key-usage'],
 'key-validation':['validate-key','key-validation'],
 'algorithm-validation':['validate-algorithm','algorithm-selector'],
 'key-length-validation':['validate-key-length','key-length']
});
const JWT_FIELDS=Object.freeze({
 algorithm:'algorithm-selector',algorithms:'jwt-algorithm-allowlist',
 allowInvalidAsymmetricKeyTypes:'jwt-validation-option',allowInsecureKeySizes:'jwt-validation-option',
 ignoreExpiration:'jwt-validation-option',ignoreNotBefore:'jwt-validation-option',
 complete:'jwt-validation-option',clockTolerance:'jwt-validation-option',
 maxAge:'jwt-validation-option',audience:'jwt-validation-option',issuer:'jwt-validation-option',
 subject:'jwt-validation-option',nonce:'jwt-validation-option',jwtid:'jwt-validation-option',
 clockTimestamp:'jwt-validation-option',typ:'jwt-validation-option',requiredClaims:'jwt-validation-option',
 expiresIn:'jwt-validation-option',notBefore:'jwt-validation-option',noTimestamp:'jwt-validation-option'
});
const WEB_FIELDS=Object.freeze({name:'algorithm-selector',length:'key-length',modulusLength:'key-length',publicExponent:'other-option',
 hash:'hash-selector',namedCurve:'curve',saltLength:'salt-length',iv:'iv',counter:'counter',nonce:'nonce',
 tagLength:'tag-length',additionalData:'other-option',iterations:'iterations',salt:'salt',info:'other-option',
 label:'other-option',public:'other-option'});
const NODE_FIELDS=Object.freeze({key:'other-option',format:'key-format',type:'key-format',padding:'padding',
 saltLength:'salt-length',dsaEncoding:'other-option',cipher:'algorithm-selector',authTagLength:'tag-length',
 modulusLength:'key-length',publicExponent:'other-option',namedCurve:'curve',length:'key-length',hashAlgorithm:'hash-selector',
 mgf1HashAlgorithm:'hash-selector',oaepHash:'hash-selector',encoding:'encoding',outputLength:'output-length',cost:'iterations',N:'iterations',blockSize:'other-option',r:'other-option',
 parallelization:'other-option',p:'other-option',maxmem:'other-option',publicKeyEncoding:'key-format',privateKeyEncoding:'key-format'});
const JOSE_ALGS=new Set(['HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES256K','ES384','ES512','EdDSA','none']);
const WEB_RULES=Object.freeze({
 digest:['webcrypto-digest',0,null,null], signing:['webcrypto-sign',0,null,null],
 verification:['webcrypto-verify',0,null,null], 'mac-signing':['webcrypto-sign',0,null,null],
 'mac-verification':['webcrypto-verify',0,null,null],
 encryption:['webcrypto-encrypt',0,null,null],decryption:['webcrypto-decrypt',0,null,null],
 'key-generation':['webcrypto-generate-key',0,1,2],
 'key-import':['webcrypto-import-key',2,3,4],
 'key-export':['webcrypto-export-key',null,null,null],
 'key-derive-bits':['webcrypto-derive-bits',0,null,null],
 'key-derive-key':['webcrypto-derive-key',0,3,4],
 'key-wrap':['webcrypto-wrap-key',3,null,null],
 'key-unwrap':['webcrypto-unwrap-key',3,5,6]
});
// Exact option surfaces for the recognized API slot. The field spelling
// alone never establishes applicability to another operation or algorithm.
const select=(map,names)=>Object.fromEntries(names.map(k=>[k,map[k]]).filter(([,v])=>typeof v==='string'));
const JWT_SIGN_FIELDS=select(JWT_FIELDS,['algorithm','allowInsecureKeySizes','allowInvalidAsymmetricKeyTypes','audience','issuer','subject','jwtid','expiresIn','notBefore','noTimestamp']);
const JWT_VERIFY_FIELDS=select(JWT_FIELDS,['algorithms','allowInvalidAsymmetricKeyTypes','ignoreExpiration','ignoreNotBefore','complete','clockTolerance','maxAge','audience','issuer','subject','nonce','jwtid','clockTimestamp']);
const JOSE_SIGNATURE_VERIFY_FIELDS=select(JWT_FIELDS,['algorithms']);
const JOSE_JWT_VERIFY_FIELDS=select(JWT_FIELDS,['algorithms','issuer','audience','subject','typ','clockTolerance','requiredClaims']);
const NODE_DIGEST=select(NODE_FIELDS,['outputLength','encoding']);
const NODE_MAC=select(NODE_FIELDS,['encoding']);
const NODE_KEYIMPORT=select(NODE_FIELDS,['format','type','encoding']);
const NODE_KEYEXPORT=select(NODE_FIELDS,['format','type','cipher']);
const NODE_SIGNATURE=select(NODE_FIELDS,['padding','saltLength','dsaEncoding']);
const NODE_SCRYPT=select(NODE_FIELDS,['cost','N','blockSize','r','parallelization','p','maxmem']);
function webFields(shape,name){
 const alg=typeof name==='string'?name.toLowerCase():'';
 const fields=['name'];
 const add=(...items)=>fields.push(...items);
 const aes=['aes-gcm','aes-cbc','aes-ctr','aes-kw'].includes(alg);
 const rsa=['rsassa-pkcs1-v1_5','rsa-pss','rsa-oaep'].includes(alg);
 const ec=['ecdsa','ecdh'].includes(alg);
 if(shape==='webcrypto-generate-key'||shape==='webcrypto-derived-key'){
  if(aes)add('length');
  if(alg==='hmac')add('length','hash');
  if(rsa)add('modulusLength','publicExponent','hash');
  if(ec)add('namedCurve');
 }else if(shape==='webcrypto-import-key'){
  if(alg==='hmac')add('length','hash');
  if(rsa)add('hash');
  if(ec)add('namedCurve');
 }else if(shape==='webcrypto-sign'||shape==='webcrypto-verify'){
  if(alg==='rsa-pss')add('saltLength');
  if(alg==='ecdsa')add('hash');
 }else if(['webcrypto-encrypt','webcrypto-decrypt','webcrypto-wrap-key','webcrypto-unwrap-key'].includes(shape)){
  if(alg==='aes-gcm')add('iv','tagLength','additionalData');
  if(alg==='aes-cbc')add('iv');
  if(alg==='aes-ctr')add('counter','length');
  if(alg==='rsa-oaep')add('label');
  if(alg==='chacha20-poly1305')add('nonce','additionalData');
 }else if(['webcrypto-derive-bits','webcrypto-derive-key','operation-argument'].includes(shape)){
  if(alg==='pbkdf2')add('hash','salt','iterations');
  if(alg==='hkdf')add('hash','salt','info');
  if(['ecdh','x25519','x448'].includes(alg))add('public');
 }
 const out=select(WEB_FIELDS,fields);
 if(alg==='aes-ctr'&&['webcrypto-encrypt','webcrypto-decrypt','webcrypto-wrap-key','webcrypto-unwrap-key'].includes(shape))out.length='counter-length';
 return out;
}
function nodeKeygenFields(name){
 const alg=typeof name==='string'?name.toLowerCase():'';
 const keys=[];
 if(['aes','hmac'].includes(alg))keys.push('length');
 if(['rsa','rsa-pss'].includes(alg))keys.push('modulusLength','publicExponent','publicKeyEncoding','privateKeyEncoding');
 if(alg==='rsa-pss')keys.push('hashAlgorithm','mgf1HashAlgorithm','saltLength');
 if(alg==='ec')keys.push('namedCurve','publicKeyEncoding','privateKeyEncoding');
 if(['ed25519','ed448','x25519','x448','ml-kem-768','ml-dsa-65','dsa','dh'].includes(alg))keys.push('publicKeyEncoding','privateKeyEncoding');
 return select(NODE_FIELDS,keys);
}
const isLoop=n=>ts.isForStatement(n)||ts.isForInStatement(n)||ts.isForOfStatement(n)||ts.isWhileStatement(n)||ts.isDoStatement(n);
const unit=n=>{for(let p=n;p;p=p.parent)if(ts.isSourceFile(p)||ts.isFunctionLike(p))return p;return null;};
function inLoop(n){const u=unit(n);for(let p=n;p&&p!==u;p=p.parent)if(isLoop(p))return true;return false;}
function conditionalBetween(n,u){for(let p=n;p&&p!==u;p=p.parent)if(ts.isIfStatement(p)||ts.isSwitchStatement(p)||ts.isConditionalExpression(p)||ts.isTryStatement(p)||isLoop(p))return true;return false;}
function precedes(d,n){return unit(d)===unit(n)&&d.end<n.getStart()&&!conditionalBetween(d,unit(d));}
function validUnicode(s){return Buffer.from(s,'utf8').toString('utf8')===s&&!s.includes('\0');}
function empty(status,reason){return {status,reasons:reason?[reason]:[],facts:[]};}

function scan(source,language,{mode='isolated',modulePath,moduleSources,role}={}){
 if(typeof source!=='string'||Buffer.byteLength(source,'utf8')>MAX_BYTES)return empty('rejected','source-cap');
 if(!validUnicode(source))return empty('rejected','invalid-unicode');
 if(!['javascript','typescript'].includes(language))return empty('rejected','unsupported-language');
 if(role==='declaration'||(typeof modulePath==='string'&&/\.d\.[cm]?ts$/i.test(modulePath)))return empty('parsed','declaration-only');
 if(!['isolated','project'].includes(mode))return empty('rejected','invalid-project-input');
 const name=language==='typescript'?'source.ts':'source.js';
 const sf=ts.createSourceFile(name,source,ts.ScriptTarget.Latest,true,language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
 if(sf.parseDiagnostics.length)return empty('partial','syntax-error');
 const nodes=[],todo=[[sf,0]];
 while(todo.length){
  const [n,depth]=todo.pop();if(nodes.length>=MAX_NODES||depth>128)return empty('partial','node-cap');
  nodes.push(n);const children=[];ts.forEachChild(n,x=>{children.push(x);});
  for(let i=children.length-1;i>=0;i--)todo.push([children[i],depth+1]);
 }
 // Use the existing bounded lexical scanner in its original semantics. It
 // recognizes public, package and explicit internal module requests, follows
 // admitted pure re-export edges, rejects provider mutation and escape. Never
 // infer authority from the returned provider string alone.
 const legacy=scanRecoveryJavaScript(source,language,mode==='project'?{modulePath,moduleSources}:{});
 const reasons=new Set(legacy.reasons.map(reason=>reason==='unbound-webcrypto-method'?'unbound-method':reason==='unsupported-operation-taxonomy'?'parser-or-analysis-limit':reason));
 if(mode==='project')reasons.add('project-bounded');
 const nativeBySpan=new Map();
 for(const f of legacy.facts||[]){
  const k=spanKey(f.start,f.end,f.anchorStart,f.anchorEnd);
  if(nativeBySpan.has(k))nativeBySpan.set(k,null);else nativeBySpan.set(k,f);
 }
 const opts={allowJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest,types:[]};
 const host={getSourceFile:n=>n===name?sf:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{},getCurrentDirectory:()=>'/',
 getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=> '\n',fileExists:n=>n===name,readFile:n=>n===name?source:undefined,directoryExists:()=>false,getDirectories:()=>[]};
 const program=ts.createProgram([name],opts,host);
 if(program.getSyntacticDiagnostics(sf).length)return empty('partial','syntax-error');
 const checker=program.getTypeChecker();
 const symbol=n=>ts.isIdentifier(n)&&ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):checker.getSymbolAtLocation(n);
 const declaration=n=>{const ds=(symbol(n)?.declarations??[]).filter(d=>!ts.isIdentifier(d));return ds.length===1?ds[0]:null;};
 const constDecl=n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.initializer&&ts.isVariableDeclarationList(n.parent)&&(n.parent.flags&ts.NodeFlags.Const)!==0;
 const references=new Map();
 for(const n of nodes){
  if(!ts.isIdentifier(n))continue;
  const s=symbol(n);if(!s)continue;
  let a=references.get(s);if(!a)references.set(s,a=[]);
  if(a.length<=MAX_SYMBOL_REFS)a.push(n);
 }
 function literalString(n,use,depth=0){
  n=unwrap(n);if(!n||depth>MAX_DEPTH)return null;
  const lit=simpleString(n);if(lit!==null)return lit;
  if(!ts.isIdentifier(n))return null;
  const d=declaration(n);if(!d||!constDecl(d)||!precedes(d,use)||!precedes(d,n))return null;
  const rs=references.get(symbol(n))||[];
  if(rs.length>MAX_SYMBOL_REFS||rs.some(r=>r!==d.name&&writeOf(r)))return null;
  return literalString(d.initializer,d,depth+1);
 }
 // Narrow numeric config source intent: a bounded, single-use immutable
 // local const chain. This does not infer effective iterations or purpose,
 // evaluate a getter/expression, or expose the numeric value in the report.
 const globalEval=n=>ts.isIdentifier(n)&&n.text==='eval'&&!symbol(n)?.declarations?.length&&(!ts.isPropertyAccessExpression(n.parent)||n.parent.expression===n||ts.isIdentifier(n.parent.expression)&&n.parent.expression.text==='globalThis'&&!symbol(n.parent.expression)?.declarations?.length);
 const dynamicScope=nodes.some(n=>ts.isWithStatement(n)||globalEval(n)||ts.isElementAccessExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='globalThis'&&!symbol(n.expression)?.declarations?.length&&simpleString(n.argumentExpression)==='eval');
 function numericSelector(n,use,depth=0){
  n=unwrap(n);if(!n||depth>MAX_DEPTH||dynamicScope)return false;
  if(ts.isNumericLiteral(n)){const value=Number(n.text);return Number.isSafeInteger(value)&&value>0&&value<=2147483647;}
  if(!ts.isIdentifier(n))return false;
  const d=declaration(n);if(!d||!constDecl(d)||!precedes(d,use)||!precedes(d,n)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return false;
  const rs=references.get(symbol(n))??[];
  // We have no heap/argument escape model for this optional proof, so
  // conservatively admit only the declaration and exact use. Each preceding
  // const alias is checked the same way with the same lexical-order bound.
  if(rs.length!==2||!rs.includes(d.name)||!rs.includes(n)||writeOf(n))return false;
  return numericSelector(d.initializer,d,depth+1);
 }
 function writeOf(n){
  let p=n.parent;
  while(p&&(transparent(p)||ts.isPropertyAccessExpression(p)&&p.expression===n||ts.isElementAccessExpression(p)&&p.expression===n||ts.isArrayLiteralExpression(p)||ts.isObjectLiteralExpression(p)||ts.isPropertyAssignment(p)&&p.initializer===n||ts.isShorthandPropertyAssignment(p)||ts.isSpreadElement(p)||ts.isSpreadAssignment(p))){
   n=p;p=p.parent;
  }
  return p&&(isAssign(p)&&p.left===n||ts.isDeleteExpression(p)&&p.expression===n||
   (ts.isPrefixUnaryExpression(p)||ts.isPostfixUnaryExpression(p))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(p.operator)||
   (ts.isForInStatement(p)||ts.isForOfStatement(p))&&p.initializer===n);
 }
 const points=new Uint32Array(source.length+1);
 for(let i=0,c=0;i<source.length;){const w=source.codePointAt(i)>0xffff?2:1;points[i]=c;if(w===2)points[i+1]=c;i+=w;points[i]=++c;}
 const cp=n=>points[n], start=n=>cp(n.getStart(sf)),end=n=>cp(n.end);
 const anchor=n=>ts.isPropertyAccessExpression(n)?n.name:ts.isElementAccessExpression(n)?n.argumentExpression:n;
 function calleeKey(expr,use,depth=0){
  // Method names for positional table disambiguation are based on exact
  // local declaration identity. The outer lexical gate already proves the
  // provider; never use an identifier spelling as the sole proof.
  expr=unwrap(expr);if(!expr||depth>MAX_DEPTH)return null;
  if(ts.isPropertyAccessExpression(expr))return expr.name.text;
  if(ts.isElementAccessExpression(expr))return literalString(expr.argumentExpression,use);
  if(!ts.isIdentifier(expr))return null;
  const d=declaration(expr);if(!d)return null;
  if(ts.isImportSpecifier(d))return (d.propertyName??d.name).text;
  if(ts.isBindingElement(d)&&!d.dotDotDotToken&&!d.initializer)return simpleString(d.propertyName)??(d.propertyName??d.name).text??null;
  if(constDecl(d)&&precedes(d,use))return calleeKey(d.initializer,d,depth+1);
  return null;
 }
 function directProviderMember(expr,use,depth=0){
  // Distinguish ambiguous public Node overloads from crypto receiver methods.
  // A name such as sign is not enough. Re-exports/opaque wrappers stay unknown
  // on these particular overlapping operation families.
  expr=unwrap(expr);if(!expr||depth>MAX_DEPTH)return false;
  if(ts.isPropertyAccessExpression(expr)||ts.isElementAccessExpression(expr)){
   const obj=unwrap(expr.expression);
   if(ts.isIdentifier(obj)){
    const d=declaration(obj);
    if(d&&(ts.isNamespaceImport(d)||ts.isImportClause(d)))return true;
    if(d&&constDecl(d)&&precedes(d,use)){
     const q=unwrap(d.initializer);
     if(q&&ts.isCallExpression(q)&&ts.isIdentifier(q.expression)&&q.expression.text==='require'&&!declaration(q.expression)&&q.arguments.length===1&&['crypto','node:crypto'].includes(simpleString(q.arguments[0])))return true;
    }
   }
   return false;
  }
  if(ts.isIdentifier(expr)){
   const d=declaration(expr);
   if(d&&ts.isImportSpecifier(d))return true;
   if(d&&ts.isBindingElement(d)&&!d.dotDotDotToken&&!d.initializer){
    const binding=d.parent?.parent;
    if(!binding||!ts.isVariableDeclaration(binding))return false;
    const q=unwrap(binding.initializer);
    if(q&&ts.isCallExpression(q)&&ts.isIdentifier(q.expression)&&q.expression.text==='require'&&!declaration(q.expression)&&q.arguments.length===1&&['crypto','node:crypto'].includes(simpleString(q.arguments[0])))return true;
    if(q&&ts.isIdentifier(q)){
      const parentDecl=declaration(q);
      if(parentDecl&&(ts.isNamespaceImport(parentDecl)||ts.isImportClause(parentDecl)))return true;
    }
    return false;
   }
   if(d&&constDecl(d)&&precedes(d,use))return directProviderMember(d.initializer,d,depth+1);
  }
  return false;
 }
 // Reconstruct only bounded object *syntax*. A literal's property names and
 // ordering are recorded, not evaluated. All object alias references must be
 // explainable, except subsequent sequential same-unit references which cannot
 // retroactively change source capture. Unknown branches/callbacks/loops abstain.
 function aliasClosure(root,use,chain=new Set(),depth=0){
  const d=declaration(root);if(!d||!constDecl(d)||!precedes(d,use)||inLoop(d)||inLoop(use)){reasons.add('ambiguous-option');return false;}
  const s=symbol(root);if(chain.has(s)||depth>MAX_DEPTH){reasons.add('object-budget');return false;}
  const rs=references.get(s)||[];if(rs.length>MAX_SYMBOL_REFS){reasons.add('object-budget');return false;}
  const next=new Set(chain);next.add(s);
  for(const r of rs){
   if(r===d.name||r===root)continue;
   let n=r,p=r.parent;while(transparent(p)&&p.expression===n){n=p;p=p.parent;}
   if(unit(r)!==unit(use)||inLoop(r)){reasons.add('ambiguous-option');return false;}
   // Only order within the same enclosing statement list establishes a
   // subsequent reference. Nested control may execute earlier/later, abstain.
   if(r.getStart(sf)>use.end&&!conditionalBetween(r,unit(r)))continue;
   if(p===use&&p.arguments?.some(q=>q===n))continue;
   if(p&&ts.isVariableDeclaration(p)&&p.initializer===n&&constDecl(p)){
    if(!aliasClosure(p.name,use,next,depth+1))return false;
    continue;
   }
   // A plain object spread is a shallow copy; ensure the copy cannot carry an
   // escaped mutable child. This analyzer permits copies only into admitted
   // inline one-use literals or a safe const alias closure.
   if(p&&ts.isSpreadAssignment(p)&&p.expression===n&&ts.isObjectLiteralExpression(p.parent)){
     let q=p.parent,par=q.parent;
     while(transparent(par)&&par.expression===q){q=par;par=par.parent;}
     if(par&&ts.isVariableDeclaration(par)&&par.initializer===q&&constDecl(par)&&aliasClosure(par.name,use,next,depth+1))continue;
     if(par===use)continue;
   }
   reasons.add(writeOf(r)?'option-write':'option-escape');reasons.add('ambiguous-option');return false;
  }
  return true;
 }
 function objectFields(n,use,depth=0,active=new Set(),fuel={left:MAX_OBJECT_PROPERTIES}){
  n=unwrap(n);if(!n)return null;
  if(depth>MAX_DEPTH){reasons.add('object-budget');return null;}
  if(ts.isIdentifier(n)){
   const d=declaration(n);if(!d||!constDecl(d)||!precedes(d,use)||!precedes(d,n)||active.has(symbol(n))||!aliasClosure(n,use)){reasons.add('ambiguous-option');return null;}
   const next=new Set(active);next.add(symbol(n));return objectFields(d.initializer,use,depth+1,next,fuel);
  }
  if(!ts.isObjectLiteralExpression(n))return null;
  const fields=new Map();let unknown=false, accessor=false;
  for(const p of n.properties){
   if(--fuel.left<0){reasons.add('object-budget');return null;}
   if(ts.isSpreadAssignment(p)){
    const child=objectFields(p.expression,use,depth+1,active,fuel);
    if(!child||child.unknown||child.accessor){fields.clear();unknown=true;reasons.add('ambiguous-option');}
    if(child&&!child.accessor)for(const [k,v]of child.fields)fields.set(k,v);
    continue;
   }
   const keyNode=p.name;
   const key=keyNode&&(ts.isComputedPropertyName(keyNode)?literalString(keyNode.expression,use):ts.isIdentifier(keyNode)||ts.isStringLiteral(keyNode)||ts.isNumericLiteral(keyNode)||ts.isNoSubstitutionTemplateLiteral(keyNode)?keyNode.text:null);
   if(key===null||key===undefined){fields.clear();unknown=true;reasons.add('ambiguous-option');continue;}
   if(ts.isGetAccessorDeclaration(p)||ts.isSetAccessorDeclaration(p)||ts.isMethodDeclaration(p)){
    fields.delete(key);accessor=true;reasons.add('ambiguous-option');continue;
   }
   if(ts.isShorthandPropertyAssignment(p)){
    if(p.objectAssignmentInitializer){fields.delete(key);reasons.add('ambiguous-option');continue;}
    fields.set(key,{key:keyNode,value:p.name});continue;
   }
   if(!ts.isPropertyAssignment(p)){fields.delete(key);reasons.add('ambiguous-option');continue;}
   if(key==='__proto__'){fields.clear();unknown=true;reasons.add('ambiguous-option');continue;}
   fields.set(key,{key:keyNode,value:p.initializer});
  }
  return {fields,unknown,accessor};
 }
 function completeness(n,use,selector=false){
  const q=unwrap(n);if(!q)return 'uncertain';
  if(ts.isVoidExpression(q)||ts.isIdentifier(q)&&q.text==='undefined'&&!declaration(q))return 'default-syntax';
  if(selector)return literalString(q,use)!==null?'explicit':'uncertain';
  return ts.isIdentifier(q)||ts.isCallExpression(q)||ts.isConditionalExpression(q)||ts.isPropertyAccessExpression(q)||ts.isElementAccessExpression(q)?'uncertain':'explicit';
 }
 function allowlist(n,use){
  n=unwrap(n);if(!n)return false;
  // Values never leave memory; a static JOSE allow-list is only syntax
  // evidence. A general dynamic algorithms field is not a supported list.
  if(!ts.isArrayLiteralExpression(n)||!n.elements.length||n.elements.length>64)return false;
  return n.elements.every(v=>JOSE_ALGS.has(literalString(v,use)));
 }
 const facts=[],seen=new Set();
 for(const n of nodes){
  const instance=ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.InstanceOfKeyword;
  const call=ts.isCallExpression(n)||ts.isNewExpression(n);
  if(!instance&&!call)continue;
  if(call&&(n.questionDotToken||ts.isOptionalChain(n)||n.arguments?.some(ts.isSpreadElement)))continue;
  const x=instance?n.right:n.expression,a=anchor(x);if(!a)continue;
  const base={start:start(n),end:end(n),anchorStart:start(a),anchorEnd:end(a)};
  const old=nativeBySpan.get(spanKey(base.start,base.end,base.anchorStart,base.anchorEnd));
  if(!old)continue;
  if(old.provider.startsWith('internal/crypto/'))reasons.add('privileged-binding-unverified');
  const basis=old.provider==='node:crypto'||old.provider==='webcrypto'?'public-module-request':old.provider.startsWith('internal/crypto/')?'internal-module-request':'package-module-request';
  const args=n.arguments??[];
  const method=calleeKey(x,n);
  const put=(kind,relation,category,location,comp='explicit')=>{
   if(!location)return;
   const cstart=start(location),cend=end(location);
   if(cstart===cend)return;
   if(cstart<base.start||cend>base.end)relation='forwarded';
   const row={...base,configStart:cstart,configEnd:cend,operation:old.operation,operationKind:kind,relation,category,basis,completeness:comp};
   const key=JSON.stringify(row);if(seen.has(key))return;
   if(facts.length>=MAX_FACTS){reasons.add('fact-cap');return;}
   seen.add(key);facts.push(row);
  };
  const arg=(kind,i,category,selector=false)=>{if(i!==null&&args[i]){
   const comp=completeness(args[i],n,selector);
   put(kind,'argument',category,args[i],comp==='uncertain'&&kind==='pbkdf2'&&category==='iterations'&&numericSelector(args[i],n)?'explicit':comp);
  }};
  const fields=(kind,i,map,{algorithmObject=false,jwt=false,webShape=null,scrypt=false}={})=>{
   if(i===null||!args[i])return;
   const q=unwrap(args[i]);
   const r=objectFields(q,n);
   if(!r){
    if(q&&ts.isIdentifier(q)){const d=declaration(q);if(d&&constDecl(d)&&ts.isObjectLiteralExpression(unwrap(d.initializer)??d.initializer))reasons.add('ambiguous-option');}
    if(algorithmObject&&(!q||!ts.isObjectLiteralExpression(q)))arg(kind,i,'algorithm-selector',true);
    return;
   }
   const alg=r.fields.get('name');
   if(webShape){
    const selected=alg&&literalString(alg.value,n);
    map=webFields(webShape,selected);
    // Preserve explicit syntax even if an algorithm selector cannot be proved.
    // Only unambiguous field categories for this API slot are eligible.
    // Never widen a known algorithm, infer a value, or assert applicability.
    if(!alg&&!r.unknown&&!r.accessor){
     const slots={
      'webcrypto-generate-key':['length','namedCurve','hash','modulusLength','publicExponent'],
      'webcrypto-derived-key':['length','namedCurve','hash','modulusLength','publicExponent'],
      'webcrypto-sign':['saltLength','hash'],'webcrypto-verify':['saltLength','hash'],
      'webcrypto-derive-bits':['iterations','salt','hash','info'],
      'webcrypto-derive-key':['iterations','salt','hash','info'],
      'webcrypto-encrypt':['tagLength','iv','counter','additionalData'],
      'webcrypto-decrypt':['tagLength','iv','counter','additionalData']
     };
     const options=own(slots,webShape)||[];
     if(options.some(key=>r.fields.has(key))){
      reasons.add('ambiguous-option');
      map={...map,...select(WEB_FIELDS,options)};
     }
    }
   }
   const conflict=new Set();
   if(scrypt)for(const [a,b]of [['N','cost'],['r','blockSize'],['p','parallelization']])
     if(r.fields.has(a)&&r.fields.has(b)){conflict.add(a);conflict.add(b);reasons.add('ambiguous-option');}
   for(const [name,p]of r.fields){
    const category=own(map,name);if(!category)continue;
    if(name==='key')continue; // never emit key-bearing slots or payloads
    const comp=conflict.has(name)?'uncertain':jwt&&category==='jwt-algorithm-allowlist'?(allowlist(p.value,n)?'explicit':'uncertain'):completeness(p.value,n,category==='algorithm-selector'||category==='hash-selector');
    put(kind,'object-field',category,p.key,comp);
   }
  };
  if(old.provider==='internal/crypto/util'&&old.operation==='configuration'&&old.role==='configuration'&&args.length===2){
   // Existing lexical proof knows the allowed operation-discriminator
   // spelling. This adds exact discriminator and input-syntax relationship.
   put('normalize-algorithm','argument','normalization-selector',args[1],completeness(args[1],n,true));
   const methodSelector=literalString(args[1],n);
   const normalizedShape=({'digest':'webcrypto-digest','generateKey':'webcrypto-generate-key','deriveBits':'webcrypto-derive-bits','deriveKey':'webcrypto-derive-key','importKey':'webcrypto-import-key','encrypt':'webcrypto-encrypt','decrypt':'webcrypto-decrypt','wrapKey':'webcrypto-wrap-key','unwrapKey':'webcrypto-unwrap-key','sign':'webcrypto-sign','verify':'webcrypto-verify'})[methodSelector]??'operation-argument';
   fields('normalize-algorithm',0,WEB_FIELDS,{algorithmObject:true,webShape:normalizedShape});
   continue;
  }
  const validation=old.operation==='configuration'?own(VALIDATION_ROLE,old.role):null;
  if(validation){
   // Use exact invocation selector as the validation syntax, not an asserted
   // validated argument, key value, or effective policy.
   put(validation[0],'validation',validation[1],a);
   continue;
  }
  if(old.provider==='jsonwebtoken'){
   const kind=old.operation==='signing'?'jwt-sign':old.operation==='verification'?'jwt-verify':null;
   if(kind&&method==='sign')fields(kind,2,JWT_SIGN_FIELDS,{jwt:true});
   if(kind&&method==='verify')fields(kind,2,JWT_VERIFY_FIELDS,{jwt:true});
   continue;
  }
  if(old.provider==='jws'){
   const kind=old.operation==='signing'?'jws-sign':old.operation==='verification'?'jws-verify':null;
   if(kind==='jws-sign'){
    const outer=objectFields(args[0],n),h=outer?.fields.get('header');
    const inner=h&&objectFields(h.value,n),al=inner?.fields.get('alg');
    if(al)put(kind,'object-field','algorithm-selector',al.key,completeness(al.value,n,true));
   }else if(kind==='jws-verify')arg(kind,1,'algorithm-selector',true);
   continue;
  }
  if(old.provider==='jose'){
   const kind=old.operation==='signing'?'jose-sign':old.operation==='verification'?'jose-verify':null;
   if(kind==='jose-verify'&&method==='jwtVerify')fields(kind,2,JOSE_JWT_VERIFY_FIELDS,{jwt:true});
   else if(kind==='jose-verify'&&['compactVerify','flattenedVerify','generalVerify'].includes(method))fields(kind,2,JOSE_SIGNATURE_VERIFY_FIELDS,{jwt:true});
   else if(old.operation==='key-generation'&&['generateKeyPair','generateSecret'].includes(method)){arg('key-generation',0,'algorithm-selector',true);}
   else if(old.operation==='key-import'&&['importJWK','importSPKI','importPKCS8','importX509'].includes(method)){arg('key-import',1,'algorithm-selector',true);}
   continue;
  }
  if(old.provider==='webcrypto'){
   // A detached WebCrypto method may not preserve its branded receiver.
   // The existing lexical scanner deliberately maps detached function aliases,
   // but this sidecar refuses to attribute a configuration slot to them.
   const expr=unwrap(x);
   if(!expr||!ts.isPropertyAccessExpression(expr)&&!ts.isElementAccessExpression(expr)){reasons.add('unbound-method');continue;}
   // deriveBits/deriveKey share a native role. An unproved alias name cannot
   // disambiguate the different argument lists, so preserve common slot only.
   let r=own(WEB_RULES,old.role);
   if(old.operation==='kdf')r=method==='deriveKey'?WEB_RULES['key-derive-key']:method==='deriveBits'?WEB_RULES['key-derive-bits']:['operation-argument',0,null,null];
   if(!r)continue;
   const [kind,i,extract,usage]=r;
   fields(kind,i,WEB_FIELDS,{algorithmObject:true,webShape:kind});
   if(kind==='webcrypto-derive-key')fields(kind,2,WEB_FIELDS,{algorithmObject:true,webShape:'webcrypto-derived-key'});
   if(kind==='webcrypto-unwrap-key')fields(kind,4,WEB_FIELDS,{algorithmObject:true,webShape:'webcrypto-import-key'});
   arg(kind,extract,'extractability');arg(kind,usage,'key-usage');
   if(['webcrypto-import-key','webcrypto-export-key','webcrypto-wrap-key','webcrypto-unwrap-key'].includes(kind))arg(kind,0,'key-format',true);
   if(kind==='webcrypto-derive-bits')arg(kind,2,'key-length');
   continue;
  }
  if(old.provider!=='node:crypto')continue;
  const roleKinds={'digest-configuration':'digest-configuration','mac-configuration':'mac-configuration','signature-configuration':'signature-configuration','verification-configuration':'signature-configuration','cipher-configuration':'cipher-configuration'};
  const kind=own(roleKinds,old.role);
  if(kind){
   arg(kind,0,'algorithm-selector',true);
   if(kind==='cipher-configuration'){
    const alg=literalString(args[0],n),lower=typeof alg==='string'?alg.toLowerCase():'';
    const iv=unwrap(args[2]);
    if(!/(?:^|-)ecb$/.test(lower)&&iv&&iv.kind!==ts.SyntaxKind.NullKeyword)arg(kind,2,'iv');
    if(/(?:^|[-_])(?:gcm|ccm|ocb)$/.test(lower)||lower==='chacha20-poly1305')fields(kind,3,select(NODE_FIELDS,['authTagLength']));
   }
   else if(kind==='digest-configuration')fields(kind,1,NODE_DIGEST);
   else if(kind==='mac-configuration')fields(kind,2,NODE_MAC);
   continue;
  }
  if(old.operation==='kdf'){
   if(old.family==='PBKDF2'){arg('pbkdf2',2,'iterations');arg('pbkdf2',3,'key-length');arg('pbkdf2',4,'hash-selector',true);}
   if(old.family==='HKDF'){arg('hkdf',0,'hash-selector',true);arg('hkdf',4,'key-length');}
   if(old.family==='scrypt'){arg('scrypt',2,'key-length');fields('scrypt',3,NODE_SCRYPT,{scrypt:true});}
   continue;
  }
  if(old.role==='key-generation'){arg('key-generation',0,'algorithm-selector',true);fields('key-generation',1,nodeKeygenFields(literalString(args[0],n)));continue;}
  if(['private-key-import','public-key-import'].includes(old.role)){fields('key-import',0,NODE_KEYIMPORT);continue;}
  if(old.role==='secret-key-import'){arg('key-import',1,'encoding',true);continue;}
  if(old.role==='key-export'){fields('key-export',0,NODE_KEYEXPORT);continue;}
  if(old.role==='digest'&&method==='hash'&&directProviderMember(x,n)){arg('digest-configuration',0,'algorithm-selector',true);arg('digest-configuration',2,'encoding',true);continue;}
  if((old.operation==='verification'||old.operation==='signing')&&directProviderMember(x,n)){
   // Top-level sign/verify: digest selector + key-options, unlike receiver
   // .sign(key[,encoding]) and .verify(key,signature[,encoding]).
   arg('signature-call',0,'algorithm-selector',true);fields('signature-call',2,NODE_SIGNATURE);continue;
  }
 }
 // Separately bounded local structural policy syntax; unlike the lexical
 // provider lane this does not prove an imported primitive or any enforcement.
 const local=scanPolicySyntax({sf,nodes,symbol,declaration,constDecl,references,precedes,unwrap,writeOf,start,end,anchor,nativeBySpan,limit:MAX_FACTS-facts.length,reasons});
 for(const f of local){const key=JSON.stringify(f);if(!seen.has(key)){seen.add(key);facts.push(f);}}
 facts.sort((a,b)=>a.start-b.start||a.end-b.end||a.anchorStart-b.anchorStart||a.configStart-b.configStart||a.configEnd-b.configEnd||CMP(JSON.stringify(a),JSON.stringify(b)));
 return {status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(CMP),facts};
}

// Parser/compiler exceptions are withheld with a finite non-sensitive reason.
export function scanConfigurationProof(source,language,options={}){
 try{return scan(source,language,options);}catch{return empty('partial','parser-or-analysis-limit');}
}

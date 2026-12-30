// Optional, independent lexical provenance of actual source-only facts.
// Never authenticate a package, installed runtime, caller, or execution.
// Inputs are admitted bytes only; no filesystem/TS module resolution.
import {createHash} from 'node:crypto';
import {collectPrecisionFacts,restrictPrecisionReport} from './recovery-precision.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const generatedReports=new WeakSet();
function deepFreeze(o){if(o&&typeof o==='object'){for(const v of Object.values(o))deepFreeze(v);Object.freeze(o);}return o;}
const publicSpec=s=>s==='crypto'||s==='node:crypto';
const origins=new Set(['esm-namespace','esm-named','esm-default','commonjs-namespace','commonjs-named','none']);
const qualifications=new Set(['public-lexical','public-const-receiver','unresolved']);
const reasons=new Set(['not-js','literal-internal-request-only','unsupported-provider','parser-unavailable','syntax-error','budget','not-exact-public-call','unproved-binding','provider-write-or-escape','receiver-write-or-escape','ambiguous-or-out-of-scope']);
const publicMethods=new Set(['createHash','hash','createHmac','createSign','createVerify','timingSafeEqual','randomBytes','randomInt','randomFill','randomFillSync','randomUUID','pbkdf2','pbkdf2Sync','scrypt','scryptSync','hkdf','hkdfSync','sign','verify','publicEncrypt','privateEncrypt','publicDecrypt','privateDecrypt','createCipheriv','createDecipheriv','generateKey','generateKeySync','generateKeyPair','generateKeyPairSync','createPublicKey','createPrivateKey','createSecretKey','encapsulate','decapsulate']);
const receiverMethods={createHash:new Set(['update','digest']),createHmac:new Set(['update','digest']),createSign:new Set(['update','sign']),createVerify:new Set(['update','verify']),createCipheriv:new Set(['update','final']),createDecipheriv:new Set(['update','final'])};
const keys=(o,allowed)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===allowed.length&&allowed.every(k=>Object.hasOwn(o,k));
const isToken=s=>typeof s==='string'&&s.length<=128&&/^[\p{ID_Start}_$][\p{ID_Continue}_$\u200c\u200d]*$/u.test(s);
const noProof=reason=>({qualification:'unresolved',origin:'none',canonicalModuleSpecifier:null,lexicalBinding:null,api:null,definition:null,receiver:null,invalidationReason:reason,authenticatedAuthority:'not-established'});
// Manifest is deliberately merely an asserted enrollment of exact copied
// source bytes. It cannot assert provider/package identity or runtime tier.
export function validateAuthorityEnrollment(entries,manifest){
 if(!Array.isArray(entries)||entries.length<1||entries.length>128)throw Error('invalid-authority-admission');
 let totalBytes=0;const paths=new Set();
 for(const e of entries){
  if(!e||typeof e.path!=='string'||!e.path||e.path.length>1024||/[\\:\0]/.test(e.path)||e.path.split('/').some(x=>!x||x==='.'||x==='..')||typeof e.source!=='string'||paths.has(e.path.toLowerCase()))throw Error('invalid-authority-admission');
  const n=Buffer.byteLength(e.source,'utf8');if(n>1024*1024||(totalBytes+=n)>16*1024*1024)throw Error('authority-admission-limit');paths.add(e.path.toLowerCase());
 }
 if(manifest===undefined)return new Map(entries.map(e=>[e.path,'not-supplied']));
 if(!keys(manifest,['version','files'])||manifest.version!==1||!Array.isArray(manifest.files)||manifest.files.length!==entries.length||manifest.files.length<1||manifest.files.length>128)throw Error('invalid-authority-enrollment');
 const expected=new Map(entries.map(e=>[e.path,hash(e.source)])),seen=new Set(),out=new Map();
 for(const f of manifest.files){
  if(!keys(f,['path','sha256','claim'])||typeof f.path!=='string'||f.claim!=='source-copy'||typeof f.sha256!=='string'||!(/^[a-f0-9]{64}$/.test(f.sha256))||seen.has(f.path.toLowerCase())||expected.get(f.path)!==f.sha256)throw Error('authority-enrollment-mismatch');
  seen.add(f.path.toLowerCase());out.set(f.path,'asserted-content-match');
 }
 if(out.size!==expected.size)throw Error('authority-enrollment-mismatch');
 return out;
}
function indexPoints(s){
 const d=new Uint32Array(s.length+1);let cp=0;
 for(let i=0;i<s.length;){const width=s.codePointAt(i)>65535?2:1;d[i]=cp;if(width===2)d[i+1]=cp;i+=width;d[i]=++cp;}
 return d;
}
async function proveEntry(e,f){
 const unresolved=reason=>f.facts.map(x=>({id:x.id,proof:noProof(reason)}));
 if(!['javascript','typescript'].includes(f.language))return unresolved('not-js');
 if(!f.facts.length)return [];
 if(Buffer.byteLength(e.source,'utf8')>512*1024)return unresolved('budget');
 let ts;try{const m=await import('typescript');ts=m.default??m;}catch{return unresolved('parser-unavailable');}
 const name=f.language==='typescript'?'source.ts':'source.js';
 const sf=ts.createSourceFile(name,e.source,ts.ScriptTarget.Latest,true,f.language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
 if(sf.parseDiagnostics.length)return unresolved('syntax-error');
 const nodes=[],queue=[[sf,0]];while(queue.length){const [n,depth]=queue.pop();if(nodes.length>=50000||depth>128)return unresolved('budget');nodes.push(n);const children=[];ts.forEachChild(n,x=>{children.push(x);});for(let i=children.length-1;i>=0;i--)queue.push([children[i],depth+1]);}
 const opts={allowJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
 const host={...ts.createCompilerHost(opts),getSourceFile:n=>n===name?sf:undefined,fileExists:n=>n===name,readFile:n=>n===name?e.source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
 let checker;try{const program=ts.createProgram([name],opts,host);if(program.getSyntacticDiagnostics(sf).length)return unresolved('syntax-error');checker=program.getTypeChecker();}catch{return unresolved('parser-unavailable');}
 const calls=new Map(),refs=new Map(),cp=indexPoints(e.source),nativePublicSpans=new Set(f.facts.filter(x=>x.provider==='node:crypto').map(x=>x.start+':'+x.end));
 const loc=n=>({start:cp[n.getStart(sf)],end:cp[n.end]});
 const symbol=n=>checker.getSymbolAtLocation(n);
 const transparent=n=>ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n)||ts.isTypeAssertionExpression(n);
 const unwrap=n=>{let d=0;while(n&&transparent(n)&&d++<12)n=n.expression;return n&&transparent(n)?null:n;};
 const around=n=>{let d=0;while(n?.parent&&transparent(n.parent)&&n.parent.expression===n&&d++<12)n=n.parent;return n;};
 const member=n=>ts.isPropertyAccessExpression(n)&&!ts.isOptionalChain(n)?n.name.text:ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n)&&ts.isStringLiteral(n.argumentExpression)?n.argumentExpression.text:null;
 function isWrite(n){
  // Follow only assignment-target shapes. This catches a destructured
  // property write or for-of/in target, not a read used as a normal argument.
  for(let x=n,depth=0;x&&x.parent&&depth<16;depth++){
   const p=x.parent;
   if(ts.isBinaryExpression(p)&&p.left===x&&p.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&p.operatorToken.kind<=ts.SyntaxKind.LastAssignment||ts.isDeleteExpression(p)&&p.expression===x||((ts.isPrefixUnaryExpression(p)||ts.isPostfixUnaryExpression(p))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(p.operator))||((ts.isForOfStatement(p)||ts.isForInStatement(p))&&p.initializer===x))return true;
   if(transparent(p)&&p.expression===x||(ts.isPropertyAccessExpression(p)||ts.isElementAccessExpression(p))&&p.expression===x||ts.isArrayLiteralExpression(p)||ts.isObjectLiteralExpression(p)||ts.isPropertyAssignment(p)&&p.initializer===x||(ts.isSpreadElement(p)||ts.isSpreadAssignment(p))&&p.expression===x||ts.isShorthandPropertyAssignment(p)){x=p;continue;}
   return false;
  }
  return false;
 }
 function unit(n){for(let p=n;p;p=p.parent)if(ts.isFunctionLike(p)||ts.isSourceFile(p))return p;return sf;}
 for(const n of nodes){if(ts.isIdentifier(n)){const k=ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):symbol(n);if(k){if(!refs.has(k))refs.set(k,[]);refs.get(k).push(n);}}
  if(ts.isCallExpression(n)&&!ts.isOptionalChain(n)){const k=n.getStart(sf)+':'+n.end;if(calls.has(k))calls.set(k,null);else calls.set(k,n);}
 }
 // Reject all global dynamic scope or global require mutation. Scope-wide
 // barriers withdraw provenance only, never establish it.
 const globalId=(n,key)=>n&&ts.isIdentifier(n)&&n.text===key&&!symbol(n)?.declarations?.length;
 const dynamicMember=n=>{if(!n)return null;if(ts.isPropertyAccessExpression(n))return {base:unwrap(n.expression),name:n.name.text};if(ts.isElementAccessExpression(n)&&ts.isStringLiteral(n.argumentExpression))return {base:unwrap(n.expression),name:n.argumentExpression.text};return null;};
 const unsafeGlobal=n=>{const m=dynamicMember(n);if(m&&globalId(m.base,'globalThis')&&m.name==='eval')return true;const mockGlobals=['jest','vi'],mockMembers=['mock','doMock','unstable_mockModule'];if(m&&mockGlobals.some(g=>globalId(m.base,g))&&mockMembers.includes(m.name)){const x=around(n),p=x.parent;if(!p||!ts.isCallExpression(p)||p.expression!==x||ts.isOptionalChain(p))return true;const arg=p.arguments[0];if(!arg||!ts.isStringLiteral(arg)||publicSpec(arg.text))return true;}if(ts.isIdentifier(n)&&mockGlobals.some(g=>globalId(n,g))){const p=around(n).parent,q=dynamicMember(p);return !(q&&q.base===n)&&!(p&&ts.isPropertyAccessExpression(p)&&p.name===n);}return false;};
 const requireUnsafe=nodes.some(n=>unsafeGlobal(n)||ts.isWithStatement(n)||ts.isIdentifier(n)&&n.text==='eval'&&!symbol(n)?.declarations?.length&&(!ts.isPropertyAccessExpression(n.parent)||n.parent.expression===n||ts.isIdentifier(n.parent.expression)&&n.parent.expression.text==='globalThis'&&!symbol(n.parent.expression)?.declarations?.length)||ts.isIdentifier(n)&&n.text==='require'&&!symbol(n)?.declarations?.length&&isWrite(n));
 const constDecl=d=>d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)&&(d.parent.flags&ts.NodeFlags.Const)!==0;
 const safeConst=d=>constDecl(d)&&ts.isIdentifier(d.name)&&d.initializer&&!d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword);
 const directCallUse=x=>{x=around(x);const p=x?.parent;return p&&ts.isCallExpression(p)&&p.expression===x&&!ts.isOptionalChain(p)&&!p.arguments.some(ts.isSpreadElement);};
 const memo=new Map();
 function closedCallable(k,depth=0,active=new Set()){
  if(!k||depth>8||active.has(k))return false;const ds=k.declarations,all=refs.get(k)??[];if(ds?.length!==1||all.length>256)return false;
  if(memo.has(k))return memo.get(k);const d=ds[0],next=new Set(active);next.add(k);
  let safe=true;for(const ref of all){if(ref===d.name)continue;if(isWrite(ref)){safe=false;break;}const n=around(ref),p=n?.parent;
   if(directCallUse(n))continue;
   if(p&&safeConst(p)&&p.initializer===n&&closedCallable(symbol(p.name),depth+1,next))continue;
   safe=false;break;
  }memo.set(k,safe);return safe;
 };
 const requireOf=n=>{n=unwrap(n);return !requireUnsafe&&n&&ts.isCallExpression(n)&&!ts.isOptionalChain(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='require'&&!symbol(n.expression)?.declarations?.length&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0])&&publicSpec(n.arguments[0].text);};
 function binding(n){
  n=unwrap(n);if(!n||!ts.isIdentifier(n)||!isToken(n.text))return null;
  const k=symbol(n),d=k?.declarations;if(d?.length!==1)return null;const x=d[0];let origin,method=null,node=x,namespace=false;
  if(ts.isNamespaceImport(x)){if(x.parent.isTypeOnly||!publicSpec(x.parent.parent.moduleSpecifier?.text))return null;origin='esm-namespace';namespace=true;node=x.parent.parent;}
  else if(ts.isImportSpecifier(x)){if(x.isTypeOnly||x.parent.parent.isTypeOnly||!publicSpec(x.parent.parent.parent.moduleSpecifier?.text))return null;origin='esm-named';method=(x.propertyName??x.name).text;node=x.parent.parent.parent;}
  else if(ts.isImportClause(x)){if(x.isTypeOnly||!publicSpec(x.parent.moduleSpecifier?.text))return null;origin='esm-default';namespace=true;node=x.parent;}
  else if(constDecl(x)&&requireOf(x.initializer)&&x.getStart(sf)<n.getStart(sf)){origin='commonjs-namespace';namespace=true;}
  else if(ts.isBindingElement(x)&&ts.isObjectBindingPattern(x.parent)&&constDecl(x.parent.parent)&&!x.dotDotDotToken&&!x.initializer&&requireOf(x.parent.parent.initializer)&&x.getStart(sf)<n.getStart(sf)){const pn=x.propertyName??x.name;if(!(ts.isIdentifier(pn)||ts.isStringLiteral(pn)))return null;origin='commonjs-named';method=pn.text;node=x.parent.parent;}
  else return null;
  const all=refs.get(k)??[],declName=x.name;if(all.length>256)return {unsafe:true,reason:'budget'};
  if(!namespace&&!closedCallable(k))return {unsafe:true,reason:'provider-write-or-escape'};
  if(namespace)for(const ref of all){
   if(ref===declName)continue;
   if(isWrite(ref))return {unsafe:true,reason:'provider-write-or-escape'};
   const expr=around(ref),p=expr?.parent,m=p&&p.expression===expr?member(p):null;
   if(m===null||isWrite(p)||['__proto__','prototype','constructor'].includes(m))return {unsafe:true,reason:'provider-write-or-escape'};
   if(directCallUse(p))continue;
   const q=around(p),def=q.parent;
   if(def&&safeConst(def)&&def.initializer===q&&publicMethods.has(m)&&closedCallable(symbol(def.name)))continue;
   return {unsafe:true,reason:'provider-write-or-escape'};
  }
  return {origin,method,namespace,lexicalBinding:n.text,definition:loc(node),key:k};
 }
 function direct(expr,depth=0,active=new Set()){
  expr=unwrap(expr);if(depth>8||!expr||ts.isOptionalChain(expr))return null;
  if(ts.isIdentifier(expr)){
   const b=binding(expr);if(b?.unsafe)return b;if(b&&!b.namespace&&publicMethods.has(b.method))return {...b,api:b.method};
   const k=symbol(expr),ds=k?.declarations,d=ds?.length===1?ds[0]:null;
   if(!b&&safeConst(d)&&d.end<expr.getStart(sf)&&!active.has(k)&&closedCallable(k)){
    const next=new Set(active);next.add(k);return direct(d.initializer,depth+1,next);
   }
   return null;
  }
  const m=member(expr);if(m===null||!publicMethods.has(m))return null;
  const b=binding(expr.expression);return b?.unsafe?b:b?.namespace?{...b,api:m}:null;
 }
 function receiver(call){
  const expr=unwrap(call.expression);if(!expr)return null;const m=member(expr);if(m===null)return null;
  const owner=unwrap(expr.expression);if(!owner||!ts.isIdentifier(owner)||!isToken(owner.text))return null;
  const k=symbol(owner),decl=k?.declarations;if(decl?.length!==1||!constDecl(decl[0]))return null;const d=decl[0],ctor=unwrap(d.initializer);
  if(!ctor||!ts.isCallExpression(ctor)||ts.isOptionalChain(ctor)||ctor.getStart(sf)>=call.getStart(sf)||unit(ctor)!==unit(call))return null;
  const b=direct(ctor.expression);if(b?.unsafe)return b;
  if(!b||!receiverMethods[b.api]?.has(m))return null;
  // Require an actual native constructor operation at the exact span.
  const start=cp[ctor.getStart(sf)],end=cp[ctor.end];
  if(!nativePublicSpans.has(start+':'+end))return null;
  const all=refs.get(k)??[];if(all.length>256)return {unsafe:true,reason:'budget'};
  for(const ref of all){if(ref===d.name)continue;const q=around(ref),p=q.parent,method=member(p);if(isWrite(ref)||!p||p.expression!==q||method===null||!receiverMethods[b.api].has(method)||isWrite(p)||!directCallUse(p)||unit(p)!==unit(call))return {unsafe:true,reason:'receiver-write-or-escape'};}
  return {...b,api:m,receiver:{lexicalBinding:owner.text,constructorApi:b.api,definition:loc(ctor)}};
 }
 return f.facts.map(x=>{
  if(x.provider.startsWith('internal/crypto/'))return {id:x.id,proof:noProof('literal-internal-request-only')};
  if(x.provider!=='node:crypto')return {id:x.id,proof:noProof('unsupported-provider')};
  const k=x.coordinates.operation.start.utf16+':'+x.coordinates.operation.end.utf16,call=calls.get(k);
  if(!call||call.arguments.some(ts.isSpreadElement))return{id:x.id,proof:noProof('not-exact-public-call')};
  let b=direct(call.expression);if(!b)b=receiver(call);
  if(!b||b.unsafe||requireUnsafe)return{id:x.id,proof:noProof(b?.reason??(requireUnsafe?'provider-write-or-escape':'unproved-binding'))};
  return {id:x.id,proof:{qualification:b.receiver?'public-const-receiver':'public-lexical',origin:b.origin,canonicalModuleSpecifier:'node:crypto',lexicalBinding:b.lexicalBinding,api:b.api,definition:b.definition,receiver:b.receiver??null,invalidationReason:null,authenticatedAuthority:'not-established'}};
 });
}
export async function collectAuthorityFacts(entries,options={}){
 const {manifest,...scan}=options;
 // Capture only known admitted fields before asynchronous parser work;
 // callers cannot swap entries or claim a changed byte sequence later.
 if(!Array.isArray(entries)||entries.length<1||entries.length>128)throw Error('invalid-authority-admission');
 const snapshot=entries.map(e=>e&&Object.freeze({id:e.id,path:e.path,source:e.source,language:e.language,group:e.group}));
 const enrollment=validateAuthorityEnrollment(snapshot,manifest);
 const report=await collectPrecisionFacts(snapshot,scan),input=new Map(snapshot.map(e=>[e.id,e])),files=[];
 for(const f of report.files){
  const e=input.get(f.id);if(!e||hash(e.source)!==f.sha256)throw Error('source-identity');
  const facts=await proveEntry(e,f);
  if(facts.length!==f.facts.length||new Set(facts.map(x=>x.id)).size!==facts.length)throw Error('authority-fact-mismatch');
  files.push({id:f.id,sourceSha256:f.sha256,enrollment:enrollment.get(f.path),facts});
 }
 const result=deepFreeze({version:3,mode:report.mode,scope:'local-source-authority',precision:report,files,authenticatedAuthority:'not-established'});
 generatedReports.add(result);
 return result;
}
function validSpan(s){return keys(s,['start','end'])&&Number.isSafeInteger(s.start)&&Number.isSafeInteger(s.end)&&s.start>=0&&s.end>s.start;}
function assertProof(p){
 if(!keys(p,['qualification','origin','canonicalModuleSpecifier','lexicalBinding','api','definition','receiver','invalidationReason','authenticatedAuthority'])||!qualifications.has(p.qualification)||!origins.has(p.origin)||p.authenticatedAuthority!=='not-established')throw Error('invalid-authority-proof');
 if(p.qualification==='unresolved'){
  if(p.origin!=='none'||p.canonicalModuleSpecifier!==null||p.lexicalBinding!==null||p.api!==null||p.definition!==null||p.receiver!==null||!reasons.has(p.invalidationReason))throw Error('invalid-unresolved-proof');
 }else{
  if(p.origin==='none'||p.canonicalModuleSpecifier!=='node:crypto'||!isToken(p.lexicalBinding)||!validSpan(p.definition)||p.invalidationReason!==null||typeof p.api!=='string'||!(publicMethods.has(p.api)||Object.values(receiverMethods).some(s=>s.has(p.api))))throw Error('invalid-public-proof');
  if(p.qualification==='public-lexical'){if(p.receiver!==null||!publicMethods.has(p.api))throw Error('invalid-public-proof');}
  else if(!keys(p.receiver,['lexicalBinding','constructorApi','definition'])||!isToken(p.receiver.lexicalBinding)||!receiverMethods[p.receiver.constructorApi]?.has(p.api)||!validSpan(p.receiver.definition))throw Error('invalid-receiver-proof');
 }
}
export function restrictAuthorityReport(r){
 if(!generatedReports.has(r)||r?.version!==3||r.scope!=='local-source-authority'||r.authenticatedAuthority!=='not-established'||!Array.isArray(r.files)||r.mode!==r.precision?.mode)throw Error('invalid-authority-report');
 const precision=restrictPrecisionReport(r.precision),fs=new Map(r.precision.files.map(f=>[f.id,f])),seen=new Set(),enrollment={'not-supplied':0,'asserted-content-match':0},groups=new Map();
 for(const f of r.files){
  const origin=fs.get(f.id);if(!origin||seen.has(f.id)||f.sourceSha256!==origin.sha256||!Object.hasOwn(enrollment,f.enrollment)||!Array.isArray(f.facts)||f.facts.length!==origin.facts.length)throw Error('invalid-authority-file');
  seen.add(f.id);enrollment[f.enrollment]++;const ids=new Map(origin.facts.map(x=>[x.id,x])),sub=new Set();
  for(const o of f.facts){const actual=ids.get(o.id);if(!actual||sub.has(o.id))throw Error('invalid-authority-identity');sub.add(o.id);assertProof(o.proof);if(o.proof.qualification!=='unresolved'&&actual.provider!=='node:crypto')throw Error('contradictory-authority-provider');
   const k=JSON.stringify([origin.language,o.proof.qualification,o.proof.invalidationReason]);groups.set(k,(groups.get(k)??0)+1);}
 }
 if(seen.size!==fs.size)throw Error('missing-authority-file');
 return {version:3,mode:r.mode,scope:'restricted-source-authority',precision,enrollment,groups:[...groups].sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0).map(([k,count])=>{const [language,qualification,invalidationReason]=JSON.parse(k);return{language,qualification,invalidationReason,count};}),authenticatedAuthority:'not-established'};
}

// Local JOSE policy syntax. No library/package provenance is inferred. A
// cryptographic string alone, or a receiver property name alone, cannot establish
// a policy. Closed literal collections must participate in a structural guard
// or bounded default-assignment; otherwise abstain. Calls/assignments here are
// syntactic observations, not effective values, runtime enforcement or ratings.
import ts from 'typescript';
const JOSE=new Set(['HS256','HS384','HS512','RS256','RS384','RS512','PS256','PS384','PS512','ES256','ES256K','ES384','ES512','EdDSA','none']);
const CURVES=new Set(['prime256v1','secp256r1','P-256','secp384r1','P-384','secp521r1','P-521','secp256k1','Ed25519','Ed448']);
const KEYTYPES=new Set(['rsa','rsa-pss','ec','ed25519','ed448','secret','oct','OKP','RSA','EC','x25519','x448']);
const DEPTH=8, MAX_POLICIES=128, MAX_REFS=256, MAX_ITEMS=64, MAX_WALK=200000;
const lit=n=>n&&(ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n))?n.text:null;
const prop=n=>n&&ts.isPropertyAccessExpression(n)&&!ts.isOptionalChain(n)?n.name.text:
 n&&ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n)?lit(n.argumentExpression):null;
const receiver=n=>n&&(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n))?n.expression:null;
const eq=n=>ts.isBinaryExpression(n)&&[ts.SyntaxKind.EqualsEqualsToken,ts.SyntaxKind.EqualsEqualsEqualsToken,ts.SyntaxKind.ExclamationEqualsToken,ts.SyntaxKind.ExclamationEqualsEqualsToken].includes(n.operatorToken.kind);
const assignment=n=>ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken;
const unit=n=>{for(let p=n;p;p=p.parent)if(ts.isSourceFile(p)||ts.isFunctionLike(p))return p;return null;};
const loop=n=>{for(let p=n;p&&p!==unit(n);p=p.parent)if(ts.isForStatement(p)||ts.isForInStatement(p)||ts.isForOfStatement(p)||ts.isWhileStatement(p)||ts.isDoStatement(p))return true;return false;};
function collect(nodes){
 const d=new Map();
 for(const n of nodes)if(ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.initializer)d.set(n,n.initializer);
 return d;
}
function arrayPolicy(n){
 if(!n||!ts.isArrayLiteralExpression(n)||!n.elements.length||n.elements.length>MAX_ITEMS)return false;
 // A known JOSE literal array is only a *candidate* until a structural guard,
 // default use or validated map context is observed.
 return n.elements.every(x=>JOSE.has(lit(x)))&&new Set(n.elements.map(lit)).size===n.elements.length;
}
function collection(n){
 if(arrayPolicy(n))return 'allowlist';
 if(!n||!ts.isObjectLiteralExpression(n)||!n.properties.length||n.properties.length>MAX_ITEMS)return null;
 let kind=null;const seen=new Set();
 for(const p of n.properties){
  if(!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name))return null;
  const k=p.name.text;
  if(typeof k!=='string'||seen.has(k)||k==='__proto__')return null;seen.add(k);
  const q=KEYTYPES.has(k)&&arrayPolicy(p.initializer)?'allowlist-map':JOSE.has(k)&&CURVES.has(lit(p.initializer))?'curve-map':null;
  if(!q||kind&&kind!==q)return null;kind=q;
 }
 return kind;
}
function abruptGuard(n){
 let budget=64,todo=[n];while(todo.length&&--budget>=0){const x=todo.pop();
  if(ts.isThrowStatement(x)||ts.isReturnStatement(x))return true;
  if(ts.isFunctionLike(x))continue;
  if(ts.isBlock(x)||ts.isIfStatement(x))ts.forEachChild(x,c=>{todo.push(c);});
 }
 return false;
}
function negativeMembership(n){
 // Keep the exact check syntax distinct from enforcement; accepted guard
 // geometry includes !membership, comparison with a boolean or -1 and
 // compound conditions in the same if expression.
 let p=n;
 for(let d=0;p?.parent&&d<DEPTH;d++){
  const q=p.parent;
  if(ts.isIfStatement(q)&&q.expression===p&&abruptGuard(q.thenStatement))return q;
  if(ts.isParenthesizedExpression(q)&&q.expression===p||ts.isPrefixUnaryExpression(q)&&q.operator===ts.SyntaxKind.ExclamationToken&&q.operand===p){p=q;continue;}
  if(ts.isBinaryExpression(q)){
   const k=q.operatorToken.kind, other=q.left===p?q.right:q.right===p?q.left:null;
   if(!other)return null;
   if(k===ts.SyntaxKind.AmpersandAmpersandToken||k===ts.SyntaxKind.BarBarToken){p=q;continue;}
   if(eq(q)&&(other.kind===ts.SyntaxKind.FalseKeyword||other.kind===ts.SyntaxKind.TrueKeyword||
     ts.isPrefixUnaryExpression(other)&&other.operator===ts.SyntaxKind.MinusToken&&ts.isNumericLiteral(other.operand)&&other.operand.text==='1')){p=q;continue;}
  }
  return null;
 }
 return null;
}
function guardContains(n,sub,depth=0){
 if(!n||depth>DEPTH)return false;
 if(n===sub)return true;
 if(ts.isParenthesizedExpression(n)||ts.isPrefixUnaryExpression(n)&&n.operator===ts.SyntaxKind.ExclamationToken)return guardContains(n.expression??n.operand,sub,depth+1);
 if(ts.isBinaryExpression(n)&&[ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken].includes(n.operatorToken.kind))return guardContains(n.left,sub,depth+1)||guardContains(n.right,sub,depth+1);
 return false;
}

export function scanPolicySyntax(ctx){
 const {sf,nodes,symbol,declaration,constDecl,references,precedes,unwrap,writeOf,start,end,anchor,nativeBySpan,limit,reasons}=ctx;
 const out=[],keys=new Set();
 if(limit<=0){reasons.add('fact-cap');return out;}
 const locals=collect(nodes),candidates=new Map(),helpers=new Map();
 let fuel=MAX_WALK;
 const tick=()=>--fuel>=0;
 const rootIds=new Map();
 const lexicalRoot=n=>{n=unwrap(n);const parts=[];
  for(let i=0;n&&i<DEPTH;i++){
   if(ts.isIdentifier(n)){
    const d=declaration(n),s=symbol(n);if(!d||!s)return null;
    if(!rootIds.has(s))rootIds.set(s,rootIds.size+1);
    return JSON.stringify([rootIds.get(s),...parts.reverse()]);
   }
   const k=prop(n);if(k===null||k===undefined)return null;
   parts.push(k);n=unwrap(receiver(n));
  }
  return null;
 };
 // Named local ESM export specifiers can have a distinct checker alias
 // symbol from the declaration. Reject syntactic top-level exports explicitly
 // (including a renamed local export), rather than trusting the reference index.
 function exportedConst(d){
  if(!d||!ts.isVariableDeclaration(d)||!ts.isIdentifier(d.name)||!ts.isVariableStatement(d.parent?.parent)||d.parent.parent.parent!==sf)return false;
  if(d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return true;
  return sf.statements.some(st=>ts.isExportDeclaration(st)&&!st.moduleSpecifier&&!st.isTypeOnly&&
    st.exportClause&&ts.isNamedExports(st.exportClause)&&st.exportClause.elements.some(e=>!e.isTypeOnly&&(e.propertyName??e.name).text===d.name.text)||
    ts.isExportAssignment(st)&&!st.isExportEquals&&ts.isIdentifier(st.expression)&&st.expression.text===d.name.text);
 }
 const immutable=n=>{const s=symbol(n),rs=references.get(s)??[];return s&&rs.length<=MAX_REFS&&!rs.some(r=>writeOf(r));};
 // A declaration in a switch clause need not dominate the whole function.
 // It does dominate a later statement in that same clause when the const
 // declaration is a direct clause statement. Do not cross a case label,
 // branch-local declaration, function boundary, or an earlier use. This
 // only proves lexical source configuration, not runtime reachability.
 function policyPrecedes(d,n){
  if(precedes(d,n))return true;
  if(!d||!n||unit(d)!==unit(n)||d.end>=n.getStart(sf)||!constDecl(d))return false;
  const st=d.parent?.parent,clause=st?.parent;
  if(!st||!ts.isVariableStatement(st)||!clause||!(ts.isCaseClause(clause)||ts.isDefaultClause(clause)))return false;
  let next=n;
  for(let i=0;next?.parent&&next.parent!==clause&&i<DEPTH;i++)next=next.parent;
  if(next?.parent!==clause)return false;
  const a=clause.statements.indexOf(st),b=clause.statements.indexOf(next);
  return a>=0&&b>a;
 }
 const byUnit=new Map(),cryptoUnits=new Set(),envelopes=new Map();
 for(const n of nodes){
  const u=unit(n);
  if(!byUnit.has(u))byUnit.set(u,[]);
  byUnit.get(u).push(n);
  if(ts.isCallExpression(n)){
   const a=anchor(n.expression);
   if(a){
    const f=nativeBySpan.get([start(n),end(n),start(a),end(a)].join(':'));
    if(f&&['jws','jsonwebtoken','jose'].includes(f.provider)&&['verification','signing'].includes(f.operation))cryptoUnits.add(u);
   }
  }
  const k=prop(n);
  if(['header','protected','payload','signature'].includes(k)){
   const r=lexicalRoot(receiver(n));
   if(r){
    let entries=envelopes.get(u);if(!entries)envelopes.set(u,entries=new Map());
    if(!entries.has(r))entries.set(r,new Set());
    entries.get(r).add(k);
   }
  }
 }
 const strongEnvelope=u=>[...(envelopes.get(u)?.values()??[])].some(s=>s.size>=3&&(s.has('header')||s.has('protected'))&&(s.has('signature')||s.has('payload')));
 function propertyOrigin(n,field,depth=0){
  n=unwrap(n);if(!n||depth>DEPTH)return null;
  if(prop(n)===field&&lexicalRoot(receiver(n)))return receiver(n);
  if(!ts.isIdentifier(n)||!immutable(n))return null;
  const d=declaration(n);if(!d)return null;
  if(constDecl(d)&&policyPrecedes(d,n))return propertyOrigin(d.initializer,field,depth+1);
  if(ts.isBindingElement(d)&&!d.initializer&&!d.dotDotDotToken&&ts.isObjectBindingPattern(d.parent)&&
     (d.propertyName??d.name).text===field&&ts.isVariableDeclaration(d.parent.parent)){
   const vd=d.parent.parent;
   if(ts.isVariableDeclarationList(vd.parent)&&(vd.parent.flags&ts.NodeFlags.Const)!==0&&vd.initializer&&precedes(vd,n)&&lexicalRoot(vd.initializer))return vd.initializer;
  }
  return null;
 }
 function sourceAlgorithm(n){
  const origin=propertyOrigin(n,'alg');
  if(!origin)return false;
  const d=ts.isIdentifier(unwrap(origin))?declaration(unwrap(origin)):null;
  if(d&&constDecl(d)&&ts.isObjectLiteralExpression(unwrap(d.initializer)??d.initializer)){
   // A locally fabricated literal {alg: ...} is not a header proof. For
   // merged headers both constituents must be structurally present as spreads.
   const o=unwrap(d.initializer);if(o.properties.filter(ts.isSpreadAssignment).length<2)return false;
  }
  return true;
 }
 function algorithmGuard(n,u){
  const expr=unwrap(n);if(!expr)return false;
  const s=ts.isIdentifier(expr)?symbol(expr):null,root=lexicalRoot(expr);
  let checked=0;
  for(const x of byUnit.get(u)??[]){
   if(!tick()||++checked>MAX_WALK){reasons.add('object-budget');return false;}
   if(!eq(x)||!negativeMembership(x))continue;
   for(const [a,b]of [[unwrap(x.left),unwrap(x.right)],[unwrap(x.right),unwrap(x.left)]]){
    if(!a||!ts.isTypeOfExpression(a)||lit(b)!=='string')continue;
    const v=unwrap(a.expression);
    if(s&&ts.isIdentifier(v)&&symbol(v)===s||root&&lexicalRoot(v)===root)return true;
   }
  }
  return false;
 }

 function lookup(n,use,depth=0,active=new Set()){
  // Resolve closed literal collection, an immutable local alias or an index
  // from a closed type-to-algorithm map. No dynamic field value is recovered.
  n=unwrap(n);
  if(!n||depth>DEPTH||!tick())return null;
  if(ts.isIdentifier(n)){
   const d=declaration(n),s=symbol(n);
   if(!d||active.has(s)||!constDecl(d)||!immutable(n))return null;
   // Parent source-unit constants may be referenced inside a function; source
   // declaration validity (not invocation ordering) is the claimed evidence.
   if(unit(d)===unit(n)&&!policyPrecedes(d,n))return null;
   if(unit(d)!==unit(n)&&unit(d)!==sf)return null;
   if(candidates.has(s))return {policy:s,kind:candidates.get(s).kind};
   if(helpers.has(s)&&precedes(d,n))return {helper:s,kind:'helper'};
   const next=new Set(active);next.add(s);return lookup(d.initializer,use,depth+1,next);
  }
  if(ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n)){
   const v=lookup(n.expression,use,depth+1,active);
   // Index semantics on literal bounded maps are not resolved: only their
   // source relationship is established. Lookup may be undefined.
   if(v?.kind==='allowlist-map'&&propertyOrigin(n.argumentExpression,'asymmetricKeyType'))return {...v,kind:'selected-allowlist',selected:n};
   if(v?.kind==='curve-map')return {...v,kind:'selected-curve',selected:n};
  }
  return null;
 }
 function relativeImport(n,depth=0){
  n=unwrap(n);if(!n||depth>DEPTH)return false;
  if(ts.isPropertyAccessExpression(n)&&!ts.isOptionalChain(n))return relativeImport(n.expression,depth+1);
  if(!ts.isIdentifier(n))return false;
  const d=declaration(n);if(!d||!immutable(n))return false;
  const spec=d&&ts.isImportClause(d)?d.parent.moduleSpecifier:
    d&&ts.isImportSpecifier(d)?d.parent.parent.parent.moduleSpecifier:
    d&&ts.isNamespaceImport(d)?d.parent.parent.moduleSpecifier:null;
  const text=lit(spec);
  if(d&&((ts.isImportSpecifier(d)&&(d.isTypeOnly||d.parent.parent.isTypeOnly))||(ts.isNamespaceImport(d)&&d.parent.isTypeOnly)||(ts.isImportClause(d)&&d.isTypeOnly)))return false;
  if(text!==null)return /^(?:\.\.?\/)[^\0\\:]+$/.test(text);
  if(constDecl(d)&&precedes(d,n)){
   const q=unwrap(d.initializer);
   // CommonJS literal relative requests, not dynamic selector guesses.
   if(q&&ts.isCallExpression(q)&&ts.isIdentifier(q.expression)&&q.expression.text==='require'&&!declaration(q.expression)&&q.arguments.length===1){
    const value=lit(q.arguments[0]);return value!==null&&/^(?:\.\.?\/)[^\0\\:]+$/.test(value);
   }
   return relativeImport(q,depth+1);
  }
  return false;
 }
 for(const [d,value]of locals){
  if(!constDecl(d)||!immutable(d.name)||exportedConst(d))continue;
  const s=symbol(d.name),n=unwrap(value),kind=collection(n);
  if(kind){
   if(candidates.size>=MAX_POLICIES){reasons.add('object-budget');break;}
   candidates.set(s,{d,n,kind,used:false,escaped:false});continue;
  }
  const guarded=n&&ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.AmpersandAmpersandToken;
  const call=guarded?unwrap(n.right):n;
  if(!call||!ts.isCallExpression(call)||ts.isOptionalChain(call)||call.arguments.some(ts.isSpreadElement)||!relativeImport(call.expression))continue;
  const optionArgs=call.arguments.filter(a=>prop(unwrap(a))==='algorithms'&&lexicalRoot(receiver(unwrap(a))));
  if(optionArgs.length===1&&(!guarded||lexicalRoot(unwrap(n.left))===lexicalRoot(receiver(unwrap(optionArgs[0])))))helpers.set(s,{d,call,arg:optionArgs[0],used:false,escaped:false});
 }
 const mutationSites=[],defaults=[],checks=[],registrations=[];
 const policyUses=new Map(),validOptions=new Map();
 function rememberUse(p,n){
  if(!p)return;const s=p.policy??p.helper;
  if(!policyUses.has(s))policyUses.set(s,new Set());policyUses.get(s).add(n);
 }
 // A closed literal list may be registered as the first argument of a
 // membership callback. Recognize the exact source module request and local
 // algorithm validator descriptor, not the external implementation or its
 // execution. No new provider/operation or key assurance is emitted.
 function ownLiteralFields(n){
  if(!n||!ts.isObjectLiteralExpression(n)||!n.properties.length||n.properties.length>MAX_ITEMS)return false;
  const seen=new Set();
  return n.properties.every(p=>{const name=p.name;
   if(!ts.isPropertyAssignment(p)||!name||ts.isComputedPropertyName(name)||!(ts.isIdentifier(name)||ts.isStringLiteral(name)))return false;
   const k=name.text;if(k==='__proto__'||seen.has(k))return false;seen.add(k);return true;
  });
 }
 const registrationProviderHazard=nodes.some(n=>ts.isWithStatement(n)||ts.isIdentifier(n)&&!declaration(n)&&['Function','Reflect','Proxy','eval','globalThis','global','window','self'].includes(n.text));
 // A registered collection remains closed only if the local descriptor
 // does not escape through an opaque caller or mutable alias. Permit an
 // unused source descriptor or a direct local read-only validator consumer.
 // The latter is a syntactic relationship, not evidence it executed.
 function descriptorReadOnly(d){
  if(!constDecl(d)||!immutable(d.name))return false;
  const rs=references.get(symbol(d.name))??[];if(rs.length>MAX_REFS)return false;
  let hasValidation=false;
  for(const r of rs){
   if(r===d.name)continue;
   const p=r.parent;
   if(ts.isPrefixUnaryExpression(p)&&p.operator===ts.SyntaxKind.ExclamationToken&&p.operand===r&&ts.isIfStatement(p.parent)&&p.parent.expression===p&&abruptGuard(p.parent.thenStatement))continue;
   if(!ts.isPropertyAccessExpression(p)||p.expression!==r||ts.isOptionalChain(p)||writeOf(p))return false;
   const q=p.parent;
   if(p.name.text==='isValid'&&q&&ts.isCallExpression(q)&&q.expression===p&&!ts.isOptionalChain(q)&&q.arguments.length===1&&!q.arguments.some(ts.isSpreadElement)){hasValidation=true;continue;}
   if(p.name.text==='message'&&q&&(ts.isNewExpression(q)||ts.isCallExpression(q))&&ts.isIdentifier(q.expression)&&q.expression.text==='Error'&&!declaration(q.expression)&&q.arguments?.length===1&&q.arguments[0]===p)continue;
   return false;
  }
  return hasValidation;
 }
 function localReadOnlyConsumer(call,arg){
  if(!call||!ts.isCallExpression(call)||ts.isOptionalChain(call)||!ts.isIdentifier(call.expression)||call.arguments.some(ts.isSpreadElement))return false;
  const d=declaration(call.expression),i=call.arguments.indexOf(arg);
  if(!d||!ts.isFunctionDeclaration(d)||!d.body||!immutable(call.expression)||d.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword||m.kind===ts.SyntaxKind.DeclareKeyword)||i<0)return false;
  const p=d.parameters[i];if(!p||!ts.isIdentifier(p.name)||p.dotDotDotToken||p.initializer||!immutable(p.name))return false;
  const rs=references.get(symbol(p.name))??[];if(rs.length<2||rs.length>MAX_REFS)return false;
  return rs.every(r=>{
   if(r===p.name)return true;
   const read=r.parent,alias=read?.parent;
   if(!read||!(ts.isElementAccessExpression(read)||ts.isPropertyAccessExpression(read))||read.expression!==r||ts.isOptionalChain(read)||writeOf(read)||!alias||!ts.isVariableDeclaration(alias)||alias.initializer!==read)return false;
   return descriptorReadOnly(alias);
  });
 }
 function closedRegistrationSchema(d){
  const rs=references.get(symbol(d.name))??[];
  return rs.length<=MAX_REFS&&rs.every(r=>r===d.name||localReadOnlyConsumer(r.parent,r));
 }
 function memberRegistration(n,ex,recv){
  if(registrationProviderHazard||!cryptoUnits.size||prop(ex)!=='bind'||n.arguments.length!==2||n.arguments[0].kind!==ts.SyntaxKind.NullKeyword)return null;
  const owner=unwrap(recv);
  if(!owner||!ts.isIdentifier(owner)||!immutable(owner))return null;
  const sym=symbol(owner),d=declaration(owner),rs=references.get(sym)??[];
  if(!d||!sym||!d.name||rs.length!==2||!rs.includes(d.name)||!rs.includes(owner))return null;
  let request=null;
  if(ts.isImportClause(d)&&!d.isTypeOnly&&ts.isImportDeclaration(d.parent))request=lit(d.parent.moduleSpecifier);
  else if(constDecl(d)&&policyPrecedes(d,owner)){
   const q=unwrap(d.initializer);
   if(q&&ts.isCallExpression(q)&&!ts.isOptionalChain(q)&&ts.isIdentifier(q.expression)&&q.expression.text==='require'&&!declaration(q.expression)&&q.arguments.length===1)request=lit(q.arguments[0]);
  }
  if(request!=='lodash.includes')return null;
  // Require a statically shaped algorithm validator registration. Merely
  // mentioning algorithm strings, passing a list to an arbitrary bind, or
  // a duplicate/spread/getter descriptor does not establish this role.
  const cb=n.parent,record=cb?.parent,field=record?.parent,schema=field?.parent,decl=schema?.parent;
  if(!cb||!ts.isPropertyAssignment(cb)||cb.initializer!==n||cb.name.text!=='isValid'||!ownLiteralFields(record)||
     !field||!ts.isPropertyAssignment(field)||field.initializer!==record||!['algorithm','algorithms'].includes(field.name.text)||!ownLiteralFields(schema)||
     !decl||!ts.isVariableDeclaration(decl)||decl.initializer!==schema||!constDecl(decl)||!immutable(decl.name)||exportedConst(decl)||!closedRegistrationSchema(decl))return null;
  const p=lookup(n.arguments[1],n);
  if(p?.kind!=='allowlist')return null;
  return p;
 }
 function knownReceiverHazard(n,depth=0,seen=new Set()){
  n=unwrap(n);if(!n||depth>DEPTH)return depth>DEPTH;
  if(ts.isIdentifier(n)){
   const d=declaration(n),s=symbol(n);
   if(!d||!s||seen.has(s))return false;
   if(ts.isVariableDeclaration(d)&&d.initializer&&d.getStart(sf)<n.getStart(sf)){
    const next=new Set(seen);next.add(s);return knownReceiverHazard(d.initializer,depth+1,next);
   }
   return false;
  }
  if(ts.isNewExpression(n)){
   const q=unwrap(n.expression);
   return ts.isIdentifier(q)&&q.text==='Proxy'||prop(q)==='Proxy';
  }
  if(ts.isObjectLiteralExpression(n))return n.properties.some(p=>ts.isGetAccessorDeclaration(p)||ts.isSetAccessorDeclaration(p)||ts.isSpreadAssignment(p)||p.name&&ts.isComputedPropertyName(p.name));
  const r=receiver(n);return r?knownReceiverHazard(r,depth+1,seen):false;
 }
 function sourceDefaultGuard(n,left){
  const root=lexicalRoot(receiver(left));if(!root||knownReceiverHazard(receiver(left))){reasons.add('ambiguous-option');return false;}
  let p=n;
  for(let i=0;p?.parent&&i<DEPTH;i++){
   const q=p.parent;
   if(ts.isFunctionLike(q)||ts.isSourceFile(q))return false;
   if(ts.isIfStatement(q)&&q.thenStatement===p){
    let test=unwrap(q.expression);
    if(test&&ts.isPrefixUnaryExpression(test)&&test.operator===ts.SyntaxKind.ExclamationToken){
     const v=unwrap(test.operand);
     if(prop(v)==='algorithms'&&lexicalRoot(receiver(v))===root)return true;
    }
    if(test&&eq(test)&&[ts.SyntaxKind.EqualsEqualsToken,ts.SyntaxKind.EqualsEqualsEqualsToken].includes(test.operatorToken.kind)){
     for(const [a,b]of [[unwrap(test.left),unwrap(test.right)],[unwrap(test.right),unwrap(test.left)]])
      if(prop(a)==='algorithms'&&lexicalRoot(receiver(a))===root&&b&&(b.kind===ts.SyntaxKind.NullKeyword||ts.isIdentifier(b)&&b.text==='undefined'&&!declaration(b)))return true;
    }
   }
   p=q;
  }
  return false;
 }
 for(const n of nodes){
  if(!tick())break;
  if(assignment(n)&&prop(unwrap(n.left))==='algorithms'&&sourceDefaultGuard(n,unwrap(n.left))&&cryptoUnits.has(unit(n))){
   const p=lookup(n.right,n);
   if(p&&(p.kind==='allowlist'||p.kind==='selected-allowlist')){
    const root=lexicalRoot(receiver(unwrap(n.left)));
    defaults.push({n,left:unwrap(n.left),p,root});rememberUse(p,n.right);
   }
  }
  if(!ts.isCallExpression(n)||ts.isOptionalChain(n)||!n.arguments.length||n.arguments.some(ts.isSpreadElement))continue;
  const ex=unwrap(n.expression),name=prop(ex),recv=receiver(ex);if(!recv)continue;
  if(name==='bind'){const p=memberRegistration(n,ex,recv);if(p){registrations.push({p});rememberUse(p,n.arguments[1]);}}
  if(['push','unshift','splice'].includes(name)){
   const p=lookup(recv,n);
   if(p?.kind==='allowlist'&&!loop(n)){
    const args=name==='splice'?n.arguments.slice(2):n.arguments;
    const first=unwrap(n.arguments[0]);
    const staticLength=prop(first)==='length'&&lexicalRoot(receiver(first))===lexicalRoot(recv);
    const validIndex=name!=='splice'||n.arguments.length>=3&&(ts.isNumericLiteral(first)||staticLength)&&ts.isNumericLiteral(n.arguments[1]);
    if(validIndex&&args.length&&args.every(x=>JOSE.has(lit(x)))){
     mutationSites.push({n,ex,p,args});rememberUse(p,recv);if(name==='splice'&&staticLength)rememberUse(p,first);
    }
   }
  }
  if(!['includes','indexOf','has'].includes(name)||n.arguments.length!==1||!negativeMembership(n))continue;
  const p=lookup(recv,n);
  if(p&&(p.kind==='allowlist'||p.kind==='selected-allowlist'||p.kind==='helper')){
   // For helper results the request has no known semantics. Require both
   // property-level algorithm candidate syntax and guarded membership.
   if(p.kind==='helper'){
    if(!sourceAlgorithm(n.arguments[0])||!algorithmGuard(n.arguments[0],unit(n))||!(cryptoUnits.has(unit(n))||strongEnvelope(unit(n))))continue;
   }else if(p.kind==='allowlist'&&(!cryptoUnits.has(unit(n))||!sourceAlgorithm(n.arguments[0])))continue;
   checks.push({n,ex,p,kind:'allowlist'});rememberUse(p,recv);
   if(p.kind==='helper'){
    const guard=negativeMembership(n),rs=references.get(p.helper)??[];
    for(const r of rs)if(r!==recv&&guardContains(guard?.expression,r))rememberUse(p,r);
   }
   continue;
  }
  const r=unwrap(recv);
  if(prop(r)==='algorithms'&&lexicalRoot(receiver(r))&&sourceAlgorithm(n.arguments[0])&&cryptoUnits.has(unit(n))){
   checks.push({n,ex,root:lexicalRoot(receiver(r)),kind:'options'});
  }
 }
 for(const n of nodes){
  if(!tick())break;
  if(!eq(n)||!negativeMembership(n))continue;
  for(const [a,b]of [[unwrap(n.left),unwrap(n.right)],[unwrap(n.right),unwrap(n.left)]]){
   const curve=propertyOrigin(b,'namedCurve');if(!curve||!propertyOrigin(curve,'asymmetricKeyDetails'))continue;
   const p=lookup(a,n);
   if(p?.kind==='selected-curve'){checks.push({n,ex:n.operatorToken,p,kind:'curve'});rememberUse(p,a);}
  }
 }
 if(fuel<0){reasons.add('object-budget');return out;}
 // Reject escapes/writes to collection provenance except exact proved syntax
 // uses, bounded declaration aliases, and locally recognized static mutations.
 // A lexical use inside a parameter or opaque call cannot promote a policy.
 // Two terminal diagnostic read patterns are not mutable collection escapes:
 // an absent selected map entry tested before an abrupt guard, and a value
 // formatted only in the throw branch of the *same* proved membership/curve
 // comparison. Neither establishes a selected value, effective policy, or
 // runtime enforcement. Any other call, assignment, template consumer or
 // non-terminal branch remains an escape.
 function onlyThrow(guard){
  if(!guard||!ts.isIfStatement(guard))return null;
  const body=guard.thenStatement;
  const statement=ts.isBlock(body)&&body.statements.length===1?body.statements[0]:body;
  return ts.isThrowStatement(statement)?statement:null;
 }
 // This new diagnostic-only allowance deliberately withholds on any
 // used builtin/global-object alias or mutation surface.
 // This is a closed source filter, not a claim that a pristine runtime exists.
 const moduleShadowed=nodes.some(n=>(ts.isVariableDeclaration(n)||ts.isBindingElement(n)||ts.isFunctionDeclaration(n)||ts.isClassDeclaration(n)||ts.isImportClause(n)||ts.isImportSpecifier(n)||ts.isNamespaceImport(n)||ts.isImportEqualsDeclaration(n))&&n.name&&ts.isIdentifier(n.name)&&n.name.text==='module'&&unit(n.parent)===sf);
 // A bare const copy with no other occurrence cannot affect this guard.
 // Count spellings conservatively to cover shorthand, exports and shadows.
 const identifierCounts=new Map();
 for(const n of nodes)if(ts.isIdentifier(n))identifierCounts.set(n.text,(identifierCounts.get(n.text)||0)+1);
 const diagnosticUnsafe=nodes.some(n=>{
  if(ts.isWithStatement(n)||n.kind===ts.SyntaxKind.ThisKeyword||ts.isDeleteExpression(n))return true;
  if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator)&&!ts.isIdentifier(unwrap(n.operand)))return true;
  if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer)&&!ts.isIdentifier(unwrap(n.initializer)))return true;
  if(ts.isNewExpression(n)&&!(ts.isIdentifier(n.expression)&&n.expression.text==='Error'&&!declaration(n.expression)))return true;
  if(ts.isElementAccessExpression(n)&&lit(n.argumentExpression)===null&&!ts.isNumericLiteral(n.argumentExpression)){
   const selected=lookup(n,n);
   if(!selected||!['selected-allowlist','selected-curve'].includes(selected.kind))return true;
  }
  if(ts.isIdentifier(n)&&!declaration(n)){
   if(['Array','Object','Reflect','Function','Proxy','Symbol','eval','globalThis','global','window','self'].includes(n.text))return true;
   if(n.text==='Error'){
    const p=n.parent;
    if(p&&ts.isVariableDeclaration(p)&&p.initializer===n&&ts.isIdentifier(p.name)&&
       ts.isVariableDeclarationList(p.parent)&&(p.parent.flags&ts.NodeFlags.Const)&&
       ts.isVariableStatement(p.parent.parent)&&p.parent.parent.parent===sf&&
       !p.parent.parent.modifiers?.length&&!declaration(n)&&identifierCounts.get(p.name.text)===1)return false;
    if(!(p&&(ts.isCallExpression(p)||ts.isNewExpression(p))&&p.expression===n))return true;
   }
  }
  if((ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n))&&['constructor','prototype','__proto__','__defineGetter__','__defineSetter__'].includes(prop(n)))return true;
  if(ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment){
   const left=unwrap(n.left);
   if(!ts.isIdentifier(left)){
    const owner=receiver(left);
    if(!(prop(left)==='exports'&&ts.isIdentifier(owner)&&owner.text==='module'&&!moduleShadowed&&(!declaration(owner)||declaration(owner)===n)&&unit(n)===sf))return true;
   }
  }
  return false;
 });
 function terminalDiagnostic(expr,value,kind){
  if(diagnosticUnsafe||!value?.selected)return false;
  const span=expr.parent,template=span?.parent;
  if(!span||!ts.isTemplateSpan(span)||span.expression!==expr||!template||!ts.isTemplateExpression(template))return false;
  const error=template.parent,statement=error?.parent;
  if(!error||!(ts.isCallExpression(error)||ts.isNewExpression(error))||
     !ts.isIdentifier(error.expression)||error.expression.text!=='Error'||declaration(error.expression)||
     error.arguments?.length!==1||error.arguments[0]!==template||!statement||!ts.isThrowStatement(statement)||statement.expression!==error)return false;
  return checks.some(c=>c.kind===kind&&c.p?.policy===value.policy&&c.p.selected===value.selected&&onlyThrow(negativeMembership(c.n))===statement);
 }
 function harmlessSelectedRead(r,s){
  const p=r.parent;
  if(!p)return false;
  if(ts.isPrefixUnaryExpression(p)&&p.operator===ts.SyntaxKind.ExclamationToken&&p.operand===r&&
     ts.isIfStatement(p.parent)&&p.parent.expression===p&&onlyThrow(p.parent)){
   const value=lookup(r,r);return value?.policy===s&&value.kind==='selected-allowlist';
  }
  // Only a closed scalar curve selection directly interpolated into Error.
  if(ts.isTemplateSpan(p)&&p.expression===r){
   const value=lookup(r,r);
   return value?.policy===s&&value.kind==='selected-curve'&&terminalDiagnostic(r,value,'curve');
  }
  // Read-only formatting of the selected list after the comparison, in the
  // same terminating diagnostic branch. Do not admit arbitrary methods or
  // opaque arguments and never label a join as a crypto operation.
  if(ts.isPropertyAccessExpression(p)&&p.expression===r&&!ts.isOptionalChain(p)&&p.name.text==='join'){
   const call=p.parent;
   if(!call||!ts.isCallExpression(call)||ts.isOptionalChain(call)||call.expression!==p||
      call.arguments.length>1||call.arguments.length===1&&lit(call.arguments[0])===null)return false;
   const value=lookup(r,r);
   return value?.policy===s&&value.kind==='selected-allowlist'&&terminalDiagnostic(call,value,'allowlist');
  }
  return false;
 }
 function allowedRef(r,s,depth=0){
  if(depth>DEPTH)return false;
  const d=declaration(r);if(d&&d.name===r)return true;
  if(harmlessSelectedRead(r,s))return true;
  let n=r,p=r.parent;
  for(let i=0;p&&i<DEPTH;i++){
   if(policyUses.get(s)?.has(n))return true;
   if(ts.isParenthesizedExpression(p)||ts.isAsExpression(p)||ts.isNonNullExpression(p)||ts.isSatisfiesExpression(p)||(ts.isElementAccessExpression(p)||ts.isPropertyAccessExpression(p))&&p.expression===n){
    n=p;p=p.parent;continue;
   }
   if(ts.isVariableDeclaration(p)&&p.initializer===n&&constDecl(p)){
    const alias=symbol(p.name),rs=references.get(alias)??[];
    if(!alias||rs.length>MAX_REFS||!immutable(p.name)||exportedConst(p))return false;
    return rs.every(x=>x===p.name||allowedRef(x,s,depth+1));
   }
   // A declared source policy may select one literal map entry, then be
   // associated with a guarded membership check through a local alias.
   return false;
  }
  return false;
 }
 for(const [s,c]of [...candidates,...helpers]){
  const rs=references.get(s)??[];
  if(rs.length>MAX_REFS||rs.some(r=>!allowedRef(r,s))){
    c.escaped=true;reasons.add('ambiguous-option');
  }
 }
 const safe=p=>p&&(p.policy?candidates.get(p.policy)&&!candidates.get(p.policy).escaped:p.helper?helpers.get(p.helper)&&!helpers.get(p.helper).escaped:false);
 const markPolicyUsed=p=>{
  if(!safe(p))return false;
  const c=p.policy?candidates.get(p.policy):helpers.get(p.helper);
  c.used=true;return true;
 };
 function add(node,sel,conf,kind,relation,category,completeness='explicit'){
  if(!node||!sel||!conf)return;
  const row={start:start(node),end:end(node),anchorStart:start(sel),anchorEnd:end(sel),configStart:start(conf),configEnd:end(conf),
   operation:'configuration',operationKind:kind,relation,category,basis:'local-source-validation',completeness};
  if(row.start>=row.end||row.anchorStart<row.start||row.anchorEnd>row.end||row.anchorStart>=row.anchorEnd||row.configStart<row.start||row.configEnd>row.end||row.configStart>=row.configEnd)return;
  const k=JSON.stringify(row);if(keys.has(k))return;if(out.length>=limit){reasons.add('fact-cap');return;}
  keys.add(k);out.push(row);
 }
 for(const d of defaults){
  if(!markPolicyUsed(d.p))continue;
  if(!validOptions.has(d.root))validOptions.set(d.root,[]);validOptions.get(d.root).push(d);
  // The receiver may be opaque; explicit conditional syntax only. It never
  // proves the assignment ran, that a getter/setter executed or that config
  // is effective. A closed literal collection establishes category.
  const operation=ts.isExpressionStatement(d.n.parent)?d.n.parent:d.n;
  add(operation,anchor(d.left),d.n.right,'policy-default-assignment','default-assignment','jwt-algorithm-allowlist');
 }
 const prefix=(a,b)=>{if(!a||!b)return false;const x=JSON.parse(a),y=JSON.parse(b);return x.length<=y.length&&x.every((v,i)=>v===y[i]);};
 // Hazard matching is intentionally broader than positive lexical proof.
 // Resolve bounded local aliases/destructuring only for withholding; dynamic
 // selectors widen to their nearest known receiver, never establish authority.
 let hazardOverflow=false;
 function hazardPaths(n,depth=0,active=new Set()){
  n=unwrap(n);if(!n)return [];
  if(depth>DEPTH||!tick()){hazardOverflow=true;return [];}
  if(ts.isIdentifier(n)){
   const d=declaration(n),s=symbol(n),direct=lexicalRoot(n);
   const paths=direct?[{key:direct,wide:false}]:[];
   if(active.has(s)){hazardOverflow=true;return paths;}
   if(!d||!s||d.getStart(sf)>=n.getStart(sf))return paths;
   const next=new Set(active);next.add(s);
   if(ts.isVariableDeclaration(d)&&d.initializer)paths.push(...hazardPaths(d.initializer,depth+1,next));
   if(ts.isBindingElement(d)){
    const parts=[];let e=d,origin=null,opaque=false;
    for(let i=depth;i<DEPTH;i++){
     const pat=e.parent;
     if(!ts.isObjectBindingPattern(pat)||e.dotDotDotToken||e.initializer)opaque=true;
     else {
      const name=e.propertyName??e.name;
      const k=ts.isIdentifier(name)?name.text:lit(name);
      if(k===null)opaque=true;else parts.unshift(k);
     }
     const parent=pat.parent;
     if(ts.isVariableDeclaration(parent)){origin=parent.initializer;break;}
     if(!ts.isBindingElement(parent))break;
     e=parent;
    }
    if(origin)for(const h of hazardPaths(origin,depth+1,next))paths.push(opaque||h.wide?{key:h.key,wide:true}:{key:JSON.stringify([...JSON.parse(h.key),...parts]),wide:false});
   }
   return [...new Map(paths.map(h=>[h.key+":"+h.wide,h])).values()];
  }
  const r=receiver(n);
  if(!r){
   if(ts.isConditionalExpression(n))return [...hazardPaths(n.whenTrue,depth+1,active),...hazardPaths(n.whenFalse,depth+1,active)];
   return [];
  }
  const k=prop(n),paths=hazardPaths(r,depth+1,active);
  // A dynamic key may select any member. Do not append subsequent property
  // keys to a widened receiver: e.g. opts[unknown].name can touch algorithms.
  if(k===null||k===undefined)return paths.map(h=>({key:h.key,wide:true}));
  return paths.map(h=>h.wide?h:{key:JSON.stringify([...JSON.parse(h.key),k]),wide:false});
 }
 function stableOptions(c){
  const ds=(validOptions.get(c.root)??[]).filter(d=>unit(d.n)===unit(c.n)&&d.n.end<c.n.getStart(sf));
  if(!ds.length)return false;
  const earliest=Math.min(...ds.map(d=>d.n.end)),allowed=new Set(ds.map(d=>d.n));
  hazardOverflow=false;
  const target=JSON.stringify([...JSON.parse(c.root),'algorithms']);
  // Match both the syntactic receiver and any bounded lexical origin of that
  // receiver; otherwise a write via the original name misses an alias target.
  const targets=[target,...hazardPaths(receiver(c.ex)).map(h=>h.key)];
  const affects=n=>hazardPaths(n).some(h=>targets.some(k=>prefix(h.key,k)||prefix(k,h.key)));
  for(const n of byUnit.get(unit(c.n))??[]){
   if(!tick()){reasons.add('object-budget');return false;}
   if(n.end>=c.n.end)continue;
   // Assignment of a receiver to a mutable variable or opaque location is an
   // escape even before the default; a later alias may write through it.
   if(ts.isBinaryExpression(n)&&n.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&n.operatorToken.kind<=ts.SyntaxKind.LastAssignment&&!allowed.has(n)){
    if((n.getStart(sf)>=earliest&&affects(n.left))||affects(n.right))return false;
   }
   if(ts.isVariableDeclaration(n)&&n.initializer&&ts.isIdentifier(n.name)&&!constDecl(n)&&affects(n.initializer))return false;
   if(n.getStart(sf)<earliest)continue;
   if(ts.isCallExpression(n)&&n!==c.n&&n.end<c.n.getStart(sf)){
    if(affects(receiver(unwrap(n.expression))))return false;
    for(const arg of n.arguments){if(affects(arg))return false;}
   }
   if(ts.isDeleteExpression(n)||((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))){
    if(affects(n.expression??n.operand))return false;
   }
  }
  if(fuel<0||hazardOverflow){reasons.add('object-budget');return false;}
  return true;
 }
 for(const c of checks){
  if(c.kind==='options'){
   if(stableOptions(c))add(c.n,anchor(c.ex),c.n.arguments[0],'policy-membership-check','validation','jwt-algorithm-allowlist');
   else if(validOptions.has(c.root))reasons.add('ambiguous-option');
   continue;
  }
  if(!markPolicyUsed(c.p))continue;
  if(c.kind==='curve')add(c.n,c.ex,c.ex,'policy-membership-check','validation','curve');
  else{
   add(c.n,anchor(c.ex),c.n.arguments[0],'policy-membership-check','validation','jwt-algorithm-allowlist');
  }
 }
 // A registration is a source-use witness only; do not emit a validation
 // operation or imply the foreign callable executes.
 for(const r of registrations)markPolicyUsed(r.p);
 // A literal mutation alone may be just list maintenance, not a policy.
 // Only label mutation syntax after an independently supported consumer.
 for(const m of mutationSites){
  if(!safe(m.p)||!candidates.get(m.p.policy)?.used)continue;
  add(m.n,anchor(m.ex),m.args[0],'policy-mutation','mutation','jwt-algorithm-allowlist');
 }
 for(const c of candidates.values()){
  if(!c.used||c.escaped)continue;
  const stmt=c.d.parent&&ts.isVariableDeclarationList(c.d.parent)&&c.d.parent.declarations.length===1&&ts.isVariableStatement(c.d.parent.parent)?c.d.parent.parent:c.d;
  add(stmt,c.d.name,c.n,'policy-declaration','declaration',c.kind==='curve-map'?'curve':'jwt-algorithm-allowlist');
 }
 for(const h of helpers.values()){
  if(!h.used||h.escaped)continue;
  // An exact relative import request with a proved option-field argument,
  // connected to a guarded result membership. No helper provenance/auth or
  // guarantee of validation is inferred.
  add(h.call,anchor(h.call.expression),h.arg,'policy-helper-request','argument','jwt-algorithm-allowlist','uncertain');
 }
 return out;
}

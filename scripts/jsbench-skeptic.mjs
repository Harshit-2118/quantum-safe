/**
 * Independent source-first benchmark audit. Does not import target code or read
 * scanner predictions, source labels, historical evidence, or package resolution.
 * Usage: node scripts/jsbench-skeptic.mjs HANDOFF OUTDIR
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import ts from 'typescript';
import assert from 'node:assert/strict';
const [rootArg,outArg]=process.argv.slice(2);
if (!rootArg || !outArg) throw new Error('usage: HANDOFF OUTDIR');
const root=fs.realpathSync(rootArg);
const out=path.resolve(outArg);
if(out===root||out.startsWith(root+path.sep)) throw new Error('output cannot be in input');
fs.mkdirSync(out,{recursive:true});
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const read=(p,cap=2_000_000)=>{
 const abs=path.resolve(root,p);
 if(!abs.startsWith(root+path.sep)||fs.realpathSync(abs)!==abs||!fs.statSync(abs).isFile()||fs.statSync(abs).size>cap) throw new Error('invalid bounded file');
 return fs.readFileSync(abs);
};
const files=JSON.parse(read('expansion.json')), splits=JSON.parse(read('split.json'));
const queue=read('js-queue.jsonl').toString().trim().split(/\r?\n/).map(JSON.parse);
assert.equal(files.length,31);assert.equal(queue.length,123);
assert.equal(new Set(queue.map(x=>x.id)).size,123);
const split=new Map(splits.map(x=>[x.id,x]));
const siteOut=[], census=[], reports=[];
const publicAnchors=new Map([
 ['V3-R11-0120',['HMAC','construct','constructor']],
 ['V3-R11-0121',['HMAC','update','update']],
 ['V3-R11-0122',['HMAC','digest','finalize']],
 ['V3-R12-0127',['constant-time comparison','compare','verification-check']],
]);
function semantics(q,selector,kind,fn,requested,constructor){
 if(publicAnchors.has(q.id)){
  const [family,operation,role]=publicAnchors.get(q.id);
  return {category:'public-lexical', operation,family,role, context:'conditional HMAC branch; exact digest/operands/outcome unknown', reason:'unshadowed namespace import or const receiver from same direct constructor', adverse:'similarly named local namespace or escaped/reassigned handle would not establish this binding'};
 }
 const f=q.file;
 if(f==='R07'||f==='R08'){
  const [operation,role]=selector==='checkKeyTypeWithJwk'?['key-type-check','validation']:selector==='importJWK'?['key-import-request','key-import']:['algorithm-allowlist-check','configuration'];
  return {category:'caller-context',operation,family:null,role,context:'JWS helper invocation or membership predicate; algorithm is input dependent',reason:'relative local helper request or collection check; installed provider and complete helper behavior not established',adverse:'same-named helper from different relative module or mutated allowlist can behave differently'};
 }
 if(f==='R12'){
  return {category:'caller-context', operation:'sign-dispatch',family:'HMAC',role:'expected-mac-preparation',context:'conditional HS branch invokes relative sign helper; dynamic digest/key',reason:'admitted relative file has HMAC branch but enclosing package ownership and deployment not authenticated',adverse:'different module-loader resolution or altered helper implementation invalidates assumed runtime identity'};
 }
 if(['R17','R18','R19'].includes(f)){
  let operation='algorithm-policy';
  if(['keyCurve','hashAlgorithm','saltLength','modulusLength','length','allowInsecureKeySizes','validateAsymmetricKey'].includes(selector)) operation='key-constraint-check';
  if(selector==='alg') operation='algorithm-default-expression';
  const family=selector==='keyCurve'?'EC':['hashAlgorithm','saltLength','modulusLength'].includes(selector)?'RSA':null;
  return {category:'caller-context',operation,family,role:'configuration-or-validation',context:'conditional algorithm list, predicate, option default, key constraint, or helper; not a primitive invocation',reason:'literal declaration, assignment or branch alone does not authenticate enclosing provider or effective settings',adverse:'option override, unsupported feature guard or different key changes effective policy'};
 }
 if(f==='R23'){
  const isHmac=['_Hmac','Hmac','init','digest'].includes(selector);
  let family=isHmac?'HMAC':selector==='TurboShakeJob'?'TurboSHAKE':selector==='KangarooTwelveJob'?'KangarooTwelve':'hash';
  let operation=selector==='init'?'init':selector==='digest'?'digest':'construct';
  if(selector==='HashJob' && fn==='asyncDigest') family='hash';
  return {category:constructor&&selector!=='Hmac'?'privileged-name':'internal-local-context',operation,family,role:operation==='construct'?'job-or-handle-construction':operation,context:'conditional wrapper; dynamically selected variant, runtime not established',reason:'internalBinding destructure, local wrapper or receiver handle; exact names do not establish actual privileged binding',adverse:'ordinary script can define internalBinding or receiver and return a non-crypto object'};
 }
 if(f==='R24'||f==='R26'){
  return {category:constructor?'privileged-name':'internal-local-context',operation:selector==='run'?'run-job':'construct-job',family:f==='R24'?'HKDF':'PBKDF2',role:'key-derivation-preparation',context:'callback/sync/promise job path; effective parameters unknown',reason:'source-local job dataflow is visible; native implementation and run result not authenticated',adverse:'job object can be returned by a replacement binding/factory; run may throw or be substituted'};
 }
 if(f==='R25'){
  const operations={importSecretKey:'import-key',export:'export-key',SecretKeyGenJob:'construct-keygen-job',validateJwk:'validate-key-format',importJwkSecretKey:'import-key',InternalCryptoKey:'construct-key-object',HmacJob:'construct-sign-or-verify-job',KmacJob:'construct-sign-or-verify-job'};
  const family=selector==='HmacJob'||fn==='hmacGenerateKey'?'HMAC':selector==='KmacJob'||fn==='kmacGenerateKey'?'KMAC':null;
  return {category:constructor||requested?'privileged-name':'internal-local-context',operation:operations[selector]??null,family,role:selector==='validateJwk'?'key-validation':selector==='export'?'key-export':'key-management-or-dispatch',context:'symbolic key type/algorithm and conditional wrapper; signature role may be dynamic',reason:'internal helper/constructor/handle observed; no installed or runtime provider proof',adverse:'replacement helper can validate/export differently; handle parameter is opaque'};
 }
 if(f==='R27') return {category:'internal-local-context',operation:'salt-length-default-assignment',family:'RSA-PSS',role:'configuration',context:'conditional padding and absent prior option; actual salt length not established',reason:'assignment to a symbolic constant is not signing or runtime configuration',adverse:'explicit salt length overrides this default or padding selects other path'};
 if(f==='R28'){
  let family=null,operation=null,role='dispatch';
  const mapping=[
   ['kemHybrid','hybrid KEM'],['mlKem','ML-KEM'],['mlDsa','ML-DSA'],['rsa','RSA'],['ecdsa','ECDSA'],['eddsa','EdDSA'],['ecdh','ECDH or XDH'],['cfrg','EdDSA or XDH'],['ec','ECC'],['hmac','HMAC'],['kmac','KMAC'],['mac','HMAC or KMAC'],['aes','AES'],['c20p','ChaCha20-Poly1305'],['hkdf','HKDF'],['pbkdf2','PBKDF2'],['argon2','Argon2']];
  for(const [prefix,fam] of mapping)if(selector.startsWith(prefix)){family=fam;break;}
  if(/GenerateKey|KeyGenerate/.test(selector)) operation='generate-key-dispatch';
  else if(/DeriveBits/.test(selector)) operation='derive-bits-dispatch';
  else if(/ExportKey|exportJwk|exportKeyJWK/.test(selector)) operation='export-key-dispatch';
  else if(/ImportKey|importGenericSecretKey/.test(selector)) operation='import-key-dispatch';
  else if(/SignVerify/.test(selector)) operation='sign-or-verify-dispatch';
  else if(/Cipher/.test(selector)) operation='encrypt-or-decrypt-dispatch';
  else if(/GetPublicKey/.test(selector)) operation='public-key-extraction-dispatch';
  else if(/Encaps/.test(selector)) operation='encapsulate-dispatch';
  else if(/Decaps/.test(selector)) operation='decapsulate-dispatch';
  else if(selector==='_randomUUID'){operation='random-uuid-dispatch';family='CSPRNG';}
  else if(selector==='_getRandomValues'){operation='random-values-dispatch';family='CSPRNG';}
  return {category:requested?'privileged-name':'internal-local-context',operation,family,role,context:'source dispatch under conditional branches; not proof of underlying native operation, executed path, installed provider or result',reason:requested?'literal internal module request and member selector visible; loader origin unauthenticated':'local helper or opaque handle request, implementation authority unresolved',adverse:'a user-defined CommonJS loader or same-named helper/handle can return arbitrary behavior'};
 }
 throw new Error('unexpected source site '+q.id);
}
const declKinds=new Set([ts.SyntaxKind.VariableDeclaration,ts.SyntaxKind.FunctionDeclaration,ts.SyntaxKind.FunctionExpression,ts.SyntaxKind.ArrowFunction,ts.SyntaxKind.ClassDeclaration,ts.SyntaxKind.ClassExpression,ts.SyntaxKind.MethodDeclaration,ts.SyntaxKind.Constructor,ts.SyntaxKind.InterfaceDeclaration,ts.SyntaxKind.TypeAliasDeclaration,ts.SyntaxKind.MethodSignature,ts.SyntaxKind.PropertySignature,ts.SyntaxKind.PropertyDeclaration,ts.SyntaxKind.ImportDeclaration,ts.SyntaxKind.ExportDeclaration,ts.SyntaxKind.Parameter,ts.SyntaxKind.BindingElement]);
for(const f of files.filter(x=>/\.(?:js|ts)$/.test(x.path))){
 const bytes=read(f.path);
 assert.equal(sha(bytes),f.sha256);assert.equal(split.get(f.id)?.sha256,f.sha256);
 const s=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);
 const cp=[0];for(const c of s) cp.push(cp.at(-1)+c.length);
 const u2cp=new Map(cp.map((x,i)=>[x,i]));
 const sf=ts.createSourceFile('source'+(f.path.endsWith('.ts')?'.ts':'.js'),s,ts.ScriptTarget.Latest,true,f.path.endsWith('.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
 const interval=n=>[u2cp.get(n.getStart(sf)),u2cp.get(n.end)];
 const intervalU=n=>[n.getStart(sf),n.end];
 const byteAt=x=>Buffer.byteLength(s.slice(0,cp[x]),'utf8');
 const nodes=[], calls=[], declarations=[], inventory=[];
 const select=n=>ts.isPropertyAccessExpression(n)?n.name:ts.isElementAccessExpression(n)?n.argumentExpression:n;
 const isReq=n=>ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='require'&&n.arguments.length===1&&ts.isStringLiteral(n.arguments[0]);
 const requested=n=>ts.isPropertyAccessExpression(n)&&isReq(n.expression)?n.expression.arguments[0].text:null;
 function enclosing(n){for(let p=n.parent;p;p=p.parent){if(ts.isFunctionLike(p)){if(p.name&&ts.isIdentifier(p.name))return p.name.text;if(ts.isVariableDeclaration(p.parent)&&ts.isIdentifier(p.parent.name))return p.parent.name.text;return '<anonymous>';}}return '<top-level>';}
 function visit(n){
  nodes.push(n);
  if(ts.isCallExpression(n)||ts.isNewExpression(n)){
   calls.push(n);
   const sel=select(n.expression), span=interval(n), anchor=interval(sel);
   inventory.push({record:'call',id:`${f.id}-C${span[0]}-${span[1]}`,file:f.id,sourceSha256:f.sha256,split:split.get(f.id).split,start:span[0],end:span[1],anchorStart:anchor[0],anchorEnd:anchor[1],kind:ts.isNewExpression(n)?'new':'call',selectorHash:sha(sel.getText(sf)),requestedModuleKind:requested(n.expression)?.startsWith('internal/')?'internal-literal':isReq(n)?'require-literal':null,optional:!!n.questionDotToken});
  } else if(declKinds.has(n.kind)){
   declarations.push(n);const span=interval(n);
   inventory.push({record:'declaration',id:`${f.id}-D${span[0]}-${span[1]}-${ts.SyntaxKind[n.kind]}`,file:f.id,sourceSha256:f.sha256,split:split.get(f.id).split,start:span[0],end:span[1],kind:ts.SyntaxKind[n.kind]});
  }
  ts.forEachChild(n,visit);
 }
 visit(sf);
 const inFile=queue.filter(x=>x.file===f.id);
 const listed=new Set();
 for(const q of inFile){
  assert.equal(q.sourceSha256,f.sha256);assert.equal(q.split,split.get(f.id).split);
  assert.ok(q.start>=0&&q.start<q.end&&q.end<=cp.length-1&&q.anchorStart>=q.start&&q.anchorStart<q.anchorEnd&&q.anchorEnd<=q.end);
  const exactNode=nodes.find(n=>n.getStart(sf)===cp[q.start]&&n.end===cp[q.end]);
  const anchor=nodes.find(n=>n.getStart(sf)===cp[q.anchorStart]&&n.end===cp[q.anchorEnd]&&ts.isIdentifier(n));
  const exactCall=calls.find(n=>n.getStart(sf)===cp[q.start]&&n.end===cp[q.end]&&select(n.expression).getStart(sf)===cp[q.anchorStart]&&select(n.expression).end===cp[q.anchorEnd]);
  const containing=nodes.filter(n=>n.getStart(sf)<=cp[q.start]&&n.end>=cp[q.end]).sort((a,b)=>(a.end-a.getStart(sf))-(b.end-b.getStart(sf)))[0];
  assert.ok(containing&&anchor,`selector or containing AST missing ${q.id}`);
  const selector=anchor.text;
  if(exactCall)listed.add(`${q.start}:${q.end}`);
  const req=exactCall?requested(exactCall.expression):null;
  const annotation=semantics(q,selector,ts.SyntaxKind[(exactCall??exactNode??containing).kind],enclosing(anchor),req,exactCall&&ts.isNewExpression(exactCall));
  let lexical=null;
  if(publicAnchors.has(q.id)){
   assert.ok(exactCall);
   const imp=sf.statements.find(n=>ts.isImportDeclaration(n)&&n.moduleSpecifier.text==='node:crypto'&&n.importClause?.namedBindings&&ts.isNamespaceImport(n.importClause.namedBindings));
   assert.ok(imp);
   const namespace=imp.importClause.namedBindings.name.text;
   const expr=exactCall.expression;assert.ok(ts.isPropertyAccessExpression(expr)&&ts.isIdentifier(expr.expression));
   if(expr.expression.text===namespace){lexical={kind:'namespace-import',request:'node:crypto',bindingInterval:interval(imp)};}
   else {
    const v=declarations.find(n=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text===expr.expression.text&&n.initializer&&ts.isCallExpression(n.initializer));
    assert.ok(v&&v.parent.flags&ts.NodeFlags.Const&&ts.isPropertyAccessExpression(v.initializer.expression)&&v.initializer.expression.expression.getText(sf)===namespace&&v.initializer.expression.name.text==='createHmac');
    const refs=nodes.filter(n=>ts.isIdentifier(n)&&n.text===v.name.text);
    assert.ok(refs.every(n=>n===v.name||(ts.isPropertyAccessExpression(n.parent)&&n.parent.expression===n&&['update','digest'].includes(n.parent.name.text)&&ts.isCallExpression(n.parent.parent)&&n.parent.parent.expression===n.parent)));
    lexical={kind:'const-receiver',request:'node:crypto',bindingInterval:interval(imp),receiverInterval:interval(v),receiverReferences:refs.length};
   }
  }
  siteOut.push({id:q.id,file:q.file,split:q.split,sourceSha256:q.sourceSha256,start:q.start,end:q.end,anchorStart:q.anchorStart,anchorEnd:q.anchorEnd,
   spanUtf16:[cp[q.start],cp[q.end]],selectorUtf16:[cp[q.anchorStart],cp[q.anchorEnd]],spanUtf8:[byteAt(q.start),byteAt(q.end)],selectorUtf8:[byteAt(q.anchorStart),byteAt(q.anchorEnd)],
   exactCall:!!exactCall,exactNode:!!exactNode,astKind:ts.SyntaxKind[(exactCall??exactNode??containing).kind],selectorHash:sha(selector),
   lexicalRequest:lexical,internalLiteralRequest:req!==null,annotation,
   availability:{sourceSpan:'available',selector:'available',operation:annotation.operation===null?'unavailable':'source-observation-only',family:annotation.family===null?'unavailable':'source-family-or-branch',role:'source-context-only',requestedModule:lexical?'public-lexical':req?'internal-literal-unverified':'unavailable',installedProvider:'unavailable',authenticatedAuthority:'unavailable',enclosingCallerPackage:'metadata-claim-not-authenticated',runtimeConfiguration:'unavailable',reachability:'unavailable'},
   endpointDecisions:{source:annotation.category==='public-lexical'?'candidate-generic-family-role':'source-context-only-not-primitive-authority',authority:lexical?'lexical-request-only':'abstain-authenticated-origin',context:'descriptive-only',uncertainty:'runtime and owner unverified'},
   exposure:'neutral coordinates + previous headline prompt metrics; no historical label or prediction files read'});
 }
 for(const x of inventory){if(x.record==='call')x.queueExact=listed.has(`${x.start}:${x.end}`);census.push(x);}
 reports.push({file:f.id,sourceSha256:f.sha256,split:split.get(f.id).split,nodes:nodes.length,calls:calls.length,declarations:declarations.length,parseErrors:sf.parseDiagnostics.length,queue:inFile.length,exactQueueCalls:listed.size,unlistedCalls:calls.length-listed.size,declarationFile:sf.isDeclarationFile});
}
assert.equal(siteOut.length,123);assert.equal(new Set(siteOut.map(x=>x.id)).size,123);
assert.equal(siteOut.filter(x=>x.lexicalRequest).length,4);
const write=(name,rows)=>{const b=rows.map(x=>JSON.stringify(x)).join('\n')+'\n';fs.writeFileSync(path.join(out,name),b,{flag:'wx'});return sha(b);};
const siteHash=write('detail-jsbench-skeptic-first-sites.jsonl',siteOut);
const censusHash=write('detail-jsbench-skeptic-first-census.jsonl',census);
const reportHash=write('detail-jsbench-skeptic-first-files.jsonl',reports);
const counts={};for(const x of siteOut)counts[x.annotation.category]=(counts[x.annotation.category]??0)+1;
const seal={record:'source-first-seal',version:1,queueSha256:sha(read('js-queue.jsonl')),expansionSha256:sha(read('expansion.json')),splitSha256:sha(read('split.json')),siteHash,censusHash,reportHash,counts,files:reports.length,calls:reports.reduce((n,r)=>n+r.calls,0),declarations:reports.reduce((n,r)=>n+r.declarations,0),unlistedCalls:reports.reduce((n,r)=>n+r.unlistedCalls,0),exactCalls:siteOut.filter(x=>x.exactCall).length,parseErrors:reports.reduce((n,r)=>n+r.parseErrors,0),criteria:'TS AST syntax and literal/declared binding observations; separate contextual intent from underlying primitive; no authenticated provider, effective configuration or runtime claim. All nonpublic categories remain source observations, not proof of authority.',exposure:'neutral coordinates and previous headline metrics in assignment; no prior labels or predictions consulted'};
write('detail-jsbench-skeptic-first-seal.jsonl',[seal]);
console.log(JSON.stringify(seal));

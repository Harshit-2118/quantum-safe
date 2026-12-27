#!/usr/bin/env node
// Benchmark-only source-first AST census. No imports of analyzed modules.
import ts from 'typescript';
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {TextDecoder} from 'node:util';
import {fileURLToPath} from 'node:url';
const hash=v=>createHash('sha256').update(v).digest('hex');
const gitBlob=b=>createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex');
const maxSource=2*1024*1024, maxFiles=100, maxNodes=150000, maxQueue=2000;
const readJson=(p)=>JSON.parse(fs.readFileSync(p,'utf8'));
const readRows=(p)=>fs.readFileSync(p,'utf8').trim().split(/\r?\n/).filter(Boolean).map(x=>JSON.parse(x));
const write=(p,rows)=>fs.writeFileSync(p,rows.map(r=>JSON.stringify(r)).join('\n')+'\n',{flag:'wx'});
function ensure(v,m){if(!v)throw Error(m);}
function safeRead(root,rel,max=maxSource){
 ensure(typeof rel==='string'&&rel.startsWith('expansion/')&&!rel.includes('\\')&&!rel.split('/').some(x=>x==='..'||x==='.'||!x),'admitted path');
 const abs=path.join(root,rel), resolved=fs.realpathSync(abs);
 ensure(resolved===abs&&resolved.startsWith(root+path.sep),'symlink or alias');
 const st=fs.statSync(abs);ensure(st.isFile()&&st.size<=max,'source file bound');return fs.readFileSync(abs);
}
function cpMap(s){
 const by16=new Map([[0,0]]), byCp=[0];
 let u=0,c=0; for(const ch of s){u+=ch.length; c++; by16.set(u,c); byCp.push(u);}
 return {toCp(u){ensure(by16.has(u),'invalid UTF-16 boundary');return by16.get(u);},to16(c){ensure(Number.isSafeInteger(c)&&c>=0&&c<byCp.length,'invalid codepoint boundary');return byCp[c];}};
}
const declaration=n=>ts.isDeclaration(n)&&!ts.isVariableDeclaration(n)&&!ts.isBindingElement(n)||ts.isVariableDeclaration(n)||ts.isBindingElement(n)||ts.isVariableStatement(n)||ts.isImportDeclaration(n)||ts.isExportDeclaration(n)||ts.isExportAssignment(n);
const call=n=>ts.isCallExpression(n)||ts.isNewExpression(n)||ts.isTaggedTemplateExpression(n);
function selector(n){
 if(ts.isCallExpression(n)||ts.isNewExpression(n)) {
 const e=n.expression;return ts.isPropertyAccessExpression(e)?e.name:ts.isElementAccessExpression(e)?e.argumentExpression:e;
 }
 if(ts.isTaggedTemplateExpression(n))return n.tag;
 if(n.name)return n.name;
 if(ts.isVariableStatement(n)&&n.declarationList.declarations.length===1)return n.declarationList.declarations[0].name;
 return null;
}
const textName=n=>n&&ts.isIdentifier(n)?n.text:null;
function requestOrigin(e,checker,sf,sp,all,depth=0){
 if(!e||depth>3)return null;
 if(ts.isCallExpression(e)&&ts.isIdentifier(e.expression)&&['require','internalBinding'].includes(e.expression.text)&&e.arguments.length===1&&ts.isStringLiteral(e.arguments[0])){
 const k=e.expression.text, literal=e.arguments[0].text, sym=checker.getSymbolAtLocation(e.expression);
 // An explicit local loader shadow is a competing origin, never authority.
 return {kind:sym?.declarations?.length?'shadowed-loader':k==='require'?'literal-require':'ambient-internal-binding',module:literal,coords:sp(e.arguments[0])};
 }
 if(!ts.isIdentifier(e))return null;
 const sym=checker.getSymbolAtLocation(e); const ds=sym?.declarations??[];
 if(ds.length!==1)return null;
 const d=ds[0];
 if(ts.isNamespaceImport(d)||ts.isImportSpecifier(d)||ts.isImportClause(d)){
 let p=d;while(p&&!ts.isImportDeclaration(p))p=p.parent;
 if(p&&ts.isStringLiteral(p.moduleSpecifier))return {kind:'esm-import',module:p.moduleSpecifier.text,coords:sp(p.moduleSpecifier)};
 }
 if(ts.isBindingElement(d)){
 let p=d.parent;while(p&&!ts.isVariableDeclaration(p))p=p.parent;
 if(p?.initializer){const origin=requestOrigin(p.initializer,checker,sf,sp,all,depth+1);if(origin)return {...origin,kind:origin.kind+'-binding',binding:sp(d)};}
 }
 if(ts.isVariableDeclaration(d)&&d.initializer&&d.parent.flags&ts.NodeFlags.Const){
 const origin=requestOrigin(d.initializer,checker,sf,sp,all,depth+1);if(origin)return {...origin,binding:sp(d)};
 }
 if(ts.isFunctionDeclaration(d))return {kind:'local-function',module:null,coords:sp(d.name||d)};
 return null;
}
function publicProof(n,checker,sf,sp,all){
 if(!ts.isCallExpression(n)||!ts.isPropertyAccessExpression(n.expression)||n.questionDotToken||n.expression.questionDotToken)return null;
 const e=n.expression,name=e.name.text,r=e.expression;
 const o=requestOrigin(r,checker,sf,sp,all);
 if(o?.kind==='esm-import'&&o.module==='node:crypto'&&['createHmac','timingSafeEqual','createHash','sign','verify','randomBytes'].includes(name)){
 const sym=checker.getSymbolAtLocation(r);
 if(!sym||!ts.isIdentifier(r)||!sym.declarations?.every(ts.isNamespaceImport))return null;
 return {kind:'public-lexical',module:'node:crypto',origin:o.coords,receiver:null};
 }
 if(!['update','digest'].includes(name)||!ts.isIdentifier(r))return null;
 const sym=checker.getSymbolAtLocation(r), ds=sym?.declarations??[];
 if(ds.length!==1||!ts.isVariableDeclaration(ds[0]))return null;
 const d=ds[0],init=d.initializer;
 if(!(d.parent.flags&ts.NodeFlags.Const)||!init||!ts.isCallExpression(init)||!ts.isPropertyAccessExpression(init.expression)||init.expression.name.text!=='createHmac'||!publicProof(init,checker,sf,sp,all))return null;
 const block=d.parent.parent.parent;
 if(!ts.isBlock(block)||n.pos<d.end)return null;
 // Actual references restricted to direct calls of known methods in same block;
 // exporting, aliasing, storing or returning the receiver, mutation, callback
 // capture or shadowing fails this narrow proof.
 const uses=all.filter(x=>ts.isIdentifier(x)&&checker.getSymbolAtLocation(x)===sym&&x!==d.name);
 if(uses.some(x=>!ts.isPropertyAccessExpression(x.parent)||x.parent.expression!==x||!['update','digest'].includes(x.parent.name.text)||!ts.isCallExpression(x.parent.parent)||x.parent.parent.expression!==x.parent||x.parent.parent.questionDotToken||x.parent.questionDotToken))return null;
 for(const u of uses){
 let p=u;while(p.parent&&p.parent!==block){if(ts.isFunctionLike(p)&&p!==block)return null;p=p.parent;}if(p.parent!==block)return null;
 }
 return {kind:'public-const-receiver',module:'node:crypto',origin:publicProof(init,checker,sf,sp,all).origin,receiver:sp(d)};
}
const intentMap={
 checkKeyTypeWithJwk:['key-validation','generic-key','validation'],validateAlgorithms:['algorithm-allowlist','generic-signature','configuration'],has:['membership-test',null,'validation'],importJWK:['key-import','generic-key','import'],
 createHmac:['mac-create','HMAC','initialization'],update:['mac-update','HMAC','update'],digest:['mac-digest','HMAC','finalization'],timingSafeEqual:['constant-time-compare','generic-compare','comparison'],sign:['signature-dispatch','generic-signature','signing'],
 allowedAlgorithmsForKeys:['algorithm-allowlist','JWT','configuration'],allowedCurves:['curve-allowlist','ECDSA','configuration'],includes:['membership-test','JWT','validation'],keyCurve:['curve-check','ECDSA','validation'],hashAlgorithm:['digest-check','RSA-PSS','validation'],saltLength:['salt-length-policy','RSA-PSS','configuration'],
 SUPPORTED_ALGS:['algorithm-allowlist','JWT','configuration'],splice:['algorithm-list-mutation','JWT','configuration'],bind:['predicate-bind','JWT','configuration'],alg:['algorithm-default','JWT','configuration'],allowInsecureKeySizes:['key-size-policy','JWT','validation'],modulusLength:['modulus-size-check','RSA','validation'],length:['signature-length-check','RSA','validation'],validateAsymmetricKey:['key-validation','JWT','validation'],
 PUB_KEY_ALGS:['algorithm-allowlist','JWT','configuration'],EC_KEY_ALGS:['algorithm-allowlist','ECDSA','configuration'],RSA_KEY_ALGS:['algorithm-allowlist','RSA','configuration'],HS_ALGS:['algorithm-allowlist','HMAC','configuration'],algorithms:['algorithm-selection','JWT','configuration'],indexOf:['membership-test','JWT','validation'],
 _Hmac:['mac-constructor','HMAC','initialization'],init:['mac-init','HMAC','initialization'],Hmac:['mac-create','HMAC','initialization'],HashJob:['digest-job','generic-digest','job-construction'],TurboShakeJob:['digest-job','TurboSHAKE','job-construction'],KangarooTwelveJob:['digest-job','KangarooTwelve','job-construction'],
 HKDFJob:['kdf-job','HKDF','job-construction'],createHkdfJob:['kdf-job','HKDF','job-construction'],run:['job-run',null,'dispatch'],
 importSecretKey:['key-import','generic-key','import'],export:['key-export','generic-key','export'],SecretKeyGenJob:['key-generation-job','generic-key','job-construction'],validateJwk:['key-validation','JWK','validation'],importJwkSecretKey:['key-import','JWK','import'],InternalCryptoKey:['key-wrapper','generic-key','construction'],HmacJob:['mac-job','HMAC','job-construction'],KmacJob:['mac-job','KMAC','job-construction'],PBKDF2Job:['kdf-job','PBKDF2','job-construction'],
 _randomUUID:['random-uuid-dispatch','CSPRNG','randomness'],_getRandomValues:['random-fill-dispatch','CSPRNG','randomness'],
 rsaKeyGenerate:['key-generation-dispatch','RSA','keygen'],cfrgGenerateKey:['key-generation-dispatch','generic-asymmetric','keygen'],ecGenerateKey:['key-generation-dispatch','EC','keygen'],hmacGenerateKey:['key-generation-dispatch','HMAC','keygen'],aesGenerateKey:['key-generation-dispatch','AES','keygen'],c20pGenerateKey:['key-generation-dispatch','ChaCha20-Poly1305','keygen'],mlDsaGenerateKey:['key-generation-dispatch','ML-DSA','keygen'],mlKemGenerateKey:['key-generation-dispatch','ML-KEM','keygen'],kemHybridGenerateKey:['key-generation-dispatch','hybrid-KEM','keygen'],kmacGenerateKey:['key-generation-dispatch','KMAC','keygen'],
 ecdhDeriveBits:['derive-bits-dispatch','ECDH','derive-bits'],hkdfDeriveBits:['derive-bits-dispatch','HKDF','derive-bits'],pbkdf2DeriveBits:['derive-bits-dispatch','PBKDF2','derive-bits'],argon2DeriveBits:['derive-bits-dispatch','Argon2','derive-bits'],
 kemHybridExportKey:['key-export-dispatch','hybrid-KEM','export'],exportJwk:['key-export-dispatch','JWK','export'],exportKeyJWK:['key-export-dispatch','JWK','export'],
 rsaImportKey:['key-import-dispatch','RSA','import'],ecImportKey:['key-import-dispatch','EC','import'],cfrgImportKey:['key-import-dispatch','generic-asymmetric','import'],macImportKey:['key-import-dispatch','generic-MAC','import'],aesImportKey:['key-import-dispatch','AES','import'],c20pImportKey:['key-import-dispatch','ChaCha20-Poly1305','import'],importGenericSecretKey:['key-import-dispatch','generic-key','import'],mlDsaImportKey:['key-import-dispatch','ML-DSA','import'],mlKemImportKey:['key-import-dispatch','ML-KEM','import'],kemHybridImportKey:['key-import-dispatch','hybrid-KEM','import'],
 rsaSignVerify:['sign-verify-dispatch','RSA','conditional-sign-verify'],ecdsaSignVerify:['sign-verify-dispatch','ECDSA','conditional-sign-verify'],eddsaSignVerify:['sign-verify-dispatch','EdDSA','conditional-sign-verify'],hmacSignVerify:['sign-verify-dispatch','HMAC','conditional-sign-verify'],mlDsaSignVerify:['sign-verify-dispatch','ML-DSA','conditional-sign-verify'],kmacSignVerify:['sign-verify-dispatch','KMAC','conditional-sign-verify'],
 rsaCipher:['cipher-dispatch','RSA','conditional-encrypt-decrypt'],aesCipher:['cipher-dispatch','AES','conditional-encrypt-decrypt'],c20pCipher:['cipher-dispatch','ChaCha20-Poly1305','conditional-encrypt-decrypt'],kemHybridGetPublicKey:['public-key-dispatch','hybrid-KEM','public-key'],
 mlKemEncapsulate:['encapsulation-dispatch','ML-KEM','encapsulation'],kemHybridEncaps:['encapsulation-dispatch','hybrid-KEM','encapsulation'],mlKemDecapsulate:['decapsulation-dispatch','ML-KEM','decapsulation'],kemHybridDecaps:['decapsulation-dispatch','hybrid-KEM','decapsulation']
};
function classify(n,sel,checker,sf,sp,all){
 const name=textName(sel), isCall=call(n), proof=isCall?publicProof(n,checker,sf,sp,all):null;
 let variable=n.expression;
 if(variable&&ts.isPropertyAccessExpression(variable))variable=variable.expression;
 const origin=requestOrigin(variable,checker,sf,sp,all);
 const [intent,family,role]=intentMap[name]??[isCall?'syntactic-call':'syntactic-configuration',null,null];
 let context=null;
 if(!isCall||['configuration','validation'].includes(role))context={kind:intent,observation:'source-structure-only',span:sp(n)};
 const privileged=origin?.kind?.startsWith('ambient-internal-binding')||origin?.module?.startsWith('internal/');
 const missing=['runtime-reachability','authenticated-package-identity','effective-runtime-configuration'];
 let primary='operation-or-family-not-independently-bound', adverse='same-named local helper may implement different behavior';
 if(proof){primary='authenticated-tier-unavailable';adverse='source-copy identity does not prove which runtime/loader supplies module';}
 else if(privileged){primary='privileged-loader-unverified';adverse='an ordinary loader or local binding can return a lookalike object';}
 else if(origin?.kind==='shadowed-loader'){primary='contradictory-loader-origin';adverse='local loader shadows expected ambient loader';}
 else if(context){primary='caller-context-not-primitive';adverse='branch and policy values do not imply execution or effective validation';}
 else if(origin?.module){primary='dependency-implementation-unavailable';adverse='matching module request may resolve to untrusted or missing implementation';}
 if(!proof)missing.push('public-static-provider-binding');
 const op=proof?({createHmac:['mac-create','HMAC','initialization'],update:['mac-update','HMAC','update'],digest:['mac-digest','HMAC','finalization'],timingSafeEqual:['constant-time-compare','generic-compare','comparison']}[name]??null):null;
 return {sourceIntent:{kind:intent,family,role,qualification:'syntax-and-context-only'},operation:op?.[0]??null,family:op?.[1]??null,role:op?.[2]??null,requestedModule:(proof?.module??origin?.module??null),requestKind:proof?.kind??origin?.kind??null,providerAuthority:proof?.kind??'unresolved',authenticatedAuthority:'not-established',configurationContext:context,attributeSources:{syntax:sp(sel),request:proof?.origin??origin?.coords??null,receiver:proof?.receiver??null,context:context?.span??null},missingEvidence:missing,primaryObstacle:primary,adverseExample:adverse,endpointDecisions:{source:op?'evaluable':'unsupported',provider:proof?'lexical-only':'unavailable',authority:'unavailable',caller:'copy-association-only',configuration:context?'visible-not-effective':'unavailable',runtime:'unavailable'}};
}
function analyze(entry,split,source,queued){
 const map=cpMap(source), filename='/virtual/'+entry.id+(entry.path.endsWith('.d.ts')?'.d.ts':'.js');
 const sf=ts.createSourceFile(filename,source,ts.ScriptTarget.Latest,true,filename.endsWith('.d.ts')?ts.ScriptKind.TS:ts.ScriptKind.JS);
 const options={noLib:true,noResolve:true,allowJs:true,checkJs:false};
 const host={getSourceFile:n=>n===filename?sf:undefined,writeFile(){throw Error('read-only parse');},getCurrentDirectory:()=>'/virtual',getCanonicalFileName:n=>n,useCaseSensitiveFileNames:()=>true,getNewLine:()=>'\n',fileExists:n=>n===filename,readFile:n=>n===filename?source:undefined,getDefaultLibFileName:()=>'/virtual/no-lib.d.ts'};
 const checker=ts.createProgram([filename],options,host).getTypeChecker();
 const all=[];function walk(n,depth=0){ensure(depth<512&&all.length<maxNodes,'AST bound');all.push(n);ts.forEachChild(n,c=>walk(c,depth+1));}walk(sf);
 const sp=n=>[map.toCp(n.getStart(sf)),map.toCp(n.end)];
 const base={file:entry.id,split,sourceSha256:entry.sha256,admittedPath:entry.path};
 const calls=all.filter(call), decl=all.filter(declaration);
 const siteRows=[];
 const nodeRows=[];
 const exactKeys=new Set();
 for(const q of queued){
 const a=map.to16(q.start), b=map.to16(q.end), c=map.to16(q.anchorStart), d=map.to16(q.anchorEnd);
 ensure(a<b&&c<d&&a<=c&&d<=b,'invalid nested intervals');
 const exact=all.filter(n=>n.getStart(sf)===a&&n.end===b);
 const exactSelector=all.filter(n=>n.getStart(sf)===c&&n.end===d&&ts.isIdentifier(n));
 const exactCall=exact.find(call), exactDeclaration=exact.find(declaration);
 const covering=all.filter(n=>n.getStart(sf)<=a&&n.end>=b&&n.getStart(sf)<=c&&n.end>=d).sort((x,y)=>(x.end-x.getStart(sf))-(y.end-y.getStart(sf)));
 const target=exactCall??exactDeclaration??exact.find(n=>!ts.isIdentifier(n))??covering[0];
 const sel=exactSelector[0]??selector(target)??target;
 ensure(target&&sel&&target.getStart(sf)<=a&&target.end>=b,'AST target missing');
 const nodeSpan=sp(target), selectorSpan=sp(sel), matchedSelector=selectorSpan[0]===q.anchorStart&&selectorSpan[1]===q.anchorEnd;
 // Queue coordinates can be partial statements or property/value anchors.
 // Only an actual exact call span and its actual selector can qualify as call.
 const actualSel=selector(target), actualSelector=actualSel?sp(actualSel):null;
 const exactCallSelector=Boolean(exactCall&&actualSelector?.[0]===q.anchorStart&&actualSelector[1]===q.anchorEnd);
 const row={id:q.id,...base,start:q.start,end:q.end,anchorStart:q.anchorStart,anchorEnd:q.anchorEnd,coordinateContract:'unicode-codepoint-half-open',syntaxKind:ts.SyntaxKind[target.kind],spanRelation:exact.includes(target)?'exact-ast-node':'contained-in-ast-node',astSpan:nodeSpan,astSelectorSpan:actualSelector,exactCallSelector,identifierBoundary:matchedSelector,selectorTokenSha256:hash(source.slice(c,d)),callerAttribution:{kind:'supplied-copy-association',repo:entry.repo,authenticated:false},...classify(target,sel,checker,sf,sp,all)};
 if(!exactCallSelector){row.operation=null;row.family=null;row.role=null;row.endpointDecisions.source='unsupported';}
 if(sf.parseDiagnostics.length||entry.role==='declaration'){row.operation=null;row.family=null;row.role=null;row.endpointDecisions.source='unsupported';row.providerAuthority='unresolved';row.endpointDecisions.provider='unavailable';row.primaryObstacle=sf.parseDiagnostics.length?'parser-diagnostics':'declaration-not-invocation';}
 siteRows.push(row);if(exactCallSelector)exactKeys.add(q.start+':'+q.end+':'+q.anchorStart+':'+q.anchorEnd);
 }
 const repeats=new Map();
 for(const n of [...calls,...decl]){
 const span=sp(n), s=selector(n), sSpan=s?sp(s):null;
 const sd=s?hash(s.getText(sf)):null;
 const opaqueId='JSC-'+entry.id+'-'+hash(ts.SyntaxKind[n.kind]+':'+span.join(':')+':'+(sSpan??[]).join(':')).slice(0,16);
 const links=queued.filter(q=>span[0]===q.start&&span[1]===q.end&&sSpan?.[0]===q.anchorStart&&sSpan[1]===q.anchorEnd).map(q=>q.id).sort();
 nodeRows.push({id:opaqueId,...base,kind:ts.SyntaxKind[n.kind],category:call(n)?'call-or-construction':'declaration',span,selectorSpan:sSpan,selectorTokenSha256:sd,queueIds:links,queueStatus:links.length?'listed':'unlisted',declarationOnly:entry.role==='declaration'});
 if(call(n)&&sd)repeats.set(sd,(repeats.get(sd)??0)+1);
 }
 ensure(new Set(nodeRows.map(x=>x.id)).size===nodeRows.length,'duplicate node ID');
 return {sites:siteRows,nodes:nodeRows,summary:{...base,role:entry.role,astNodes:all.length,calls:calls.length,declarations:decl.length,parseErrors:sf.parseDiagnostics.length,queue:queued.length,exactCallSelectors:exactKeys.size,unlistedCalls:nodeRows.filter(n=>n.category==='call-or-construction'&&!n.queueIds.length).length,repeatedSelectorGroups:[...repeats.values()].filter(n=>n>1).length,hashedLicensedSource:true}};
}
function main(){
 const [input,out]=process.argv.slice(2);ensure(input&&out&&process.argv.length===4,'usage: node scripts/jsbench-source-census.mjs ABS_INPUT ABS_NEW_OUTPUT');
 const root=fs.realpathSync(input), dest=path.resolve(out);ensure(!dest.startsWith(root+path.sep)&&dest!==root,'no writes inside input');
 const expansion=readJson(path.join(root,'expansion.json')),split=readJson(path.join(root,'split.json')),queue=readRows(path.join(root,'js-queue.jsonl'));
 ensure(expansion.length<=maxFiles&&queue.length<=maxQueue,'scope bound');
 const splits=new Map(split.map(x=>[x.id,x]));ensure(splits.size===split.length&&expansion.length===splits.size,'split partition');
 ensure(new Set(queue.map(x=>x.id)).size===queue.length,'duplicate label IDs');
 const summaries=[],nodes=[],sites=[],integrity=[];
 for(const e of expansion){
 const split=splits.get(e.id);ensure(split&&split.sha256===e.sha256&&split.repo===e.repo&&['repair','replication'].includes(split.split),'split mismatch');
 const b=safeRead(root,e.path), license=safeRead(root,e.license);
 ensure(hash(b)===e.sha256&&gitBlob(b)===e.blob&&license.length>0,'source digest/license mismatch');
 integrity.push({id:e.id,sourceSha256:e.sha256,blob:e.blob,split:split.split,licenseSha256:hash(license),byteLength:b.length,repo:e.repo});
 if(!/\.(?:js|ts)$/.test(e.path))continue;
 const source=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(b);
 const qs=queue.filter(x=>x.file===e.id);
 ensure(qs.every(q=>q.sourceSha256===e.sha256&&q.split===split.split&&q.language==='javascript'),'queue identity mismatch');
 const result=analyze(e,split.split,source,qs);summaries.push(result.summary);sites.push(...result.sites);nodes.push(...result.nodes);
 }
 ensure(sites.length===queue.length,'unaccounted queue IDs');
 fs.mkdirSync(dest,{recursive:false});
 write(path.join(dest,'detail-jsbench-source-sites.jsonl'),sites.sort((a,b)=>a.id.localeCompare(b.id)));
 write(path.join(dest,'detail-jsbench-source-census.jsonl'),nodes.sort((a,b)=>a.id.localeCompare(b.id)));
 write(path.join(dest,'detail-jsbench-source-files.jsonl'),summaries);
 write(path.join(dest,'detail-jsbench-source-admission.jsonl'),integrity);
 const summary={version:1,typescript:ts.version,files:summaries.length,licensedInputs:integrity.length,repositoryGroups:new Set(integrity.map(x=>x.repo)).size,sourceQueue:sites.length,nodes:summaries.reduce((a,b)=>a+b.astNodes,0),calls:summaries.reduce((a,b)=>a+b.calls,0),declarations:summaries.reduce((a,b)=>a+b.declarations,0),parseErrors:summaries.reduce((a,b)=>a+b.parseErrors,0),exactCallSelectors:sites.filter(x=>x.exactCallSelector).length,publicLexical:sites.filter(x=>x.providerAuthority==='public-lexical').length,publicConstReceiver:sites.filter(x=>x.providerAuthority==='public-const-receiver').length,unlistedCalls:summaries.reduce((a,b)=>a+b.unlistedCalls,0),exposure:'neutral candidate coordinates, supplied source bytes and manifest; requested old aggregate metrics known; no previous labels or predictions used',inputDigests:Object.fromEntries(['expansion.json','split.json','js-queue.jsonl'].map(n=>[n,hash(fs.readFileSync(path.join(root,n)))]))};
 summary.members=Object.fromEntries(fs.readdirSync(dest).sort().map(n=>[n,hash(fs.readFileSync(path.join(dest,n)))]));
 write(path.join(dest,'detail-jsbench-source-seal.jsonl'),[summary]);console.log(JSON.stringify(summary));
}
export {analyze, cpMap, safeRead};
if(process.argv[1]&&path.resolve(process.argv[1])===fileURLToPath(import.meta.url))main();

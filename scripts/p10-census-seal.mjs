// Source-only, independently reviewed pinned development census. No detector imports
// or execution of input sources. Geometry private; exported evidence uses hashes.
// File-scoped review selectors are truth annotation, not scanner behavior.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
const [kit,scanner,pinned,out]=process.argv.slice(2).map(x=>path.resolve(x));
if(!out)throw Error('usage: kit scanner pinned fresh-output');
const ts=createRequire(path.join(scanner,'package.json'))('typescript');
const sha=b=>createHash('sha256').update(b).digest('hex'), read=p=>JSON.parse(fs.readFileSync(p,'utf8'));
const manifest=read(path.join(kit,'field-inputs.json'));
const labels=[],regions=[],fileReviews=[],inputs=[];
const reason={
'OWN-TS-01':'Named Node module import, local immutable literal SHA-256 wrapper; direct call ranges distinct, caller ranges are not additional provider factory origins.',
'OWN-TS-02':'Global feature-tested crypto.randomUUID without explicit public-module provider binding; no exact caller/provider claim.',
'OWN-TS-03':'Named Node digest chain in comparison guard; source operation not runtime integrity enforcement.',
'OWN-TS-04':'Named Node digest chain for input identity; metadata/configuration unrelated to cryptographic provider selection.',
'OWN-TS-05':'Named Node digest chain for identity; parser/source text or module references are not cryptographic calls.',
'OWN-TS-06':'Two literal public Node digest chains plus direct immutable local wrapper caller ranges; not additional provider origins.',
'REF-01':'Relative signing and key validation helper calls, dynamic header algorithm; package identity/runtime operation role not established by these callers.',
'REF-02':'Relative verification/key helpers; local helper request for algorithm setting and membership guard are source configuration syntax only, not proven validation semantics.',
'REF-03':'Named Node digest chain, runtime argument chooses family; generic role/provider only.',
'REF-04':'Algorithm-to-string selector branches; no authoritative public crypto invocation; no effective selected family.',
'REF-05':'Node namespace public HMAC factory and local receiver lifecycle; promisified namespace sign alias, generic signature role and dynamic digest/key.',
'REF-06':'Node namespace constant-time comparison and promisified verify alias, no inferred verified signature result; relative sign/key helpers ambiguous.',
'REF-07':'Type declarations and comments only, no executable source call.',
'REF-08':'Type declarations and comments only, no executable source call.',
'REF-09':'CJS literal jws request and decode call: token decoding only, not verification.',
'REF-10':'Semver feature gate; correctly empty public operation/config region.',
'REF-11':'Local policy maps keyed by key type/algorithm and guarded membership/curve comparisons; literal syntax, no selected effective policy or provider of supplied key.',
'REF-12':'CJS explicit public Node key constructors and JWS sign/sign stream calls, dynamic algorithm; local policy declaration/mutation and schema alias; runtime policy selection unknown.',
'REF-13':'CJS public key constructors and JWS verify call, runtime algorithm; local default/allowlist/guard and conditional mutations; effective validation, caller identity unproved.',
'REF-14':'Privileged Node internalBinding crypto and internal module handles; no public module authority by those calls.',
'REF-15':'Privileged internal derivation wrapper, private handles and selectors; no public module invocation authority.',
'REF-16':'Privileged internal MAC jobs and key semantics; no public provider origin.',
'REF-17':'Privileged derivation wrapper and validators, internal dispatch; no public module authority.',
'REF-18':'Privileged internal signature implementation with dynamic handles and methods; no public caller proof.',
'REF-19':'Privileged internal WebCrypto implementation with dispatch and normalization; internal requests and method implementation are not public receiver proof.'
};
function geom(sf,n){return [n.getStart(sf),n.getEnd()];}
function emit(m,sf,n,fields){
 const [start,end]=geom(sf,n);
 if(start>=end)throw Error('empty geometry');
 const labelId='P10-'+sha(JSON.stringify([m.id,start,end,fields.mode,fields.origin,fields.operation,fields.role,fields.setting,fields.settingStart,fields.settingEnd])).slice(0,32);
 labels.push({labelId,fileId:m.id,start,end,state:'positive',...fields});
}
function emitOp(m,sf,n,operation,role,provider,family,{ordinary=false,authority='public-module-source',origin='call'}={}){
 const meta={operation,role,provider,family,authority,scope:'lexical source only; runtime, caller linkage and successful protection unproved'};
 emit(m,sf,n,{...meta,origin,mode:['optional']});
 if(ordinary)emit(m,sf,n,{...meta,origin:'call',mode:['ordinary']});
}
function emitCfg(m,sf,n,conf,category,setting,relation,settingState='explicit',authority='local-policy-syntax'){
 const [settingStart,settingEnd]=geom(sf,conf);
 emit(m,sf,n,{origin:'configuration',operation:'configuration',role:null,provider:null,family:null,mode:['configuration'],category,setting,settingState,settingStart,settingEnd,relation,authority,scope:'syntactic observation only; effective runtime policy/selected value unproved'});
}
const declKind=(n,name)=>ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.name.text===name;
const statement=n=>ts.isVariableDeclarationList(n.parent)&&ts.isVariableStatement(n.parent.parent)&&n.parent.declarations.length===1?n.parent.parent:n;
const configLexical=['OWN-TS-01','OWN-TS-03','OWN-TS-04','OWN-TS-05','OWN-TS-06'];
for(const m of manifest){
 const ext=m.path.endsWith('.d.ts')?'.d.ts':path.extname(m.path);
 const localPath=path.join(pinned,m.id+ext),raw=fs.readFileSync(localPath);
 if(sha(raw)!==m.sha256)throw Error('source digest mismatch '+m.id);
 const src=raw.toString('utf8');if(!Buffer.from(src,'utf8').equals(raw))throw Error('invalid source encoding');
 const sf=ts.createSourceFile(m.id+ext,src,ts.ScriptTarget.Latest,true,ext==='.js'?ts.ScriptKind.JS:ts.ScriptKind.TS);
 if(sf.parseDiagnostics.length)throw Error('source parse '+m.id);
 let calls=0,newCalls=0,decls=0,refs=0,configSyntax=0;const callsSeen=new Set(),nodesSeen=new Set();
 const walk=n=>{
  if(ts.isCallExpression(n)||ts.isNewExpression(n)){
   const before=labels.length,callee=n.expression.getText(sf);
   if(ts.isCallExpression(n))calls++;else newCalls++;
   if(configLexical.includes(m.id)||m.id==='REF-03'){
    const fam=m.id==='REF-03'?'Digest API':'SHA-256';
    if(callee==='createHash'){
     if(m.id!=='REF-03'&&(!ts.isStringLiteral(n.arguments[0])||n.arguments[0].text!=='sha256'))throw Error('literal changed');
     emitOp(m,sf,n,'digest','digest-configuration','node:crypto',fam,{ordinary:true,origin:'configuration'});
     emitCfg(m,sf,n,n.arguments[0],'algorithm-selector','digest-configuration','argument',m.id==='REF-03'?'uncertain':'explicit','public-module-configuration');
    }else if(callee.startsWith('createHash(')&&callee.endsWith('.update'))emitOp(m,sf,n,'digest','update','node:crypto',fam);
    else if(callee.startsWith('createHash(')&&callee.endsWith('.digest'))emitOp(m,sf,n,'digest','digest','node:crypto',fam);
    else if((m.id==='OWN-TS-01'&&callee==='digest')||(m.id==='OWN-TS-06'&&callee==='contextDigest'))emitOp(m,sf,n,'digest','digest','node:crypto','SHA-256',{authority:'local-wrapper-caller'});
   }
   if(m.id==='REF-05'){
    if(callee==='crypto.createHmac'){
     emitOp(m,sf,n,'mac','mac-configuration','node:crypto','HMAC',{ordinary:true,origin:'configuration'});
     emitCfg(m,sf,n,n.arguments[0],'algorithm-selector','mac-configuration','argument','uncertain','public-module-configuration');
    }else if(callee==='hmac.update')emitOp(m,sf,n,'mac','update','node:crypto','HMAC');
    else if(callee==='hmac.digest')emitOp(m,sf,n,'mac','digest','node:crypto','HMAC');
    else if(callee==='oneShotSign')emitOp(m,sf,n,'signing','signing','node:crypto','Signature API');
   }
   if(m.id==='REF-06'){
    if(callee==='crypto.timingSafeEqual')emitOp(m,sf,n,'comparison','comparison','node:crypto',null);
    if(callee==='oneShotVerify')emitOp(m,sf,n,'verification','verification','node:crypto','Signature API');
   }
   if(m.id==='REF-09'&&callee==='jws.decode')emitOp(m,sf,n,'token-decoding','token-decoding','jws',null);
   if(m.id==='REF-12'||m.id==='REF-13'){
    const role=({createPrivateKey:'private-key-import',createPublicKey:'public-key-import',createSecretKey:'secret-key-import'})[callee];
    if(role)emitOp(m,sf,n,'key-import',role,'node:crypto','Key API');
    if(callee==='jws.createSign')emitOp(m,sf,n,'signing','signature-configuration','jws',null,{origin:'configuration'});
    if(callee==='jws.sign')emitOp(m,sf,n,'signing','signing','jws',null);
    if(callee==='jws.verify')emitOp(m,sf,n,'verification','verification','jws',null);
    if(callee==='SUPPORTED_ALGS.splice'||callee==='PUB_KEY_ALGS.splice'||callee==='RSA_KEY_ALGS.splice'){
     if(n.arguments.length<3||!ts.isStringLiteral(n.arguments[2]))throw Error('policy mutation shape');
     emitCfg(m,sf,n,n.arguments[2],'jwt-algorithm-allowlist','policy-mutation','mutation');
    }
    if(callee==='options.algorithms.indexOf')emitCfg(m,sf,n,n.arguments[0],'jwt-algorithm-allowlist','policy-membership-check','validation');
   }
   if(m.id==='REF-02'){
    if(callee==='validateAlgorithms')emitCfg(m,sf,n,n.arguments[1],'jwt-algorithm-allowlist','policy-helper-request','argument','uncertain');
    if(callee==='algorithms.has')emitCfg(m,sf,n,n.arguments[0],'jwt-algorithm-allowlist','policy-membership-check','validation');
   }
   if(m.id==='REF-11'&&callee==='allowedAlgorithms.includes')emitCfg(m,sf,n,n.arguments[0],'jwt-algorithm-allowlist','policy-membership-check','validation');
   const [start,end]=geom(sf,n);
   if(labels.length>before)callsSeen.add(JSON.stringify([start,end]));
   // Enumerate remaining regions, do not invent negative endpoint labels from
   // arbitrary strings/callable names. Provably empty public declaration and
   // semver controls separate from unresolved internal/private/relative calls.
   const marked=labels.length>before;
   regions.push({id:'RG-'+sha(JSON.stringify([m.id,start,end])).slice(0,32),fileId:m.id,start,end,state:marked?'reviewed-positive-syntax':m.id==='REF-10'?'reviewed-empty-public':m.id==='REF-04'?'non-public-selector':m.id>='REF-14'&&m.id.startsWith('REF-')?'private-or-nonpublic-region':'unassessed-call',reason:marked?'predeclared source role(s) at this node':reason[m.id]});
  }
  if(ts.isVariableDeclaration(n)&&n.initializer){
   if(m.id==='REF-11'&&(declKind(n,'allowedAlgorithmsForKeys')||declKind(n,'allowedCurves')))
    emitCfg(m,sf,statement(n),n.initializer,declKind(n,'allowedCurves')?'curve':'jwt-algorithm-allowlist','policy-declaration','declaration');
   if(m.id==='REF-12'&&declKind(n,'SUPPORTED_ALGS'))emitCfg(m,sf,statement(n),n.initializer,'jwt-algorithm-allowlist','policy-declaration','declaration');
   if(m.id==='REF-13'&&['PUB_KEY_ALGS','RSA_KEY_ALGS','EC_KEY_ALGS','HS_ALGS'].some(x=>declKind(n,x)))emitCfg(m,sf,statement(n),n.initializer,'jwt-algorithm-allowlist','policy-declaration','declaration');
  }
  if(ts.isBinaryExpression(n)){
   if(m.id==='REF-11'&&n.left.getText(sf)==='keyCurve'&&n.right.getText(sf)==='allowedCurve'&&n.operatorToken.kind===ts.SyntaxKind.ExclamationEqualsEqualsToken)
    emitCfg(m,sf,n,n.operatorToken,'curve','policy-membership-check','validation');
   if(m.id==='REF-13'&&n.left.getText(sf)==='options.algorithms'&&n.operatorToken.kind===ts.SyntaxKind.EqualsToken&&['PUB_KEY_ALGS','RSA_KEY_ALGS','EC_KEY_ALGS','HS_ALGS'].includes(n.right.getText(sf))){
    emitCfg(m,sf,ts.isExpressionStatement(n.parent)?n.parent:n,n.right,'jwt-algorithm-allowlist','policy-default-assignment','default-assignment');
   }
  }
  decls+=Number(ts.isFunctionLike(n)||ts.isTypeAliasDeclaration(n)||ts.isInterfaceDeclaration(n));
  refs+=Number(ts.isIdentifier(n));configSyntax+=Number(ts.isStringLiteralLike(n)||ts.isObjectLiteralExpression(n)||ts.isArrayLiteralExpression(n));
  ts.forEachChild(n,walk);
 };walk(sf);
 const here=labels.filter(x=>x.fileId===m.id),counts={};
 for(const l of here)counts[l.authority]=(counts[l.authority]??0)+1;
 fileReviews.push({id:m.id,sourceSha256:m.sha256,reason:reason[m.id],counts:{calls,newCalls,decls,refs,configSyntax},positiveLabels:here.length,authorities:counts,emptyPublic:m.stratum==='declaration-only'||m.id==='REF-10',declarationOnly:m.stratum==='declaration-only',privilegedOnly:m.id.startsWith('REF-')&&Number(m.id.slice(4))>=14});
 inputs.push({id:m.id,stratum:m.stratum,sha256:m.sha256,group:m.source==='original-snapshot'?'first-party':m.unit,relativePath:m.source==='original-snapshot'?m.path:m.path.split('/').slice(2).join('/'),localPath});
}
if(inputs.length!==25||new Set(labels.map(x=>x.labelId)).size!==labels.length)throw Error('input/label identity');
const sort=(a,b)=>(a.labelId||a.id).localeCompare(b.labelId||b.id);
labels.sort(sort);regions.sort(sort);fileReviews.sort(sort);inputs.sort(sort);
// Verify exact UTF-16 offset convention with inert astral/CRLF/Unicode line separator.
const geometryProbe='const x="😀";\r\ncall("x");\u2028call("y")';
const gf=ts.createSourceFile('geometry.ts',geometryProbe,ts.ScriptTarget.Latest,true,ts.ScriptKind.TS),gc=[];
const walkG=n=>{if(ts.isCallExpression(n))gc.push(geom(gf,n));ts.forEachChild(n,walkG)};walkG(gf);
if(gc.length!==2||geometryProbe.slice(...gc[0])!=='call("x")'||geometryProbe.slice(...gc[1])!=='call("y")'||gf.getLineAndCharacterOfPosition(gc[0][0]).line!==1||gf.getLineAndCharacterOfPosition(gc[1][0]).line!==2)throw Error('geometry probe');
fs.mkdirSync(out,{mode:0o700});
const write=(n,d)=>fs.writeFileSync(path.join(out,n),JSON.stringify(d),{flag:'wx',mode:0o600});
write('labels.json',labels);write('regions.json',regions);write('review-a.json',fileReviews);write('manifest.json',inputs);
write('seal.json',{endpoint:'phase10-public-source-v2',scope:'new development-only source-first geometry, not reproduction of missing historical label positions',hashes:Object.fromEntries(['labels.json','regions.json','review-a.json'].map(n=>[n,sha(fs.readFileSync(path.join(out,n)))])),geometryAssertions:['astral-utf16','crlf-single-line','unicode-separator'],files:inputs.length,labels:labels.length,regions:regions.length});
console.log(fs.readFileSync(path.join(out,'seal.json'),'utf8'));

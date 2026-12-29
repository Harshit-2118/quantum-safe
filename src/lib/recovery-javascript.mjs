import {invalidSyntax} from "./javascript-syntax.mjs";
// Opt-in syntax inventory. No project module resolution or execution.
// Explicit import provenance means a syntactic request, not proof of installed
// or deployed provider. Never recognize Node's privileged internalBinding().
import ts from 'typescript';
import {posix} from 'node:path';

const MAX_BYTES = 512 * 1024, MAX_NODES = 50000, MAX_FACTS = 2000;
const CRYPTO = new Set(['crypto','node:crypto']);
const PROVIDERS = new Set([...CRYPTO,'node:util','util','jws','jsonwebtoken','jose',
  'internal/crypto/rsa','internal/crypto/ec','internal/crypto/cfrg',
  'internal/crypto/mac','internal/crypto/aes','internal/crypto/chacha20_poly1305',
  'internal/crypto/ml_dsa','internal/crypto/ml_kem','internal/crypto/kem_hybrids',
  'internal/crypto/diffiehellman','internal/crypto/hkdf','internal/crypto/pbkdf2',
  'internal/crypto/argon2','internal/crypto/keys','internal/crypto/hash',
  'internal/crypto/random','internal/crypto/util','internal/crypto/webcrypto_util']);
const HASH = new Map([
  ['md5','MD5'], ['sha1','SHA-1'], ['sha224','SHA-224'], ['sha256','SHA-256'],
  ['sha384','SHA-384'], ['sha512','SHA-512'], ['sha3256','SHA3-256'],
  ['sha3384','SHA3-384'], ['sha3512','SHA3-512']]);
const DIGESTS=new Set(HASH.values());
const ALGS = new Map([
  ['aesgcm','AES-GCM'],['aescbc','AES-CBC'],['aesctr','AES-CTR'],['aeskw','AES-KW'],
  ['rsassapkcs1v15','RSA'],['rsapss','RSA-PSS'],['rsaoaep','RSA-OAEP'],
  ['ecdsa','ECDSA'],['ecdh','ECDH'],['ed25519','Ed25519'],['ed448','Ed448'],
  ['x25519','X25519'],['x448','X448'],['hmac','HMAC'],['pbkdf2','PBKDF2'],
  ['hkdf','HKDF'],['mlkem768','ML-KEM-768'],['mldsa65','ML-DSA-65']]);
const literal = n => n && (ts.isStringLiteral(n)||ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null;
const HASH_SPELLINGS=new Map([
  ['md5','md5'],['sha1','sha1'],['sha-1','sha1'],['sha224','sha224'],['sha-224','sha224'],
  ['sha256','sha256'],['sha-256','sha256'],['sha384','sha384'],['sha-384','sha384'],
  ['sha512','sha512'],['sha-512','sha512'],['sha3-256','sha3256'],['sha3-384','sha3384'],['sha3-512','sha3512']]);
const WEB_SPELLINGS=new Map([
  ['sha-1','sha1'],['sha-256','sha256'],['sha-384','sha384'],['sha-512','sha512'],
  ['sha3-256','sha3256'],['sha3-384','sha3384'],['sha3-512','sha3512'],
  ['aes-gcm','aesgcm'],['aes-cbc','aescbc'],['aes-ctr','aesctr'],['aes-kw','aeskw'],
  ['rsassa-pkcs1-v1_5','rsassapkcs1v15'],['rsa-pss','rsapss'],['rsa-oaep','rsaoaep'],
  ['ecdsa','ecdsa'],['ecdh','ecdh'],['ed25519','ed25519'],['ed448','ed448'],
  ['x25519','x25519'],['x448','x448'],['hmac','hmac'],['pbkdf2','pbkdf2'],
  ['hkdf','hkdf'],['ml-kem-768','mlkem768'],['ml-dsa-65','mldsa65']]);
const spelling=(table,value)=>typeof value==='string'?(table.get(value.toLowerCase())??''):'';
function validWebFamily(method,family){
  if(!family)return false;
  const mac=family==='HMAC'||family.startsWith('HMAC-');
  const sig=mac||['RSA','RSA-PSS','ECDSA','Ed25519','Ed448','ML-DSA-65'].includes(family);
  const enc=['AES-GCM','AES-CBC','AES-CTR','RSA-OAEP'].includes(family);
  const derivation=['PBKDF2','HKDF','ECDH','X25519','X448'].includes(family);
  if(method==='digest')return DIGESTS.has(family);
  if(method==='sign'||method==='verify')return sig;
  if(method==='encrypt'||method==='decrypt')return enc;
  if(method==='wrapKey'||method==='unwrapKey')return enc||family==='AES-KW';
  if(method==='deriveKey'||method==='deriveBits')return derivation;
  if(method==='importKey')return sig||enc||derivation||['AES-KW','ML-KEM-768'].includes(family);
  if(method==='generateKey')return sig||enc||['ECDH','X25519','X448','AES-KW','ML-KEM-768'].includes(family);
  return false;
}
const JOSE_ALGS=new Map([
 ['HS256','HMAC-SHA256'],['HS384','HMAC-SHA384'],['HS512','HMAC-SHA512'],
 ['RS256','RSA'],['RS384','RSA'],['RS512','RSA'],
 ['PS256','RSA-PSS'],['PS384','RSA-PSS'],['PS512','RSA-PSS'],
 ['ES256','ECDSA'],['ES384','ECDSA'],['ES512','ECDSA'],['EdDSA','EdDSA']]);
function closedProperty(n,key){
 if(!n||!ts.isObjectLiteralExpression(n)||n.properties.some(p=>!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name)))return null;
 const matching=n.properties.filter(p=>p.name.text===key);
 return matching.length===1?matching[0].initializer:null;
}
const api=(family,operation,role,origin='call')=>({family,operation,role,origin});
const NODE={
  createHash:api('Digest API','digest','digest-configuration','configuration'),
  createHmac:api('HMAC','mac','mac-configuration','configuration'),
  hash:api('Digest API','digest','digest'),
  createCipheriv:api('Cipher API','encryption','cipher-configuration','configuration'),
  createDecipheriv:api('Cipher API','decryption','cipher-configuration','configuration'),
  createSign:api('Signature API','signing','signature-configuration','configuration'),
  createVerify:api('Signature API','verification','verification-configuration','configuration'),
  sign:api('Signature API','signing','signing'),
  verify:api('Signature API','verification','verification'),
  publicEncrypt:api('RSA','encryption','encryption'),
  privateEncrypt:api('RSA','encryption','encryption'),
  publicDecrypt:api('RSA','decryption','decryption'),
  privateDecrypt:api('RSA','decryption','decryption'),
  timingSafeEqual:api('constant-time comparison','comparison','comparison'),
  createPrivateKey:api('Key API','key-import','private-key-import'),
  createPublicKey:api('Key API','key-import','public-key-import'),
  createSecretKey:api('Key API','key-import','secret-key-import'),
  generateKey:api('Key API','key-generation','key-generation'),
  generateKeySync:api('Key API','key-generation','key-generation'),
  generateKeyPair:api('Key API','key-generation','key-generation'),
  generateKeyPairSync:api('Key API','key-generation','key-generation'),
  pbkdf2:api('PBKDF2','kdf','key-derivation'),
  pbkdf2Sync:api('PBKDF2','kdf','key-derivation'),
  scrypt:api('scrypt','kdf','key-derivation'), scryptSync:api('scrypt','kdf','key-derivation'),
  hkdf:api('HKDF','kdf','key-derivation'), hkdfSync:api('HKDF','kdf','key-derivation'),
  randomBytes:api('CSPRNG','randomness','generation'),randomFill:api('CSPRNG','randomness','generation'),
  randomFillSync:api('CSPRNG','randomness','generation'),randomInt:api('CSPRNG','randomness','generation'),
  randomUUID:api('CSPRNG','randomness','generation'),getRandomValues:api('CSPRNG','randomness','generation'),
};
const WEB={
 digest:api('Digest API','digest','digest'),sign:api('Signature API','signing','signing'),
 verify:api('Signature API','verification','verification'),
 encrypt:api('Cipher API','encryption','encryption'),decrypt:api('Cipher API','decryption','decryption'),
 generateKey:api('Key API','key-generation','key-generation'),
 importKey:api('Key API','key-import','key-import'),exportKey:api('Key API','key-export','key-export'),
 deriveBits:api('KDF API','kdf','key-derivation'),deriveKey:api('KDF API','kdf','key-derivation'),
 wrapKey:api('Key API','key-wrap','key-wrap'),unwrapKey:api('Key API','key-unwrap','key-unwrap')
};
// Exact module/API pairs. This is module-specifier evidence only, and is
// deliberately not authority over a native internal binding.
const keygen=f=>api(f,'key-generation','key-generation');
const keyimport=f=>api(f,'key-import','key-import');
const keyexport=f=>api(f,'key-export','key-export');
const signature=f=>api(f,'signature','sign-or-verify');
const cipher=f=>api(f,'cipher','cipher-or-wrap');
const encapsulation=f=>api(f,'encapsulate','encapsulation');
const decapsulation=f=>api(f,'decapsulate','decapsulation');
const normalizedMethods=new Set(['digest','generateKey','deriveBits','deriveKey','importKey','exportKey','wrapKey','unwrapKey','encrypt','decrypt','sign','verify','encapsulate','decapsulate','get key length','get shared key length']);
const INTERNAL={
 'internal/crypto/rsa':{rsaKeyGenerate:keygen('RSA'),rsaImportKey:keyimport('RSA'),rsaExportKey:keyexport('RSA'),rsaSignVerify:signature('RSA'),rsaCipher:cipher('RSA-OAEP')},
 'internal/crypto/cfrg':{cfrgGenerateKey:keygen('CFRG'),cfrgImportKey:keyimport('CFRG'),cfrgExportKey:keyexport('CFRG'),eddsaSignVerify:signature('EdDSA')},
 'internal/crypto/ec':{ecGenerateKey:keygen('EC'),ecImportKey:keyimport('EC'),ecExportKey:keyexport('EC'),ecdsaSignVerify:signature('ECDSA')},
 'internal/crypto/aes':{aesGenerateKey:keygen('AES'),aesImportKey:keyimport('AES'),aesCipher:cipher('AES')},
 'internal/crypto/chacha20_poly1305':{c20pGenerateKey:keygen('ChaCha20-Poly1305'),c20pImportKey:keyimport('ChaCha20-Poly1305'),c20pCipher:cipher('ChaCha20-Poly1305')},
 'internal/crypto/ml_dsa':{mlDsaGenerateKey:keygen('ML-DSA'),mlDsaImportKey:keyimport('ML-DSA'),mlDsaExportKey:keyexport('ML-DSA'),mlDsaSignVerify:signature('ML-DSA')},
 'internal/crypto/ml_kem':{mlKemGenerateKey:keygen('ML-KEM'),mlKemImportKey:keyimport('ML-KEM'),mlKemExportKey:keyexport('ML-KEM'),mlKemEncapsulate:encapsulation('ML-KEM'),mlKemDecapsulate:decapsulation('ML-KEM')},
 'internal/crypto/kem_hybrids':{kemHybridGenerateKey:keygen('Hybrid KEM'),kemHybridImportKey:keyimport('Hybrid KEM'),kemHybridExportKey:keyexport('Hybrid KEM'),kemHybridEncaps:encapsulation('Hybrid KEM'),kemHybridDecaps:decapsulation('Hybrid KEM')},
 'internal/crypto/diffiehellman':{ecdhDeriveBits:api('KDF API','kdf','key-derivation')},
 'internal/crypto/hkdf':{hkdfDeriveBits:api('HKDF','kdf','key-derivation'),validateHkdfDeriveBitsLength:api('HKDF','configuration','key-length-validation','configuration')},
 'internal/crypto/pbkdf2':{pbkdf2DeriveBits:api('PBKDF2','kdf','key-derivation'),validatePbkdf2DeriveBits:api('PBKDF2','configuration','key-length-validation','configuration')},
 'internal/crypto/argon2':{argon2DeriveBits:api('Argon2','kdf','key-derivation'),validateArgon2DeriveBitsLength:api('Argon2','configuration','key-length-validation','configuration')},
 'internal/crypto/mac':{
   hmacSignVerify:api('HMAC','mac','mac'),hmacGenerateKey:api('HMAC','key-generation','key-generation'),
   hmacImportKey:api('HMAC','key-import','key-import'),macImportKey:keyimport('MAC'),kmacGenerateKey:keygen('KMAC'),kmacSignVerify:api('KMAC','mac','mac')},
 'internal/crypto/hash':{asyncDigest:api('Digest API','digest','digest')},
 'internal/crypto/random':{getRandomValues:api('CSPRNG','randomness','generation'),randomUUID:api('CSPRNG','randomness','generation')},
 'internal/crypto/keys':{
   importGenericSecretKey:api('Key API','key-import','secret-key-import'),
   prepareSecretKey:api('Key API','key-management','key-preparation'),
   preparePrivateKey:api('Key API','key-management','key-preparation'),
   preparePublicOrPrivateKey:api('Key API','key-management','key-preparation')},
 'internal/crypto/webcrypto_util':{
   importSecretKey:keyimport('Key API'),importJwkSecretKey:keyimport('Key API'),
   validateKeyUsages:api('Key API','configuration','key-usage-validation','configuration'),
   validateUsagesNotEmpty:api('Key API','configuration','key-usage-validation','configuration'),
   validateJwk:api('Key API','configuration','key-validation','configuration')},
 'internal/crypto/util':{
   validateAlgorithm:api('Crypto API','configuration','algorithm-validation','configuration'),
   validateKmacKeyLength:api('KMAC','configuration','key-length-validation','configuration')},
};
const cipherFamily=s=>{
  const m=typeof s==='string'&&/^aes-(?:128|192|256)-(gcm|cbc|ctr)$/i.exec(s);
  if(m)return 'AES-'+m[1].toUpperCase();
  if(typeof s==='string'&&s.toLowerCase()==='chacha20-poly1305')return 'ChaCha20-Poly1305';
  return null;
};
// Exact public key-generation selectors only. An API argument denotes a
// requested algorithm, not the generated key, provider availability or runtime.
const nodePairFamilies=new Map([
  ['rsa','RSA'],['rsa-pss','RSA-PSS'],['ec','EC'],['ed25519','Ed25519'],
  ['ed448','Ed448'],['x25519','X25519'],['x448','X448']]);
const nodeSecretFamilies=new Map([['hmac','HMAC'],['aes','AES']]);
const rsaByteMethods=new Set(['publicEncrypt','privateEncrypt','publicDecrypt','privateDecrypt']);
const keyFactories=new Set(['createPrivateKey','createPublicKey','createSecretKey','generateKeySync']);
const receiverFactories=new Set(['createHash','createHmac','createSign','createVerify','createCipheriv','createDecipheriv',...keyFactories]);
const callbackAPIs=new Set(['sign','verify','pbkdf2','scrypt','hkdf','randomBytes','randomFill','randomInt','generateKey','generateKeyPair']);
function member(n){
  if(ts.isPropertyAccessExpression(n)&&!ts.isOptionalChain(n))return n.name.text;
  if(ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n))return literal(n.argumentExpression);
  return null;
}
function selector(n){
  // A TypeScript non-null assertion belongs to the operation, not its name.
  while(ts.isNonNullExpression(n))n=n.expression;
  return ts.isPropertyAccessExpression(n)?n.name:ts.isElementAccessExpression(n)?n.argumentExpression:n;
}
function isAssignment(node){return ts.isBinaryExpression(node)&&node.operatorToken.kind>=ts.SyntaxKind.FirstAssignment&&node.operatorToken.kind<=ts.SyntaxKind.LastAssignment;}
function scan(source, language, options={}){
  const profile={reexportParses:0,reexportAstHits:0,reexportResolutions:0,reexportMemoHits:0};
  const profiled=result=>options.profile===true?{...result,analysis:{...profile}}:result;
  const empty=(status,reason)=>profiled({status,reasons:reason?[reason]:[],facts:[]});
  if(typeof source!=='string'||Buffer.byteLength(source,'utf8')>MAX_BYTES)return empty('rejected','source-cap');
  if(!['javascript','typescript'].includes(language))return empty('rejected','unsupported-language');
  if(options.declaration===true||options.role==='declaration')return empty('parsed',null);
  const name=language==='typescript'?'source.ts':'source.js';
  const sf=ts.createSourceFile(name,source,ts.ScriptTarget.Latest,true,language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
  if(invalidSyntax(ts,sf))return empty('partial','syntax-error');
  const compilerOptions={allowJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
  const host={...ts.createCompilerHost(compilerOptions),getSourceFile:n=>n===name?sf:undefined,
    fileExists:n=>n===name,readFile:n=>n===name?source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
  const checker=ts.createProgram([name],compilerOptions,host).getTypeChecker();
  let nodes=[], queue=[sf], population=0;
  while(queue.length){
    const node=queue.pop();if(++population>MAX_NODES)return empty('partial','node-cap');
    nodes.push(node);const children=[];ts.forEachChild(node,n=>{children.push(n);});queue.push(...children.reverse());
  }
  // Intraprocedural declaration identity; lexical shadowing is handled by TS
  // symbols, not identifier spelling. Multiple declarations are ambiguous.
  const symbol=n=>ts.isIdentifier(n)&&ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):checker.getSymbolAtLocation(n);
  // A unique syntactic declaration alone is not enough for var/let/function
  // authority. Record writes by lexical symbol, including destructuring.
  const writes=new Set();let globalRequireWrite=false;
  function noteWrite(n){
    if(!n)return;
    if(ts.isIdentifier(n)){const k=symbol(n);if(k)writes.add(k);if(n.text==='require'&&!k?.declarations?.length)globalRequireWrite=true;return;}
    if(ts.isArrayLiteralExpression(n)||ts.isObjectLiteralExpression(n)){
      for(const v of (n.elements??n.properties)){
        if(ts.isShorthandPropertyAssignment(v)){const k=checker.getShorthandAssignmentValueSymbol(v);if(k)writes.add(k);if(v.name.text==='require'&&!k?.declarations?.length)globalRequireWrite=true;}
        else if(ts.isPropertyAssignment(v))noteWrite(v.initializer);
        else if(ts.isSpreadAssignment(v)||ts.isSpreadElement(v))noteWrite(v.expression);
        else if(ts.isBinaryExpression(v)&&isAssignment(v))noteWrite(v.left);
        else noteWrite(v);
      }
    }
    if(ts.isParenthesizedExpression(n))noteWrite(n.expression);
  }
  for(const n of nodes){
    if(isAssignment(n))noteWrite(n.left);
    if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))noteWrite(n.operand);
    if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer))noteWrite(n.initializer);
  }
  const declaration=(n,mutation=false)=>{
    const k=symbol(n);if(!k||(!mutation&&writes.has(k)))return null;
    const ds=k.declarations?.filter(d=>!ts.isIdentifier(d));
    if(ds?.length===1)return ds[0];
    // A TypeScript overload set has exactly one executable implementation in
    // the same lexical scope; ambient or duplicate bodies are not authority.
    if(language==='typescript'&&ds?.length>1&&ds.every(d=>ts.isFunctionDeclaration(d)&&
      d.parent===ds[0].parent&&!d.modifiers?.some(m=>m.kind===ts.SyntaxKind.DeclareKeyword))){
      const bodies=ds.filter(d=>!!d.body);if(bodies.length===1)return bodies[0];
    }
    return null;
  };
  // Resolve only a function with a single expression return and simple
  // parameters. This is finite lexical substitution, never execution.
  // Reject defaults/rest/destructuring, writes, asynchronous/generator
  // wrappers, recursive exhaustion and ambiguous declarations.
  function simpleReturn(n,args,bindings,useSite=null){
    if(!ts.isIdentifier(n)||args.some(ts.isSpreadElement))return null;
    let d=declaration(n),target=n;
    // Immutable local function aliases preserve their unique implementation;
    // never chase a mutable binding or a member/getter as a helper alias.
    for(let depth=0;d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)&&d.initializer&&ts.isIdentifier(d.initializer);depth++){
      if(depth>=8||!(d.parent.flags&ts.NodeFlags.Const)||laterDeclaration(d,target,useSite))return null;
      target=d.initializer;d=declaration(target);
    }
    if(d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)){
      if(laterDeclaration(d,target,useSite))return null;
      d=d.initializer;
    }
    if(!d||!(ts.isFunctionDeclaration(d)||ts.isFunctionExpression(d)||ts.isArrowFunction(d))||
      d.parameters.length!==args.length||d.asteriskToken||d.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||!d.body)return null;
    const next=new Map(bindings);
    for(let i=0;i<d.parameters.length;i++){
      const p=d.parameters[i];
      if(!ts.isIdentifier(p.name)||p.initializer||p.dotDotDotToken||p.name.text==='this')return null;
      const k=symbol(p.name);if(!k||writes.has(k)||next.has(k))return null;
      next.set(k,{node:args[i],bindings});
    }
    const expr=!ts.isBlock(d.body)?d.body:d.body.statements.length===1&&ts.isReturnStatement(d.body.statements[0])?d.body.statements[0].expression:null;
    return expr?{expr,bindings:next}:null;
  }
  // Primitive literals and one-use, closed object initializers can be
  // narrowed without relying on inferred TS types. Reuse/escape of an
  // object, computed/spread/duplicate fields, a mutable alias or conflicting
  // alternatives remain unknown. Count lexical value references, including
  // shorthand property reads which the checker binds to a distinct symbol.
  const valueRefs=new Map();
  for(const n of nodes)if(ts.isIdentifier(n)){
    const k=ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):symbol(n);
    if(k)valueRefs.set(k,(valueRefs.get(k)??0)+1);
  }
  function laterDeclaration(d,n,useSite=null){
    return executionUnit(d)===executionUnit(n)&&d.getStart(sf)>=n.getStart(sf)||
      !!useSite&&executionUnit(d)===executionUnit(useSite)&&d.getStart(sf)>=useSite.getStart(sf);
  }
  function constInitializer(n,oneUse=false){
    const d=declaration(n),k=symbol(n);
    return d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)&&
      (d.parent.flags&ts.NodeFlags.Const)!==0&&d.initializer&&d.getStart(sf)<n.getStart(sf)&&
      (!oneUse||valueRefs.get(k)===2)?d.initializer:null;
  }
  function transparent(n){
    return ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||
      ts.isTypeAssertionExpression(n)||ts.isSatisfiesExpression(n);
  }
  let selectorLimit=false, resolutionLimit=false;
  function staticString(n,depth=0,bindings=new Map(),fuel={remaining:80}){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>16||--fuel.remaining<0){selectorLimit=true;return null;}
    const direct=literal(n);if(direct!==null)return direct;
    if(transparent(n))return staticString(n.expression,depth+1,bindings,fuel);
    if(ts.isIdentifier(n)){
      const actual=bindings.get(symbol(n));
      return actual?staticString(actual.node,depth+1,actual.bindings,fuel):staticString(constInitializer(n),depth+1,bindings,fuel);
    }
    if(ts.isCallExpression(n)&&!n.questionDotToken){
      const returned=simpleReturn(n.expression,n.arguments,bindings);
      return returned?staticString(returned.expr,depth+1,returned.bindings,fuel):null;
    }
    // Exact bounded string concatenation/template substitution only: no
    // coercion, getter evaluation, symbolic runtime value or dynamic query.
    if(ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.PlusToken){
      const a=staticString(n.left,depth+1,bindings,fuel),b=staticString(n.right,depth+1,bindings,fuel);
      return a!==null&&b!==null&&a.length+b.length<=128?a+b:null;
    }
    if(ts.isTemplateExpression(n)){
      let out=n.head.text;
      for(const span of n.templateSpans){
        const value=staticString(span.expression,depth+1,bindings,fuel);
        if(value===null||out.length+value.length+span.literal.text.length>128)return null;
        out+=value+span.literal.text;
      }
      return out;
    }
    let alternatives=null;
    if(ts.isConditionalExpression(n))alternatives=[n.whenTrue,n.whenFalse];
    if(ts.isBinaryExpression(n)&&[ts.SyntaxKind.QuestionQuestionToken,ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken].includes(n.operatorToken.kind))alternatives=[n.left,n.right];
    if(alternatives){const a=staticString(alternatives[0],depth+1,bindings,fuel),b=staticString(alternatives[1],depth+1,bindings,fuel);return a!==null&&a===b?a:null;}
    return null;
  }
  // A fresh literal returned from a single-expression helper cannot
  // have escaped before this call. Only literal/lexically fixed primitive
  // reads (including simple parameter substitution) and recursively closed
  // object fields qualify. Do not evaluate arguments, getters, arbitrary
  // calls, coercions, defaults, captured mutable objects or computed keys.
  function purePrimitive(n,bindings=new Map(),depth=0,useSite=null){
    if(!n||depth>12)return false;
    if(transparent(n))return purePrimitive(n.expression,bindings,depth+1,useSite);
    if(literal(n)!==null||ts.isNumericLiteral(n)||[ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(n.kind))return true;
    if(ts.isIdentifier(n)){
      const actual=bindings.get(symbol(n));
      const d=declaration(n);
      if(!actual&&d&&laterDeclaration(d,n,useSite))return false;
      return actual?purePrimitive(actual.node,actual.bindings,depth+1,useSite):purePrimitive(constInitializer(n),bindings,depth+1,useSite);
    }
    return false;
  }
  function closedFresh(n,bindings=new Map(),depth=0,useSite=null){
    if(!n||depth>12)return false;
    if(transparent(n))return closedFresh(n.expression,bindings,depth+1,useSite);
    if(!ts.isObjectLiteralExpression(n))return purePrimitive(n,bindings,depth+1,useSite);
    const keys=new Set();
    for(const p of n.properties){
      if(!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name)||p.name.text==='__proto__'||keys.has(p.name.text))return false;
      keys.add(p.name.text);if(!closedFresh(p.initializer,bindings,depth+1,useSite))return false;
    }
    return true;
  }
  function staticAlgorithm(n,depth=0,bindings=new Map(),method=null){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>12){selectorLimit=true;return null;}
    if(transparent(n))return staticAlgorithm(n.expression,depth+1,bindings,method);
    if(ts.isIdentifier(n)){
      const primitive=staticString(n,0,bindings);if(primitive!==null)return HASH.get(spelling(WEB_SPELLINGS,primitive))??ALGS.get(spelling(WEB_SPELLINGS,primitive))??null;
      return staticAlgorithm(constInitializer(n,true),depth+1,bindings,method);
    }
    if(ts.isCallExpression(n)&&!n.questionDotToken&&n.arguments.every(a=>purePrimitive(a,bindings,0,n))){
      const returned=simpleReturn(n.expression,n.arguments,bindings);
      if(returned){
        let object=returned.expr;while(object&&transparent(object))object=object.expression;
        if(object&&ts.isObjectLiteralExpression(object)&&closedFresh(object,returned.bindings,0,n)){
          const family=staticAlgorithm(object,depth+1,returned.bindings,method);
          // HMAC sign/verify selects its digest from the key, not an
          // extra hash property on the operation algorithm. Do not
          // extend historical direct-literal family narrowing to a
          // newly resolved returned-object selector.
          return ['sign','verify'].includes(method)&&family?.startsWith('HMAC-')?'HMAC':family;
        }
      }
    }
    if(ts.isObjectLiteralExpression(n)){
      if(n.properties.some(p=>!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name)))return null;
      const names=n.properties.filter(p=>p.name.text==='name');if(names.length!==1)return null;
      const key=spelling(WEB_SPELLINGS,staticString(names[0].initializer,0,bindings));
      if(key==='hmac'){
        const hashes=n.properties.filter(p=>p.name.text==='hash');
        if(hashes.length===1){const h=staticAlgorithm(hashes[0].initializer,depth+1,bindings);if(DIGESTS.has(h))return 'HMAC-'+h.replace('SHA-','SHA');}
      }
      return HASH.get(key)??ALGS.get(key)??null;
    }
    const key=spelling(WEB_SPELLINGS,staticString(n,0,bindings));return HASH.get(key)??ALGS.get(key)??null;
  }
  const algorithmAt=(n,method)=>staticAlgorithm(n,0,new Map(),method);
  // A closed const JWT options object can be narrowed only for one local
  // syntactic use within its initialization execution unit. Exports,
  // aliases, repeated/loop/captured uses, other side effects and any
  // mutation/escape remain generic. Existing direct literal path is kept.
  function jwtAlgorithmProperty(n){
    const direct=closedProperty(n,'algorithm');if(direct)return direct;
    if(!n||!ts.isIdentifier(n))return null;
    const d=declaration(n),k=symbol(n),init=constInitializer(n,true);
    if(!d||!init||!ts.isVariableDeclaration(d)||executionUnit(d)!==executionUnit(n)||loops(n,executionUnit(n)).size)return null;
    if(d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
    for(const node of nodes)if(ts.isExportSpecifier(node)&&checker.getExportSpecifierLocalTargetSymbol(node)===k)return null;
    let object=init;while(object&&transparent(object))object=object.expression;
    if(!object||!ts.isObjectLiteralExpression(object)||!closedFresh(object))return null;
    return closedProperty(object,'algorithm');
  }
  const digestAt=(n,bindings=new Map())=>HASH.get(spelling(HASH_SPELLINGS,staticString(n,0,bindings)))??null;
  // Resolve an immutable alias of the unshadowed CommonJS require symbol,
  // never a lookalike function, module.require or computed global name.
  function requireReference(n,depth=0){
    if(!n)return false;
    if(depth>8){resolutionLimit=true;return false;}
    if(transparent(n))return requireReference(n.expression,depth+1);
    if(!ts.isIdentifier(n))return false;
    if(n.text==='require'&&!symbol(n)?.declarations?.length)return true;
    return requireReference(constInitializer(n),depth+1);
  }
  // The caller may supply one bounded source map of admitted project files.
  // No filesystem, package manager, path guessing or wildcard re-export.
  const modules=options.moduleSources instanceof Map&&options.moduleSources.size<=128?new Map(Map.prototype.entries.call(options.moduleSources)):null;
  const validPath=p=>typeof p==='string'&&p.length<=1024&&!p.includes('\\')&&!p.includes('\0')&&!p.includes(':')&&!p.startsWith('/')&&p.split('/').every(x=>x&&x!=='.'&&x!=='..');
  const localPath=(from,spec)=>{
    if(!modules||!validPath(from)||typeof spec!=='string'||!(spec.startsWith('./')||spec.startsWith('../'))||spec.includes('\\'))return null;
    const target=posix.normalize(posix.join(posix.dirname(from),spec));
    if(!validPath(target))return null;
    // Allow a TypeScript source bridge only in the supplied virtual graph.
    // Withhold resolution when the admitted paths permit competing origins.
    if(from.endsWith('.ts')&&!from.endsWith('.d.ts')&&!spec.endsWith('/')&&
       (target.endsWith('.js')||!posix.extname(target))){
      const stem=target.endsWith('.js')?target.slice(0,-3):target;
      const source=stem+'.ts';
      if(modules.has(source)){
        const rivals=new Set([stem,stem+'.js',stem+'.tsx',stem+'.d.ts',stem+'.jsx',stem+'.json',source].map(v=>v.toLowerCase()));
        for(const key of modules.keys()){
          if(!validPath(key))return null;
          if(key!==source&&(rivals.has(key.toLowerCase())||key.toLowerCase().startsWith(stem.toLowerCase()+'/')))return null;
        }
        const resolved=ts.resolveModuleName(spec,from,{moduleResolution:ts.ModuleResolutionKind.Node10},
          {fileExists:path=>modules.has(path),readFile:()=>undefined}).resolvedModule;
        return resolved?.resolvedFileName===source?source:null;
      }
    }
    return modules.has(target)?target:null;
  };
  // Memoize only within this synchronous scan's immutable copied source
  // map. Cache parse failures too; never use another tree's bytes or share
  // context-dependent recursive results into the top-level memo.
  const moduleAst=new Map(),exportMemo=new Map(),purityMemo=new Map();
  function moduleFile(from){
    if(moduleAst.has(from)){profile.reexportAstHits++;return moduleAst.get(from);}
    const raw=modules.get(from);let file=null;
    if(typeof raw==='string'&&Buffer.byteLength(raw,'utf8')<=MAX_BYTES&&!/\.d\.[cm]?ts$/.test(from)){
      profile.reexportParses++;
      const parsed=ts.createSourceFile(from,raw,ts.ScriptTarget.Latest,true,/\.[cm]?ts$/.test(from)?ts.ScriptKind.TS:ts.ScriptKind.JS);
      if(!invalidSyntax(ts,parsed)&&parsed.statements.length<=MAX_NODES)file=parsed;
    }
    moduleAst.set(from,file);return file;
  }
  // All runtime dependency edges of an admitted re-export bridge must
  // remain in the supported pure declarative graph or be explicit
  // recognized providers. Unresolved/executable siblings could modify the
  // exported namespace before consumers acquire it. Type-only whole
  // import/export declarations do not supply runtime provider authority.
  // A successful memo stores the required longest path span, so reuse at a
  // deeper call cannot bypass the traversal depth bound. Cycle/depth
  // failures are kept in the enclosing exact reference memo only.
  function pureModule(from,active=new Set(),depth=0,fuel={left:512}){
    if(!modules||!validPath(from)||depth>=8||active.has(from))return null;
    if(purityMemo.has(from)){const span=purityMemo.get(from);return depth+span<=8?span:null;}
    if(--fuel.left<0)return null;
    const file=moduleFile(from);if(!file)return null;
    const next=new Set(active);next.add(from);let span=1;
    for(const st of file.statements){
      if(ts.isEmptyStatement(st))continue;
      if(ts.isExportAssignment(st)&&!st.isExportEquals&&ts.isIdentifier(st.expression))continue;
      if(ts.isImportDeclaration(st)&&st.importClause?.isTypeOnly||ts.isExportDeclaration(st)&&st.isTypeOnly)continue;
      if(ts.isImportDeclaration(st)&&st.importClause||ts.isExportDeclaration(st)&&st.exportClause){
        if(!st.moduleSpecifier)continue;
        const spec=literal(st.moduleSpecifier);if(PROVIDERS.has(spec))continue;
        const target=localPath(from,spec),child=target?pureModule(target,next,depth+1,fuel):null;
        if(child===null)return null;span=Math.max(span,1+child);
        continue;
      }
      return null;
    }
    purityMemo.set(from,span);return span;
  }
  function exportExact(from,name,seen=new Set(),depth=0){
    if(depth>=8||seen.has(from+'\0'+name)||!modules||!validPath(from))return null;
    const next=new Set(seen);next.add(from+'\0'+name);
    const file=moduleFile(from);if(!file)return null;
    // Pure explicit import/re-export declarations only. Identifier-only
    // default export of an imported binding is allowed. Bare star,
    // executable statements, mutable local exports and arbitrary default
    // expressions do not prove exact authority.
    if(file.statements.some(x=>!ts.isExportDeclaration(x)&&!ts.isImportDeclaration(x)&&!ts.isEmptyStatement(x)&&
      !(ts.isExportAssignment(x)&&!x.isExportEquals&&ts.isIdentifier(x.expression))||
      ts.isImportDeclaration(x)&&!x.importClause))return null;
    const fromSpec=(spec,member)=>{
      if(PROVIDERS.has(spec)){
        const ns=member===null||member==='default',prop=ns?[]:[member];
        return {p:CRYPTO.has(spec)?'node:crypto':spec,prop,reexport:true,namespace:ns||CRYPTO.has(spec)&&['webcrypto','subtle'].includes(member)};
      }
      if(member===null)return null; // no arbitrary local namespace expansion
      const target=localPath(from,spec);return target?exportExact(target,member,next,depth+1):null;
    };
    function imported(original){
      const imports=[];
      for(const x of file.statements){
        if(!ts.isImportDeclaration(x)||!x.importClause||x.importClause.isTypeOnly)continue;
        const spec=literal(x.moduleSpecifier),ic=x.importClause,b=ic.namedBindings;
        if(ic.name?.text===original)imports.push(fromSpec(spec,'default'));
        if(b&&ts.isNamespaceImport(b)&&b.name.text===original)imports.push(fromSpec(spec,null));
        if(b&&ts.isNamedImports(b))for(const a of b.elements)if(!a.isTypeOnly&&a.name.text===original)imports.push(fromSpec(spec,(a.propertyName??a.name).text));
      }
      return imports.length===1?imports[0]:null;
    }
    const found=[];
    for(const st of file.statements){
      if(ts.isExportAssignment(st)&&name==='default'){found.push(imported(st.expression.text));continue;}
      if(!ts.isExportDeclaration(st)||st.isTypeOnly)continue;
      if(!st.exportClause)return null;
      if(ts.isNamespaceExport(st.exportClause)){
        if(st.exportClause.name.text===name)found.push(fromSpec(literal(st.moduleSpecifier),null));
        continue;
      }
      if(!ts.isNamedExports(st.exportClause))return null;
      for(const e of st.exportClause.elements){
        if(e.name.text!==name||e.isTypeOnly)continue;
        const original=(e.propertyName??e.name).text;
        found.push(st.moduleSpecifier?fromSpec(literal(st.moduleSpecifier),original):imported(original));
      }
    }
    return found.length===1?found[0]:null;
  }
  function exportReference(from,name){
    const key=from+'\0'+name;
    if(exportMemo.has(key)){profile.reexportMemoHits++;return exportMemo.get(key);}
    profile.reexportResolutions++;
    const result=pureModule(from)===null?null:exportExact(from,name);
    // At most the main AST population names are queried; use an explicit
    // tighter memo cap and skip caching additional queries without changing
    // the answer or permitting unbounded memory.
    if(exportMemo.size<2048)exportMemo.set(key,result);
    return result;
  }
  const provider=(p,prop=[])=>{
    if(PROVIDERS.has(p))return {p:CRYPTO.has(p)?'node:crypto':p,prop,namespace:prop.length===0||CRYPTO.has(p)&&['webcrypto','subtle'].includes(prop.join('.'))};
    const path=localPath(options.modulePath,p);if(!path)return null;
    if(prop.length===1)return exportReference(path,prop[0]);
    if(!prop.length)return {localNamespace:path,prop:[]};
    return null;
  };
  function resolve(n,depth=0,mutation=false,bindings=new Map(),useSite=null){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>16){resolutionLimit=true;return null;}
    if(transparent(n))return resolve(n.expression,depth+1,mutation,bindings,useSite);
    let m=member(n);if(m===null&&ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n))m=staticString(n.argumentExpression,0,bindings);
    if(m!==null){
      const b=resolve(n.expression,depth+1,mutation,bindings,useSite);
      if(b?.localNamespace){const r=exportReference(b.localNamespace,m);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:n}:null;}
      // Keep a receiver's original factory lookup, not its later method
      // access: an opaque namespace escape must not resurrect a factory
      // acquired after escape, nor invalidate an earlier genuine snapshot.
      return b?{...b,prop:[...b.prop,m],...(b.namespace&&!b.receiver?{lookupNode:n}:{})}:null;
    }
    if(ts.isCallExpression(n)&&n.arguments.some(ts.isSpreadElement))return null;
    if(ts.isCallExpression(n)&&!n.questionDotToken&&n.arguments.length===1&&requireReference(n.expression)){
      const req=staticString(n.arguments[0],0,bindings);return PROVIDERS.has(req)?provider(req):null;
    }
    // A receiver's exact constructor is enough for syntax-level finalizer
    // provenance, without making any claim that it ran.
    if(ts.isCallExpression(n)&&!n.questionDotToken){
      const returned=simpleReturn(n.expression,n.arguments,bindings,useSite);
      if(returned){
        const r=resolve(returned.expr,depth+1,mutation,returned.bindings,useSite??n);
        if(r){
          // A lookup performed in the simple expression is at the call
          // site, unlike an earlier snapshot captured from the namespace.
          return {...r,
            ...(r.lookupNode&&executionUnit(r.lookupNode)===executionUnit(returned.expr)?{lookupNode:n}:{}),
            ...(r.receiverSite&&executionUnit(r.receiverSite)===executionUnit(returned.expr)?{receiverSite:n}:{})};
        }
      }
      const b=resolve(n.expression,depth+1,mutation,bindings,useSite);
      if(b?.p==='node:crypto'&&!b.receiver&&b.prop.length===1&&receiverFactories.has(b.prop[0])){
        const factory=b.prop[0];
        const required=['createCipheriv','createDecipheriv'].includes(factory)?3:['createHmac','generateKeySync'].includes(factory)?2:1;
        if(n.arguments.length<required)return null;
        const algorithm=['createCipheriv','createDecipheriv'].includes(factory)?cipherFamily(staticString(n.arguments[0],0,bindings)):digestAt(n.arguments[0],bindings);
        return {...b,receiver:true,receiverSite:n,algorithm};
      }
      // Only hash/HMAC update returns the same receiver. Cipher.update
      // returns data, not a Cipher; do not infer a chained finalizer.
      if(b?.p==='node:crypto'&&b.receiver&&b.prop.length===2&&b.prop[1]==='update'&&['createHash','createHmac','createSign','createVerify'].includes(b.prop[0]))return {...b,prop:[b.prop[0]]};
      if(b?.p==='internal/crypto/keys'&&!b.receiver&&b.prop.join('.')==='getCryptoKeyHandle'&&n.arguments.length===1)return {...b,receiver:true,receiverSite:n};
      if(b?.p==='internal/crypto/webcrypto_util'&&!b.receiver&&['importSecretKey','importJwkSecretKey'].includes(b.prop.join('.'))&&n.arguments.length>=1)return {...b,receiver:true,receiverSite:n};
      if(b&&['node:util','util'].includes(b.p)&&b.prop.join('.')==='promisify'&&n.arguments.length===1){
        const target=resolve(n.arguments[0],depth+1,mutation,bindings,useSite);
        if(target?.p==='node:crypto'&&target.prop.length===1&&callbackAPIs.has(target.prop[0]))return target;
      }
    }
    if(ts.isNewExpression(n)&&n.arguments?.length>=1&&!n.arguments.some(ts.isSpreadElement)){
      const b=resolve(n.expression,depth+1,mutation,bindings,useSite);
      if(b?.p==='node:crypto'&&!b.receiver&&b.prop.join('.')==='X509Certificate')return {...b,receiver:true,receiverSite:n};
    }
    if(!ts.isIdentifier(n))return null;
    const actual=bindings.get(symbol(n));if(actual)return resolve(actual.node,depth+1,mutation,actual.bindings,useSite);
    const d=declaration(n,mutation);if(!d)return null;
    if(ts.isNamespaceImport(d)){if(d.parent.isTypeOnly)return null;const p=d.parent.parent.moduleSpecifier;return provider(literal(p));}
    if(ts.isImportSpecifier(d)){
      if(d.isTypeOnly||d.parent.parent.isTypeOnly)return null;
      return provider(literal(d.parent.parent.parent.moduleSpecifier),[(d.propertyName??d.name).text]);
    }
    if(ts.isImportClause(d)&&!d.isTypeOnly){const spec=literal(d.parent.moduleSpecifier);return provider(spec,PROVIDERS.has(spec)?[]:['default']);}
    if(ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent))
      return !mutation&&laterDeclaration(d,n,useSite)?null:resolve(d.initializer,depth+1,mutation,bindings,useSite);
    if(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&ts.isVariableDeclaration(d.parent.parent)&&
      ts.isVariableDeclarationList(d.parent.parent.parent)&&
      !d.dotDotDotToken&&!d.initializer&&(!d.propertyName||ts.isIdentifier(d.propertyName)||ts.isStringLiteral(d.propertyName)||ts.isComputedPropertyName(d.propertyName))){
      const b=!mutation&&laterDeclaration(d.parent.parent,n,useSite)?null:resolve(d.parent.parent.initializer,depth+1,mutation,bindings,useSite);const member=d.propertyName&&ts.isComputedPropertyName(d.propertyName)?staticString(d.propertyName.expression,0,bindings):(d.propertyName??d.name).text;if(member===null)return null;if(b?.localNamespace){const r=exportReference(b.localNamespace,member);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:d}:null;}return b?{...b,prop:[...b.prop,member],...(b.namespace?{lookupNode:d}:{})}:null;
    }
    return null;
  }
  // Invalidate provider authority if an apparent provider receiver is
  // overwritten, including property writes through aliases. Source-only
  // unknowns are preferable to claiming a rebound lookalike.
  const dirty=new Set(),mutations=[];let dynamic=globalRequireWrite,mutationCap=false;let internal=false;
  // Local binding replacement is already covered by lexical writes. Exact
  // provider/receiver object mutations are ordered events: a captured
  // callable is not retroactively changed by a later namespace write, and
  // unrelated receivers/providers stay independent. Unknown cross-function
  // order remains conservative instead of assuming a call did not happen.
  function mark(n,event,whole=false){
    if(!n)return;
    // Assignment patterns can contain arbitrary nested property targets.
    // A for-in/of initializer is an assignment target too, even without an
    // explicit AssignmentExpression. Do not treat these as harmless reads.
    if(!whole){
      if(ts.isParenthesizedExpression(n))return mark(n.expression,event);
      if(ts.isArrayLiteralExpression(n)||ts.isObjectLiteralExpression(n)){
        for(const x of n.elements??n.properties){
          if(ts.isPropertyAssignment(x))mark(x.initializer,event);
          else if(ts.isSpreadAssignment(x)||ts.isSpreadElement(x))mark(x.expression,event);
          else if(isAssignment(x))mark(x.left,event);
          else if(!ts.isShorthandPropertyAssignment(x))mark(x,event);
        }
        return;
      }
      if(isAssignment(n))return mark(n.left,event);
    }
    const target=whole?n:ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n)?n.expression:null;
    if(!target)return;
    const value=escapedObject(target,true);
    if(!value){const a=resolve(target,0,true);if(a?.p)dirty.add(a.p);return;}
    if(mutations.length>=1024){mutationCap=true;return;}
    if(!whole&&value.kind==='namespace'){
      let key=member(n);if(key===null&&ts.isElementAccessExpression(n))key=staticString(n.argumentExpression);
      if(key!==null)value.prefix=[value.prefix,key].filter(Boolean).join('.');
    }
    mutations.push({...value,call:event,unit:executionUnit(event),end:event.end});
  }
  for(const n of nodes){
    if(isAssignment(n)){mark(n.left,n);if(ts.isIdentifier(n.left)&&n.left.text==='require'&&!symbol(n.left)?.declarations?.length)dynamic=true;}
    if(ts.isDeleteExpression(n))mark(n.expression,n);
    if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer))mark(n.initializer,n);
    if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))mark(n.operand,n);
    if(ts.isWithStatement(n)||ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='eval'&&!symbol(n.expression)?.declarations?.length)dynamic=true;
    if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='internalBinding'&&!symbol(n.expression)?.declarations?.length)internal=true;
    if(ts.isCallExpression(n)&&ts.isPropertyAccessExpression(n.expression)&&ts.isIdentifier(n.expression.expression)&&
      ['Object','Reflect'].includes(n.expression.expression.text)&&
      ['assign','defineProperty','defineProperties','setPrototypeOf','set','deleteProperty'].includes(n.expression.name.text))mark(n.arguments[0],n,true);
  }
  // An opaque call can mutate an object received as an argument. Distinguish
  // a provider namespace (including its WebCrypto object), an admitted local
  // namespace, and one constructed receiver. Named function snapshots are
  // not mutable provider objects. Scope to subsequent source-local accesses
  // in the same execution unit; never guess cross-function invocation order.
  const escapes=[];let escapeCap=false;const MAX_ESCAPES=1024;
  function executionUnit(n){for(let p=n;p;p=p.parent)if(ts.isFunctionLike(p)||ts.isSourceFile(p))return p;return sf;}
  function branchMap(n,unit){const m=new Map();for(let p=n;p&&p!==unit;p=p.parent){const q=p.parent;if(q&&ts.isIfStatement(q)){if(q.thenStatement===p)m.set(q,'then');if(q.elseStatement===p)m.set(q,'else');}}return m;}
  function mutuallyExclusive(a,b,unit){const x=branchMap(a,unit),y=branchMap(b,unit);for(const [k,v] of x)if(y.has(k)&&y.get(k)!==v)return true;return false;}
  function loops(n,unit){
    const out=new Set();for(let p=n;p&&p!==unit;p=p.parent)if(ts.isForStatement(p)||ts.isForInStatement(p)||ts.isForOfStatement(p)||ts.isWhileStatement(p)||ts.isDoStatement(p))out.add(p);
    return out;
  }
  function sharedLoop(a,b,unit){const x=loops(a,unit);for(const p of loops(b,unit))if(x.has(p))return true;return false;}
  function escapedObject(n,mutation=false){
    const b=resolve(n,0,mutation);if(!b)return null;
    if(b.receiver&&b.prop.length===1)return {kind:'receiver',site:b.receiverSite};
    if(b.localNamespace)return {kind:'local',path:b.localNamespace};
    const pp=b.prop.join('.');
    if(b.namespace&&!b.receiver&&(b.prop.length===0||b.p==='node:crypto'&&['webcrypto','subtle','webcrypto.subtle'].includes(pp)))return {kind:'namespace',p:b.p,prefix:pp};
    return null;
  }
  function collectEscape(n,call,depth=0){
    if(!n||depth>8||escapeCap)return;
    const value=escapedObject(n);
    if(value){if(escapes.length>=MAX_ESCAPES){escapeCap=true;return;}escapes.push({...value,call,unit:executionUnit(call),end:call.end});return;}
    if(transparent(n)||ts.isSpreadElement(n)||ts.isSpreadAssignment(n))return collectEscape(n.expression,call,depth+1);
    // A named local array/object literal may carry a provider or receiver
    // indirectly to an opaque call. Follow unique, unmodified lexical
    // initializer aliases only, with the same bounded walk as inline
    // containers. This is escape evidence, not a general object evaluator.
    if(ts.isIdentifier(n)){
      const d=declaration(n);
      if(d&&ts.isVariableDeclaration(d)&&d.initializer&&!laterDeclaration(d,n,call))
        collectEscape(d.initializer,call,depth+1);
      return;
    }
    if(ts.isArrayLiteralExpression(n))for(const x of n.elements)collectEscape(x,call,depth+1);
    if(ts.isObjectLiteralExpression(n))for(const x of n.properties){
      if(ts.isPropertyAssignment(x))collectEscape(x.initializer,call,depth+1);
      if(ts.isSpreadAssignment(x))collectEscape(x.expression,call,depth+1);
      if(ts.isShorthandPropertyAssignment(x))collectEscape(x.name,call,depth+1);
    }
  }
  // Do not treat a provably simple value/member forwarding helper as opaque
  // merely because a namespace argument occurs. The return provenance must
  // resolve to an exact recognized provider member or namespace. All
  // unsupported expressions/calls keep the conservative escape rule.
  function pureForward(n){
    if(!ts.isCallExpression(n))return false;
    const r=simpleReturn(n.expression,n.arguments,new Map());if(!r)return false;
    function simpleRead(x,depth=0,bindings=new Map()){
      if(!x||depth>8)return false;
      if(transparent(x))return simpleRead(x.expression,depth+1,bindings);
      if(ts.isCallExpression(x)&&!x.questionDotToken&&x.arguments.every(a=>simpleRead(a,depth+1,bindings))){
        const inner=simpleReturn(x.expression,x.arguments,bindings);
        return !!inner&&simpleRead(inner.expr,depth+1,inner.bindings);
      }
      return ts.isIdentifier(x)||member(x)!==null&&simpleRead(x.expression,depth+1,bindings);
    }
    if(!simpleRead(r.expr,0,r.bindings))return false;
    const b=resolve(n);if(!b||!b.p)return false;
    if(b.receiver)return b.prop.length===1;
    if(b.prop.length===0)return true;
    if(b.p==='node:crypto'){
      const path=b.prop.join('.');
      return b.prop.length===1&&(Object.hasOwn(NODE,path)||['webcrypto','subtle','KeyObject','X509Certificate'].includes(path))||
        path==='webcrypto.subtle'||path.startsWith('webcrypto.subtle.')&&Object.hasOwn(WEB,b.prop.at(-1))||
        b.prop.length===2&&b.prop[0]==='subtle'&&Object.hasOwn(WEB,b.prop[1]);
    }
    return b.prop.length===1&&Object.hasOwn(INTERNAL,b.p)&&Object.hasOwn(INTERNAL[b.p],b.prop[0]);
  }
  for(const n of nodes)if((ts.isCallExpression(n)||ts.isNewExpression(n))&&!pureForward(n))for(const a of n.arguments??[])collectEscape(a,n);
  // An explicit synchronous local invocation can make a captured namespace
  // or receiver escape *possible before* a later lookup, even when the
  // escape expression is lexically inside another function. Propagate only
  // existing escape evidence through unique local direct call sites, never
  // infer callbacks, dynamic calls, async/generator timing or execution.
  // Uninvoked/unknown function order remains outside this bounded proof.
  if(escapes.some(e=>ts.isFunctionLike(e.unit))&&!escapeCap){
    const callSites=new Map();let edges=0;
    function localCallee(expr){
      if(!ts.isIdentifier(expr))return null;
      let d=declaration(expr),target=expr;
      for(let depth=0;d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent);depth++){
        if(depth>=8||laterDeclaration(d,target))return null;
        if(d.initializer&&ts.isIdentifier(d.initializer)){
          if(!(d.parent.flags&ts.NodeFlags.Const))return null;
          target=d.initializer;d=declaration(target);continue;
        }
        d=d.initializer;break;
      }
      return d&&(ts.isFunctionDeclaration(d)||ts.isFunctionExpression(d)||ts.isArrowFunction(d))&&d.body&&
        !d.asteriskToken&&!d.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)?d:null;
    }
    for(const n of nodes)if(ts.isCallExpression(n)&&!n.questionDotToken&&!n.arguments.some(ts.isSpreadElement)){
      const target=localCallee(n.expression);if(!target)continue;
      if(++edges>2048){escapeCap=true;break;}
      if(!callSites.has(target))callSites.set(target,[]);callSites.get(target).push(n);
    }
    for(const first of [...escapes]){
      if(escapeCap)break;
      const seen=new Set(),pending=[{event:first,depth:0}];
      while(pending.length&&!escapeCap){
        const {event,depth}=pending.pop();
        for(const call of callSites.get(event.unit)??[]){
          if(seen.has(call))continue;seen.add(call);
          if(depth>=8||escapes.length>=MAX_ESCAPES){escapeCap=true;break;}
          const derived={...event,call,unit:executionUnit(call),end:call.end};
          escapes.push(derived);pending.push({event:derived,depth:depth+1});
        }
      }
    }
  }
  function invalidEscape(b,n){
    for(const e of escapes){
      // A nested argument escape can precede a wrapper's returned
      // namespace lookup or a receiver's invocation even though its
      // source interval starts inside the enclosing call. Do not count
      // the call's own event as an earlier escape.
      if(executionUnit(n)!==e.unit||e.call===n||!sharedLoop(e.call,n,e.unit)&&(e.end>n.getEnd()||mutuallyExclusive(e.call,n,e.unit)))continue;
      if(e.kind==='receiver'&&b.receiverSite===e.site)return true;
      // A snapshot of an imported function taken before the escape retains
      // its source-local binding even if a subsequent property lookup may
      // have changed. A lookup inside another execution unit is not ordered.
      if(!b.lookupNode||executionUnit(b.lookupNode)!==e.unit||!sharedLoop(e.call,b.lookupNode,e.unit)&&b.lookupNode.getEnd()<e.end)continue;
      if(e.kind==='local'&&b.localNamespaceOrigin===e.path)return true;
      const prop=b.prop.join('.');
      if(e.kind==='namespace'&&b.namespace&&b.p===e.p&&(!e.prefix||prop===e.prefix||prop.startsWith(e.prefix+'.')))return true;
    }
    return false;
  }
  function invalidMutation(b,n){
    for(const e of mutations){
      if(e.kind==='receiver'&&b.receiverSite===e.site){
        if(executionUnit(n)!==e.unit||e.call!==n&&(sharedLoop(e.call,n,e.unit)||e.end<=n.getEnd()&&!mutuallyExclusive(e.call,n,e.unit)))return true;
        continue;
      }
      const prop=b.prop.join('.');
      const affected=e.kind==='local'&&b.localNamespaceOrigin===e.path||
        e.kind==='namespace'&&b.namespace&&b.p===e.p&&(!e.prefix||prop===e.prefix||prop.startsWith(e.prefix+'.'));
      if(!affected)continue;
      const lookup=b.lookupNode;
      if(!lookup||executionUnit(lookup)!==e.unit)return true;
      if(sharedLoop(e.call,lookup,e.unit)||e.end<=lookup.getEnd()&&!mutuallyExclusive(e.call,lookup,e.unit))return true;
    }
    return false;
  }
  if(dynamic)return empty('partial','dynamic-scope');
  if(mutationCap)return empty('partial','provider-mutation-cap');
  if(escapeCap)return empty('partial','provider-escape-cap');
  // A conditional comparison on a statically bound namespace is source evidence
  // only. Do not propagate optional receivers into factories or later calls.
  // SubtleCrypto and nested WebCrypto methods are receiver-sensitive.
  // A saved method reference (including a wrapper-returned bare method)
  // does not establish a call on its original admitted receiver.
  function exactWebReceiver(expression,path,method){
    while(expression&&transparent(expression))expression=expression.expression;
    let selected=member(expression);
    if(selected===null&&expression&&ts.isElementAccessExpression(expression)&&!ts.isOptionalChain(expression))
      selected=staticString(expression.argumentExpression);
    if(selected!==method||!expression?.expression)return false;
    const owner=resolve(expression.expression);
    return owner?.p==='node:crypto'&&!owner.receiver&&owner.prop.join('.')===path;
  }
  function optionalComparison(call,access){
    if(!ts.isCallExpression(call)||call.arguments.length!==2||
       !ts.isPropertyAccessExpression(access)||!access.questionDotToken||
       access.name.text!=='timingSafeEqual'||!ts.isIdentifier(access.expression))return null;
    const owner=resolve(access.expression);
    if(owner?.p!=='node:crypto'||!owner.namespace||owner.receiver||owner.prop.length)return null;
    return {...owner,prop:[access.name.text],lookupNode:access};
  }
  const facts=[], reasons=new Set();if(internal)reasons.add('privileged-binding-unverified');
  if(dirty.size||mutations.length)reasons.add('provider-mutation');
  const points=new Uint32Array(source.length+1);let count=0;for(let i=0;i<source.length;){const size=source.codePointAt(i)>0xffff?2:1;points[i]=count;if(size===2)points[i+1]=count;i+=size;points[i]=++count;}const cp=n=>points[n];
  for(const n of nodes){
    const instanceCheck=ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.InstanceOfKeyword;
    const constructing=ts.isNewExpression(n);
    if(!instanceCheck&&!constructing&&(!ts.isCallExpression(n)||n.arguments.some(ts.isSpreadElement)))continue;
    if(constructing&&n.arguments?.some(ts.isSpreadElement))continue;
    const expression=instanceCheck?n.right:n.expression;
    const b=resolve(expression)??optionalComparison(n,expression);if(!b||dirty.has(b.p)||invalidMutation(b,n))continue;if(invalidEscape(b,n)){reasons.add('provider-escape');continue;}
    const path=b.prop.join('.'), method=b.prop.at(-1);let spec=null, owner=b.p;
    // Conditional calls are source-only. Never forward an optional result.
    if(n.questionDotToken&&(!ts.isIdentifier(expression)||b.p!=='node:crypto'||
       path!=='randomUUID'||b.receiver||n.arguments.length!==0))continue;
    if(instanceCheck){
      if(b.p==='node:crypto'&&path==='KeyObject')spec=api('Key API','configuration','key-type-check','configuration');
    }else if(constructing){
      if(b.p==='node:crypto'&&!b.receiver&&path==='X509Certificate'&&n.arguments?.length>=1)spec=api('X.509','certificate','certificate-loading');
      if(b.p==='internal/crypto/keys'&&!b.receiver&&path==='InternalCryptoKey'&&n.arguments?.length===4)spec=api('Key API','configuration','key-preparation','configuration');
    }else if(b.p==='node:crypto'&&!b.receiver&&b.prop.length===1){
      spec=Object.hasOwn(NODE,method)?NODE[method]:null;if(spec&&['createHash','hash','createHmac'].includes(method)){
        const alg=digestAt(n.arguments[0]);
        if(alg&&[...HASH.values()].includes(alg))spec={...spec,family:method==='createHmac'?'HMAC-'+alg.replace('SHA-','SHA'):alg};
      }
      // RSA byte operations do not establish signing, verification, padding
      // selection or successful encryption/decryption.
      if(spec&&rsaByteMethods.has(method)&&n.arguments.length<2)spec=null;
      if(spec&&['generateKeyPair','generateKeyPairSync','generateKey','generateKeySync'].includes(method)){
        const pair=method==='generateKeyPair'||method==='generateKeyPairSync';
        const min=pair?(method==='generateKeyPairSync'?1:2):(method==='generateKeySync'?2:3);
        if(n.arguments.length>=min){
          const selected=(pair?nodePairFamilies:nodeSecretFamilies).get(staticString(n.arguments[0]));
          if(selected)spec={...spec,family:selected};
        }
      }
      if(spec&&['createCipheriv','createDecipheriv'].includes(method)){
        if(n.arguments.length<3)spec=null;
        else{const family=cipherFamily(staticString(n.arguments[0]));if(family)spec={...spec,family};}
      }
    }else if(b.p==='node:crypto'&&b.receiver&&b.prop.length===2){
      const create=b.prop[0];
      if(['createHash','createHmac'].includes(create)&&['digest','update'].includes(method))
        spec=api(create==='createHmac'?(b.algorithm?'HMAC-'+b.algorithm.replace('SHA-','SHA'):'HMAC'):(b.algorithm??'Digest API'),create==='createHmac'?'mac':'digest',method==='update'?'update':create==='createHmac'?'mac':'digest');
      if(create==='createSign'&&method==='sign')spec=api('Signature API','signing','signing');
      if(create==='createVerify'&&method==='verify')spec=api('Signature API','verification','verification');
      if(['createCipheriv','createDecipheriv'].includes(create)&&['update','final'].includes(method)&&(method!=='update'||n.arguments.length>=1))
        spec=api(b.algorithm??'Cipher API',create==='createCipheriv'?'encryption':'decryption',method==='update'?'update':'finalization');
      if(create==='X509Certificate'&&method==='verify'&&n.arguments.length>=1)spec=api('X.509','certificate-validation','verification');
      if(keyFactories.has(create)&&method==='export')spec=keyexport('Key API');
    }else if(b.p==='node:crypto'&&['webcrypto.subtle','subtle'].includes(b.prop.slice(0,-1).join('.'))){
      owner='webcrypto';spec=Object.hasOwn(WEB,method)?WEB[method]:null;if(spec){
        if(!exactWebReceiver(expression,b.prop.slice(0,-1).join('.'),method)){
          reasons.add('unbound-webcrypto-method');continue;
        }
        const idx=method==='importKey'?2:method==='unwrapKey'||method==='wrapKey'?3:0;
        const alg=algorithmAt(n.arguments[idx],method);
        if(validWebFamily(method,alg)){
          spec={...spec,family:alg};
          if(alg.startsWith('HMAC')&&['sign','verify'].includes(method))spec={...spec,operation:'mac',role:method==='sign'?'mac-signing':'mac-verification'};
        }
      }
    }else if(b.p==='node:crypto'&&['webcrypto.getRandomValues','webcrypto.randomUUID'].includes(path)){
      if(!exactWebReceiver(expression,'webcrypto',method)){reasons.add('unbound-webcrypto-method');continue;}
      spec=api('CSPRNG','randomness','generation');
    }
    else if(b.receiver&&b.prop.length===2&&['export','exportJwk'].includes(method)&&(method!=='exportJwk'||n.arguments.length>=1)&&
      (b.p==='internal/crypto/keys'&&b.prop[0]==='getCryptoKeyHandle'||b.p==='internal/crypto/webcrypto_util'&&['importSecretKey','importJwkSecretKey'].includes(b.prop[0])))
      spec=keyexport('Key API');
    else if(['jws','jsonwebtoken','jose'].includes(b.p)&&b.prop.length===1){
      if(['sign','createSign','jwtSign'].includes(method))spec=api('Signature API','signing',method==='createSign'?'signature-configuration':'signing',method==='createSign'?'configuration':'call');
      if(['verify','createVerify','jwtVerify','compactVerify','flattenedVerify','generalVerify'].includes(method))spec=api('Signature API','verification',method==='createVerify'?'verification-configuration':'verification',method==='createVerify'?'configuration':'call');
      if(b.p==='jose'){
        if(['importJWK','importPKCS8','importSPKI','importX509'].includes(method))spec=keyimport('Key API');
        if(['exportJWK','exportPKCS8','exportSPKI'].includes(method))spec=keyexport('Key API');
        if(['generateKeyPair','generateSecret'].includes(method))spec=keygen('Key API');
      }
      // Exact JOSE syntax only; reject spreads/duplicates and never infer a
      // selected algorithm from an allowed list or an arbitrary identifier.
      let selected=null;
      if(b.p==='jws'&&['sign','createSign'].includes(method))
        selected=closedProperty(closedProperty(n.arguments[0],'header'),'alg');
      if(b.p==='jws'&&method==='verify')selected=n.arguments[1];
      if(b.p==='jws'&&method==='decode'&&n.arguments.length>=1)spec=api('Signature API','token-decoding','token-decoding');
      if(b.p==='jsonwebtoken'&&method==='sign')selected=jwtAlgorithmProperty(n.arguments[2]);
      const family=JOSE_ALGS.get(staticString(selected));
      if(spec&&family)spec={...spec,family};
      const allowed=b.p==='jsonwebtoken'&&method==='verify'?closedProperty(n.arguments[2],'algorithms'):null;
      if(allowed&&ts.isArrayLiteralExpression(allowed)&&allowed.elements.length&&allowed.elements.every(x=>JOSE_ALGS.has(literal(x)))){
        const start=cp(allowed.getStart(sf)),end=cp(allowed.getEnd());
        facts.push({...api('Signature API','configuration','algorithm-allowlist','configuration'),start,end,anchorStart:start,anchorEnd:end,provider:b.p,
          evidenceTier:'source-only',uncertainty:'provider-runtime-unverified',explanation:'Explicit allowlist syntax; no effective algorithm selection or verification claim.'});
      }
    }else if(!b.receiver&&b.p==='internal/crypto/kem_hybrids'&&path==='kemHybridGetPublicKey'){
      // Deriving a public key from an existing private key is not key import.
      // The current closed vocabulary cannot represent that operation exactly.
      reasons.add('unsupported-operation-taxonomy');
    }else if(!b.receiver&&b.prop.length===1&&Object.hasOwn(INTERNAL,b.p)&&Object.hasOwn(INTERNAL[b.p],method)){
      spec=INTERNAL[b.p][method];
      if(b.p==='internal/crypto/diffiehellman'&&method==='ecdhDeriveBits'){
        // This dispatch is shared by ECDH and XDH. Never narrow by helper name
        // alone (including mixed switch clauses). Only a closed algorithm
        // dictionary with an exact name establishes the requested family.
        let arg=n.arguments[0];while(arg&&transparent(arg))arg=arg.expression;
        const selected=staticString(closedProperty(arg,'name'));
        if(['ECDH','X25519','X448'].includes(selected))spec={...spec,family:selected};
      }
      if(spec.operation==='encapsulate'&&n.arguments.length!==1||spec.operation==='decapsulate'&&n.arguments.length!==2)spec=null;
    }else if(!b.receiver&&b.p==='internal/crypto/util'&&path==='normalizeAlgorithm'&&n.arguments.length===2&&normalizedMethods.has(staticString(n.arguments[1]))){
      // Operation-specific algorithm normalization is a configuration site,
      // not execution, verification, validated selection or a primitive.
      spec=api('Crypto API','configuration','configuration','configuration');
    }
    if(!spec||typeof spec.family!=='string')continue;
    const a=selector(expression), start=cp(n.getStart(sf)),end=cp(n.getEnd());
    const anchorStart=cp(a.getStart(sf)),anchorEnd=cp(a.getEnd());
    facts.push({...spec,start,end,anchorStart,anchorEnd,provider:owner,evidenceTier:'source-only',
      uncertainty:'provider-runtime-unverified',explanation:b.reexport?'Exact admitted re-export chain and provider API syntax; no execution or effective protection claim.':'Explicit lexical import and recognized API syntax; no execution or effective protection claim.'});
    if(facts.length>=MAX_FACTS){reasons.add('fact-cap');break;}
  }
  if(selectorLimit)reasons.add('selector-analysis-cap');
  if(resolutionLimit)reasons.add('binding-resolution-cap');
  return profiled({status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts});
}

// Deep/malformed AST and compiler failures fail closed, without leaking text.
export function scanRecoveryJavaScript(source,language,options={}){
  try{return scan(source,language,options);}
  catch{return {status:'partial',reasons:['parser-or-analysis-limit'],facts:[]};}
}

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
const INTERNAL={
 'internal/crypto/rsa':{rsaKeyGenerate:keygen('RSA'),rsaImportKey:keyimport('RSA'),rsaExportKey:keyexport('RSA'),rsaSignVerify:signature('RSA'),rsaCipher:cipher('RSA-OAEP')},
 'internal/crypto/cfrg':{cfrgGenerateKey:keygen('CFRG'),cfrgImportKey:keyimport('CFRG'),cfrgExportKey:keyexport('CFRG'),eddsaSignVerify:signature('EdDSA')},
 'internal/crypto/ec':{ecGenerateKey:keygen('EC'),ecImportKey:keyimport('EC'),ecExportKey:keyexport('EC'),ecdsaSignVerify:signature('ECDSA')},
 'internal/crypto/aes':{aesGenerateKey:keygen('AES'),aesImportKey:keyimport('AES'),aesCipher:cipher('AES')},
 'internal/crypto/chacha20_poly1305':{c20pGenerateKey:keygen('ChaCha20-Poly1305'),c20pImportKey:keyimport('ChaCha20-Poly1305'),c20pCipher:cipher('ChaCha20-Poly1305')},
 'internal/crypto/ml_dsa':{mlDsaGenerateKey:keygen('ML-DSA'),mlDsaImportKey:keyimport('ML-DSA'),mlDsaExportKey:keyexport('ML-DSA'),mlDsaSignVerify:signature('ML-DSA')},
 'internal/crypto/ml_kem':{mlKemGenerateKey:keygen('ML-KEM'),mlKemImportKey:keyimport('ML-KEM'),mlKemExportKey:keyexport('ML-KEM')},
 'internal/crypto/kem_hybrids':{kemHybridGenerateKey:keygen('Hybrid KEM'),kemHybridImportKey:keyimport('Hybrid KEM'),kemHybridExportKey:keyexport('Hybrid KEM'),kemHybridGetPublicKey:keyimport('Hybrid KEM')},
 'internal/crypto/diffiehellman':{ecdhDeriveBits:api('ECDH','kdf','key-derivation')},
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
  const empty=(status,reason)=>({status,reasons:reason?[reason]:[],facts:[]});
  if(typeof source!=='string'||Buffer.byteLength(source,'utf8')>MAX_BYTES)return empty('rejected','source-cap');
  if(!['javascript','typescript'].includes(language))return empty('rejected','unsupported-language');
  if(options.declaration===true||options.role==='declaration')return empty('parsed',null);
  const name=language==='typescript'?'source.ts':'source.js';
  const sf=ts.createSourceFile(name,source,ts.ScriptTarget.Latest,true,language==='typescript'?ts.ScriptKind.TS:ts.ScriptKind.JS);
  if(sf.parseDiagnostics.length)return empty('partial','syntax-error');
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
    const ds=k.declarations?.filter(d=>!ts.isIdentifier(d));return ds?.length===1?ds[0]:null;
  };
  // Resolve only a function with a single expression return and simple
  // parameters. This is finite lexical substitution, never execution.
  // Reject defaults/rest/destructuring, writes, asynchronous/generator
  // wrappers, recursive exhaustion and ambiguous declarations.
  function simpleReturn(n,args,bindings,useSite=null){
    if(!ts.isIdentifier(n)||args.some(ts.isSpreadElement))return null;
    let d=declaration(n);
    if(d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)){
      if(laterDeclaration(d,n,useSite))return null;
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
    let alternatives=null;
    if(ts.isConditionalExpression(n))alternatives=[n.whenTrue,n.whenFalse];
    if(ts.isBinaryExpression(n)&&[ts.SyntaxKind.QuestionQuestionToken,ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken].includes(n.operatorToken.kind))alternatives=[n.left,n.right];
    if(alternatives){const a=staticString(alternatives[0],depth+1,bindings,fuel),b=staticString(alternatives[1],depth+1,bindings,fuel);return a!==null&&a===b?a:null;}
    return null;
  }
  function staticAlgorithm(n,depth=0){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>12){selectorLimit=true;return null;}
    if(transparent(n))return staticAlgorithm(n.expression,depth+1);
    if(ts.isIdentifier(n)){
      const primitive=staticString(n);if(primitive!==null)return HASH.get(spelling(WEB_SPELLINGS,primitive))??ALGS.get(spelling(WEB_SPELLINGS,primitive))??null;
      return staticAlgorithm(constInitializer(n,true),depth+1);
    }
    if(ts.isObjectLiteralExpression(n)){
      if(n.properties.some(p=>!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name)))return null;
      const names=n.properties.filter(p=>p.name.text==='name');if(names.length!==1)return null;
      const key=spelling(WEB_SPELLINGS,staticString(names[0].initializer));
      if(key==='hmac'){
        const hashes=n.properties.filter(p=>p.name.text==='hash');
        if(hashes.length===1){const h=staticAlgorithm(hashes[0].initializer,depth+1);if(DIGESTS.has(h))return 'HMAC-'+h.replace('SHA-','SHA');}
      }
      return HASH.get(key)??ALGS.get(key)??null;
    }
    const key=spelling(WEB_SPELLINGS,staticString(n));return HASH.get(key)??ALGS.get(key)??null;
  }
  const algorithmAt=n=>staticAlgorithm(n);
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
  const modules=options.moduleSources instanceof Map&&options.moduleSources.size<=128?options.moduleSources:null;
  const validPath=p=>typeof p==='string'&&p.length<=1024&&!p.includes('\\')&&!p.includes(':')&&!p.startsWith('/')&&p.split('/').every(x=>x&&x!=='.'&&x!=='..');
  const localPath=(from,spec)=>{
    if(!modules||!validPath(from)||typeof spec!=='string'||!(spec.startsWith('./')||spec.startsWith('../'))||spec.includes('\\'))return null;
    const target=posix.normalize(posix.join(posix.dirname(from),spec));
    return validPath(target)&&modules.has(target)?target:null;
  };
  const moduleAst=new Map();
  function exportExact(from,name,seen=new Set(),depth=0){
    if(depth>=8||seen.has(from+'\0'+name)||!modules||!validPath(from))return null;
    const next=new Set(seen);next.add(from+'\0'+name);
    let file=moduleAst.get(from);
    if(!file){
      const raw=modules.get(from);if(typeof raw!=='string'||Buffer.byteLength(raw,'utf8')>MAX_BYTES||/\.d\.[cm]?ts$/.test(from))return null;
      file=ts.createSourceFile(from,raw,ts.ScriptTarget.Latest,true,/\.[cm]?ts$/.test(from)?ts.ScriptKind.TS:ts.ScriptKind.JS);
      if(file.parseDiagnostics.length||file.statements.length>MAX_NODES)return null;moduleAst.set(from,file);
    }
    // Pure explicit import/re-export declarations only. Nontrivial local
    // wrappers, mutable exports and star exports have no exact authority.
    if(file.statements.some(x=>!ts.isExportDeclaration(x)&&!ts.isImportDeclaration(x)&&!ts.isEmptyStatement(x)||ts.isImportDeclaration(x)&&!x.importClause))return null;
    const fromSpec=(spec,member)=>{
      if(CRYPTO.has(spec)||PROVIDERS.has(spec))return {p:CRYPTO.has(spec)?'node:crypto':spec,prop:[member],reexport:true,namespace:CRYPTO.has(spec)&&['webcrypto','subtle'].includes(member)};
      const target=localPath(from,spec);return target?exportExact(target,member,next,depth+1):null;
    };
    const found=[];
    for(const st of file.statements){
      if(!ts.isExportDeclaration(st)||st.isTypeOnly)continue;
      if(!st.exportClause||!ts.isNamedExports(st.exportClause))return null;
      for(const e of st.exportClause.elements){
        if(e.name.text!==name||e.isTypeOnly)continue;
        const original=(e.propertyName??e.name).text;
        if(st.moduleSpecifier){found.push(fromSpec(literal(st.moduleSpecifier),original));continue;}
        const imports=[];
        for(const x of file.statements){
          if(!ts.isImportDeclaration(x)||!x.importClause||x.importClause.isTypeOnly)continue;
          const b=x.importClause.namedBindings;
          if(b&&ts.isNamedImports(b))for(const a of b.elements)if(!a.isTypeOnly&&a.name.text===original)imports.push(fromSpec(literal(x.moduleSpecifier),(a.propertyName??a.name).text));
        }
        found.push(imports.length===1?imports[0]:null);
      }
    }
    return found.length===1?found[0]:null;
  }
  const provider=(p,prop=[])=>{
    if(PROVIDERS.has(p))return {p:CRYPTO.has(p)?'node:crypto':p,prop,namespace:prop.length===0||CRYPTO.has(p)&&['webcrypto','subtle'].includes(prop.join('.'))};
    const path=localPath(options.modulePath,p);if(!path)return null;
    if(prop.length===1)return exportExact(path,prop[0]);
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
      if(b?.localNamespace){const r=exportExact(b.localNamespace,m);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:n}:null;}
      // Keep a receiver's original factory lookup, not its later method
      // access: an opaque namespace escape must not resurrect a factory
      // acquired after escape, nor invalidate an earlier genuine snapshot.
      return b?{...b,prop:[...b.prop,m],...(b.namespace&&!b.receiver?{lookupNode:n}:{})}:null;
    }
    if(ts.isCallExpression(n)&&n.arguments.some(ts.isSpreadElement))return null;
    if(ts.isCallExpression(n)&&!n.questionDotToken&&n.arguments.length===1&&requireReference(n.expression)){
      const req=literal(n.arguments[0]);return PROVIDERS.has(req)?provider(req):null;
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
      !d.dotDotDotToken&&!d.initializer&&(!d.propertyName||ts.isIdentifier(d.propertyName)||ts.isStringLiteral(d.propertyName))){
      const b=!mutation&&laterDeclaration(d.parent.parent,n,useSite)?null:resolve(d.parent.parent.initializer,depth+1,mutation,bindings,useSite);const member=(d.propertyName??d.name).text;if(b?.localNamespace){const r=exportExact(b.localNamespace,member);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:d}:null;}return b?{...b,prop:[...b.prop,member],...(b.namespace?{lookupNode:d}:{})}:null;
    }
    return null;
  }
  // Invalidate provider authority if an apparent provider receiver is
  // overwritten, including property writes through aliases. Source-only
  // unknowns are preferable to claiming a rebound lookalike.
  const dirty=new Set();let dynamic=globalRequireWrite;let internal=false;
  function mark(n){if(!n)return;const a=resolve(n,0,true);if(a?.localNamespace)dynamic=true;else if(a?.p)dirty.add(a.p);if(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n))mark(n.expression);}
  for(const n of nodes){
    if(isAssignment(n)){mark(n.left);if(ts.isIdentifier(n.left)&&n.left.text==='require'&&!symbol(n.left)?.declarations?.length)dynamic=true;}
    if(ts.isDeleteExpression(n))mark(n.expression);
    if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))mark(n.operand);
    if(ts.isWithStatement(n)||ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='eval'&&!symbol(n.expression)?.declarations?.length)dynamic=true;
    if(ts.isCallExpression(n)&&ts.isIdentifier(n.expression)&&n.expression.text==='internalBinding'&&!symbol(n.expression)?.declarations?.length)internal=true;
    if(ts.isCallExpression(n)&&ts.isPropertyAccessExpression(n.expression)&&ts.isIdentifier(n.expression.expression)&&
      ['Object','Reflect'].includes(n.expression.expression.text)&&
      ['assign','defineProperty','defineProperties','setPrototypeOf','set','deleteProperty'].includes(n.expression.name.text))mark(n.arguments[0]);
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
  function escapedObject(n){
    const b=resolve(n);if(!b)return null;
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
  function invalidEscape(b,n){
    for(const e of escapes){
      // A nested argument escape can precede a wrapper's returned
      // namespace lookup or a receiver's invocation even though its
      // source interval starts inside the enclosing call. Do not count
      // the call's own event as an earlier escape.
      if(executionUnit(n)!==e.unit||e.call===n||e.end>n.getEnd()||mutuallyExclusive(e.call,n,e.unit))continue;
      if(e.kind==='receiver'&&b.receiverSite===e.site)return true;
      // A snapshot of an imported function taken before the escape retains
      // its source-local binding even if a subsequent property lookup may
      // have changed. A lookup inside another execution unit is not ordered.
      if(!b.lookupNode||executionUnit(b.lookupNode)!==e.unit||b.lookupNode.getEnd()<e.end)continue;
      if(e.kind==='local'&&b.localNamespaceOrigin===e.path)return true;
      const prop=b.prop.join('.');
      if(e.kind==='namespace'&&b.namespace&&b.p===e.p&&(!e.prefix||prop===e.prefix||prop.startsWith(e.prefix+'.')))return true;
    }
    return false;
  }
  if(dynamic)return empty('partial','dynamic-scope');
  if(escapeCap)return empty('partial','provider-escape-cap');
  // A conditional comparison on a statically bound namespace is source evidence
  // only. Do not propagate optional receivers into factories or later calls.
  function optionalComparison(call,access){
    if(!ts.isCallExpression(call)||call.arguments.length!==2||
       !ts.isPropertyAccessExpression(access)||!access.questionDotToken||
       access.name.text!=='timingSafeEqual'||!ts.isIdentifier(access.expression))return null;
    const owner=resolve(access.expression);
    if(owner?.p!=='node:crypto'||!owner.namespace||owner.receiver||owner.prop.length)return null;
    return {...owner,prop:[access.name.text],lookupNode:access};
  }
  const facts=[], reasons=new Set();if(internal)reasons.add('privileged-binding-unverified');
  if(dirty.size)reasons.add('provider-mutation');
  const points=new Uint32Array(source.length+1);let count=0;for(let i=0;i<source.length;){const size=source.codePointAt(i)>0xffff?2:1;points[i]=count;if(size===2)points[i+1]=count;i+=size;points[i]=++count;}const cp=n=>points[n];
  for(const n of nodes){
    const instanceCheck=ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.InstanceOfKeyword;
    const constructing=ts.isNewExpression(n);
    if(!instanceCheck&&!constructing&&(!ts.isCallExpression(n)||n.questionDotToken||n.arguments.some(ts.isSpreadElement)))continue;
    if(constructing&&n.arguments?.some(ts.isSpreadElement))continue;
    const expression=instanceCheck?n.right:n.expression;
    const b=resolve(expression)??optionalComparison(n,expression);if(!b||dirty.has(b.p))continue;if(invalidEscape(b,n)){reasons.add('provider-escape');continue;}
    const path=b.prop.join('.'), method=b.prop.at(-1);let spec=null, owner=b.p;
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
        const idx=method==='importKey'?2:method==='unwrapKey'||method==='wrapKey'?3:0;
        const alg=algorithmAt(n.arguments[idx]);
        if(validWebFamily(method,alg)){
          spec={...spec,family:alg};
          if(alg.startsWith('HMAC')&&['sign','verify'].includes(method))spec={...spec,operation:'mac',role:method==='sign'?'mac-signing':'mac-verification'};
        }
      }
    }else if(b.p==='node:crypto'&&['webcrypto.getRandomValues','webcrypto.randomUUID'].includes(path))spec=api('CSPRNG','randomness','generation');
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
      if(b.p==='jsonwebtoken'&&method==='sign')selected=closedProperty(n.arguments[2],'algorithm');
      const family=JOSE_ALGS.get(staticString(selected));
      if(spec&&family)spec={...spec,family};
      const allowed=b.p==='jsonwebtoken'&&method==='verify'?closedProperty(n.arguments[2],'algorithms'):null;
      if(allowed&&ts.isArrayLiteralExpression(allowed)&&allowed.elements.length&&allowed.elements.every(x=>JOSE_ALGS.has(literal(x)))){
        const start=cp(allowed.getStart(sf)),end=cp(allowed.getEnd());
        facts.push({...api('Signature API','configuration','algorithm-allowlist','configuration'),start,end,anchorStart:start,anchorEnd:end,provider:b.p,
          evidenceTier:'source-only',uncertainty:'provider-runtime-unverified',explanation:'Explicit allowlist syntax; no effective algorithm selection or verification claim.'});
      }
    }else if(!b.receiver&&b.prop.length===1&&Object.hasOwn(INTERNAL,b.p)&&Object.hasOwn(INTERNAL[b.p],method))spec=INTERNAL[b.p][method];
    if(!spec||typeof spec.family!=='string')continue;
    const a=selector(expression), start=cp(n.getStart(sf)),end=cp(n.getEnd());
    const anchorStart=cp(a.getStart(sf)),anchorEnd=cp(a.getEnd());
    facts.push({...spec,start,end,anchorStart,anchorEnd,provider:owner,evidenceTier:'source-only',
      uncertainty:'provider-runtime-unverified',explanation:b.reexport?'Exact admitted re-export chain and provider API syntax; no execution or effective protection claim.':'Explicit lexical import and recognized API syntax; no execution or effective protection claim.'});
    if(facts.length>=MAX_FACTS){reasons.add('fact-cap');break;}
  }
  if(selectorLimit)reasons.add('selector-analysis-cap');
  if(resolutionLimit)reasons.add('binding-resolution-cap');
  return {status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts};
}

// Deep/malformed AST and compiler failures fail closed, without leaking text.
export function scanRecoveryJavaScript(source,language,options={}){
  try{return scan(source,language,options);}
  catch{return {status:'partial',reasons:['parser-or-analysis-limit'],facts:[]};}
}

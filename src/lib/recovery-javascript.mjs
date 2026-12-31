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
function closedProperty(n,key,shorthand=false){
 // Erased wrappers do not change the literal. Other data properties may
 // use shorthand syntax; selected fields still require explicit assignments.
 for(let depth=0;n&&depth<16&&(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isTypeAssertionExpression(n)||
    ts.isNonNullExpression(n)||ts.isSatisfiesExpression(n));depth++)n=n.expression;
 if(!n||!ts.isObjectLiteralExpression(n)||n.properties.some(p=>
   !(ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer)||
   ts.isComputedPropertyName(p.name)||p.name.text==='__proto__'))return null;
 const matching=n.properties.filter(p=>p.name.text===key);
 if(shorthand&&matching.length===1&&ts.isShorthandPropertyAssignment(matching[0]))return matching[0].name;
 return matching.length===1&&ts.isPropertyAssignment(matching[0])?matching[0].initializer:null;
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
  createECDH:api('ECDH','key-agreement','key-exchange-configuration','configuration'),
  diffieHellman:api('Key API','kdf','key-derivation'),
  encapsulate:api('Key API','encapsulate','encapsulation'),
  decapsulate:api('Key API','decapsulate','decapsulation'),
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
const receiverFactories=new Set(['createHash','createHmac','createSign','createVerify','createCipheriv','createDecipheriv','createECDH',...keyFactories]);
const joseBuilders=new Set(['SignJWT','CompactSign','FlattenedSign']);
const joseBuilderHeaders=new Set(['setProtectedHeader']);
const joseBuilderForward=new Set(['setProtectedHeader','setUnprotectedHeader','setIssuedAt','setIssuer','setSubject','setAudience','setJti','setNotBefore','setExpirationTime']);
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
  if(sf.parseDiagnostics.length)return empty('partial','syntax-error');
  const compilerOptions={allowJs:true,noLib:true,noResolve:true,target:ts.ScriptTarget.Latest};
  const host={...ts.createCompilerHost(compilerOptions),getSourceFile:n=>n===name?sf:undefined,
    fileExists:n=>n===name,readFile:n=>n===name?source:undefined,getDefaultLibFileName:()=>'',writeFile:()=>{}};
  const program=ts.createProgram([name],compilerOptions,host);
  // parseDiagnostics alone misses TS-only syntax parsed in a JS file.
  if(program.getSyntacticDiagnostics(sf).length)return empty('partial','syntax-error');
  const checker=program.getTypeChecker();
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
  function localFunction(n,useSite=null){
    if(!ts.isIdentifier(n))return null;
    let d=declaration(n),target=n;
    // Immutable local function aliases preserve their unique implementation.
    for(let depth=0;d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)&&d.initializer&&ts.isIdentifier(d.initializer);depth++){
      if(depth>=8||!(d.parent.flags&ts.NodeFlags.Const)||laterDeclaration(d,target,useSite))return null;
      target=d.initializer;d=declaration(target);
    }
    if(d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)){
      if(laterDeclaration(d,target,useSite))return null;
      d=d.initializer;
    }
    return d&&(ts.isFunctionDeclaration(d)||ts.isFunctionExpression(d)||ts.isArrowFunction(d))&&d.body?d:null;
  }
  function simpleReturn(n,args,bindings,useSite=null,awaited=false){
    if(!ts.isIdentifier(n)||args.some(ts.isSpreadElement))return null;
    const d=localFunction(n,useSite);
    if(!d||d.parameters.length!==args.length||d.asteriskToken||
      Boolean(d.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword))!==awaited)return null;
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
  const valueRefs=new Map(),refNodes=new Map();
  for(const n of nodes)if(ts.isIdentifier(n)){
    const k=ts.isShorthandPropertyAssignment(n.parent)&&n.parent.name===n?checker.getShorthandAssignmentValueSymbol(n.parent):symbol(n);
    if(k){valueRefs.set(k,(valueRefs.get(k)??0)+1);if(!refNodes.has(k))refNodes.set(k,[]);refNodes.get(k).push(n);}
  }
  function laterDeclaration(d,n,useSite=null){
    return executionUnit(d)===executionUnit(n)&&d.getStart(sf)>=n.getStart(sf)||
      !!useSite&&executionUnit(d)===executionUnit(useSite)&&d.getStart(sf)>=useSite.getStart(sf);
  }
  const exportedSymbols=new Set();
  for(const node of nodes)if(ts.isExportSpecifier(node)){
    const k=checker.getExportSpecifierLocalTargetSymbol(node);if(k)exportedSymbols.add(k);
  }
  function constInitializer(n,oneUse=false){
    const d=declaration(n),k=symbol(n);
    return d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent)&&
      (d.parent.flags&ts.NodeFlags.Const)!==0&&d.initializer&&d.getStart(sf)<n.getStart(sf)&&
      (!oneUse||valueRefs.get(k)===2&&executionUnit(d)===executionUnit(n)&&!exportedSymbols.has(k)&&
        !d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))?d.initializer:null;
  }
  function transparent(n){
    return ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||
      ts.isTypeAssertionExpression(n)||ts.isSatisfiesExpression(n);
  }
  let selectorLimit=false, resolutionLimit=false, resolutionRemaining=Math.min(500000,Math.max(8192,nodes.length*32));
  // Local literal table reads carry primitive data or snapshots of a narrow
  // set of receiver-independent imported functions. Type assertions do not
  // create immutability. Prove the actual table construction and every prior
  // reference instead: no aliases/whole-object escapes, dynamic writes, loops,
  // captures, exports, accessors, spreads or prototype selectors.
  function tableKey(n){
    while(n&&transparent(n))n=n.expression;
    if(!n||ts.isOptionalChain(n))return null;
    if(ts.isPropertyAccessExpression(n))return n.name.text;
    if(!ts.isElementAccessExpression(n))return null;
    let a=n.argumentExpression;
    while(a&&transparent(a))a=a.expression;
    return a&&ts.isNumericLiteral(a)&&/^(0|[1-9][0-9]{0,2})$/.test(a.text)?a.text:literal(a);
  }
  function literalEntries(n){
    while(n&&transparent(n))n=n.expression;
    if(!n)return null;
    const entries=new Map();
    if(ts.isArrayLiteralExpression(n)){
      if(n.elements.length>64)return null;
      for(const [i,x] of n.elements.entries()){
        if(ts.isSpreadElement(x)||ts.isOmittedExpression(x))return null;
        entries.set(String(i),x);
      }
    }else if(ts.isObjectLiteralExpression(n)){
      if(n.properties.length>64)return null;
      for(const p of n.properties){
        if(!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name)||p.name.text==='__proto__'||entries.has(p.name.text))return null;
        entries.set(p.name.text,p.initializer);
      }
    }else return null;
    return entries;
  }
  function snapshotFunction(n){
    while(n&&transparent(n))n=n.expression;
    if(!n||!ts.isIdentifier(n))return false;
    const d=declaration(n);
    if(d&&ts.isImportSpecifier(d)&&!d.isTypeOnly&&!d.parent.parent.isTypeOnly){
      const name=(d.propertyName??d.name).text, providerName=literal(d.parent.parent.parent.moduleSpecifier);
      return CRYPTO.has(providerName)&&['createHash','createHmac','hash','pbkdf2','pbkdf2Sync','scrypt','scryptSync','hkdf','hkdfSync','sign','verify'].includes(name);
    }
    return false;
  }
  function tablePrimitive(v,site,depth=0){
    if(!v||depth>8)return false;
    if(transparent(v))return tablePrimitive(v.expression,site,depth+1);
    if(literal(v)!==null||ts.isNumericLiteral(v)||[ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(v.kind))return true;
    if(!ts.isIdentifier(v))return false;
    const d=declaration(v);
    return !!d&&ts.isVariableDeclaration(d)&&executionUnit(d)===executionUnit(site)&&
      !laterDeclaration(d,v,site)&&tablePrimitive(constInitializer(v),site,depth+1);
  }
  const tableMemo=new Map();
  function tableMember(n,kind,bindings=new Map()){
    const key=tableKey(n);if(key===null||key==='__proto__'||key==='prototype'||key==='constructor')return null;
    let target=n.expression;while(target&&transparent(target))target=target.expression;
    if(!target||!ts.isIdentifier(target))return null;
    const d=declaration(target),k=symbol(target),unit=executionUnit(n);
    if(!d||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       !(d.parent.flags&ts.NodeFlags.Const)||!ts.isExternalModule(sf)||
       !ts.isIdentifier(d.name)||symbol(d.name)!==k||
       exportedSymbols.has(k)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)||
       executionUnit(d)!==unit||laterDeclaration(d,target)||loops(d,unit).size||loops(n,unit).size)return null;
    const cacheKey=kind==='primitive'?'p':'f';
    let memo=tableMemo.get(k);
    if(!memo){memo=new Map();tableMemo.set(k,memo);}
    if(!memo.has(cacheKey)){
      const entries=literalEntries(d.initializer),refs=refNodes.get(k)??[];
      if(!entries||refs.length>129||[...entries.values()].some(v=>kind==='primitive'?!tablePrimitive(v,d):!snapshotFunction(v))){
        memo.set(cacheKey,null);return null;
      }
      let earliestUnsafe=Infinity, crossUnit=false;
      for(const ref of refs){
        if(ref===d.name)continue;
        if(executionUnit(ref)!==unit||loops(ref,unit).size){crossUnit=true;break;}
        let value=ref;
        while(value.parent&&transparent(value.parent)&&value.parent.expression===value)value=value.parent;
        const access=value.parent,selected=access?.expression===value?tableKey(access):null;
        let use=access;
        while(use?.parent&&transparent(use.parent)&&use.parent.expression===use)use=use.parent;
        const parent=use?.parent;
        const read=selected!==null&&entries.has(selected)&&selected!=='prototype'&&selected!=='constructor'&&selected!=='__proto__'&&parent&&
           (ts.isVariableDeclaration(parent)&&parent.initializer===use||
            ts.isCallExpression(parent)&&!parent.questionDotToken&&
              (parent.arguments.includes(use)||kind==='function'&&parent.expression===use));
        if(!read)earliestUnsafe=Math.min(earliestUnsafe,ref.getStart(sf));
      }
      memo.set(cacheKey,crossUnit?null:{entries,earliestUnsafe});
    }
    const m=memo.get(cacheKey);return m&&m.earliestUnsafe>n.getStart(sf)?m.entries.get(key)??null:null;
  }
  function literalBinding(n){
    const d=declaration(n);
    if(!d||!ts.isBindingElement(d)||d.dotDotDotToken||d.initializer)return null;
    const pat=d.parent,decl=pat.parent;
    if(!ts.isVariableDeclaration(decl)||!ts.isVariableDeclarationList(decl.parent)||
       !(decl.parent.flags&ts.NodeFlags.Const)||laterDeclaration(decl,n))return null;
    const entries=literalEntries(decl.initializer);
    if(!entries||[...entries.values()].some(v=>!tablePrimitive(v,decl)))return mixedRecordField(d)?.primitive??null;
    const key=ts.isArrayBindingPattern(pat)?String(pat.elements.indexOf(d)):
      !d.propertyName?d.name.text:!ts.isComputedPropertyName(d.propertyName)?d.propertyName.text:null;
    return key===null?null:entries.get(key)??null;
  }
  function staticString(n,depth=0,bindings=new Map(),fuel={remaining:80}){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>16||--fuel.remaining<0){selectorLimit=true;return null;}
    const direct=literal(n);if(direct!==null)return direct;
    if(transparent(n))return staticString(n.expression,depth+1,bindings,fuel);
    if(ts.isIdentifier(n)){
      const actual=bindings.get(symbol(n));
      return actual?staticString(actual.node,depth+1,actual.bindings,fuel):staticString(constInitializer(n)??literalBinding(n),depth+1,bindings,fuel);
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
      // Other algorithm fields may be simple shorthand data properties
      // (salt, info, iv, etc.). They cannot replace a separately specified
      // name/hash. Do not admit computed, getter, spread or duplicate keys.
      const seen=new Set();
      for(const p of n.properties){
        if(!(ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer)||
           ts.isComputedPropertyName(p.name)||p.name.text==='__proto__'||seen.has(p.name.text))return null;
        seen.add(p.name.text);
      }
      const names=n.properties.filter(p=>p.name.text==='name');if(names.length!==1||!ts.isPropertyAssignment(names[0]))return null;
      const key=spelling(WEB_SPELLINGS,staticString(names[0].initializer,0,bindings));
      if(key==='hmac'){
        const hashes=n.properties.filter(p=>p.name.text==='hash');
        if(hashes.length===1&&ts.isPropertyAssignment(hashes[0])){const h=staticAlgorithm(hashes[0].initializer,depth+1,bindings);if(DIGESTS.has(h))return 'HMAC-'+h.replace('SHA-','SHA');}
      }
      return HASH.get(key)??ALGS.get(key)??null;
    }
    const key=spelling(WEB_SPELLINGS,staticString(n,0,bindings));return HASH.get(key)??ALGS.get(key)??null;
  }
  // Only locally closed descriptor tables with distinct, one-read entries
  // can establish a generateKey configuration. The table itself never
  // escapes: every reference is an exact entry read passed directly to a
  // proven, unmodified WebCrypto generateKey receiver in the same unit.
  // A shared entry might have been mutated by an earlier call; do not
  // borrow its original initializer. Never apply this rule to sign/verify.
  const descriptorTables=new Map();
  function keyDescriptor(n){
    while(n&&transparent(n))n=n.expression;
    if(!n||ts.isOptionalChain(n)||member(n)===null||!ts.isIdentifier(n.expression))return null;
    const name=n.expression,k=symbol(name),d=declaration(name);
    if(!d||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       !(d.parent.flags&ts.NodeFlags.Const)||!ts.isExternalModule(sf)||
       exportedSymbols.has(k)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
    if(descriptorTables.has(k))return descriptorTables.get(k)?.get(member(n))??null;
    descriptorTables.set(k,null);
    const unit=executionUnit(d),refs=refNodes.get(k)??[];
    let table=d.initializer;while(table&&transparent(table))table=table.expression;
    if(!table||!ts.isObjectLiteralExpression(table)||refs.length>65||!closedFresh(table))return null;
    const entries=new Map();
    for(const ref of refs){
      if(ref===d.name)continue;
      const access=ref.parent;
      if(!access||access.expression!==ref||ts.isOptionalChain(access)||executionUnit(access)!==unit||
         laterDeclaration(d,ref)||loops(access,unit).size)return null;
      const key=member(access);
      if(key===null||entries.has(key))return null;
      let arg=access;while(arg.parent&&transparent(arg.parent)&&arg.parent.expression===arg)arg=arg.parent;
      const call=arg.parent;
      if(!call||!ts.isCallExpression(call)||call.questionDotToken||call.arguments[0]!==arg||
         call.arguments.some(ts.isSpreadElement))return null;
      const b=resolve(call.expression);
      if(!b||b.p!=='node:crypto'||b.receiver||
         !['subtle.generateKey','webcrypto.subtle.generateKey'].includes(b.prop.join('.'))||
         !exactWebReceiver(call.expression,b.prop.slice(0,-1).join('.'),'generateKey')||
         dirty.has(b.p)||invalidMutation(b,call)||invalidEscape(b,call))return null;
      const entry=closedProperty(table,key);
      if(!entry)return null;
      entries.set(key,entry);
    }
    descriptorTables.set(k,entries);
    return entries.get(member(n))??null;
  }
  const algorithmAt=(n,method)=>{
    const family=staticAlgorithm(n,0,new Map(),method)??
      (method==='generateKey'?staticAlgorithm(keyDescriptor(n),0,new Map(),method):null);
    // HMAC operation's hash belongs to the key, not an extra property on
    // the sign/verify algorithm object. Report generic HMAC without proof.
    return ['sign','verify'].includes(method)&&family?.startsWith('HMAC-')?'HMAC':family;
  };
  // A closed const JWT options object can be narrowed only for one local
  // syntactic use within its initialization execution unit. Exports,
  // aliases, repeated/loop/captured uses, other side effects and any
  // mutation/escape remain generic. Existing direct literal path is kept.
  function jwtAlgorithmProperty(n,key='algorithm'){
    const direct=closedProperty(n,key);if(direct)return direct;
    if(!n||!ts.isIdentifier(n))return null;
    const d=declaration(n),k=symbol(n),init=constInitializer(n,true);
    if(!d||!init||!ts.isVariableDeclaration(d)||executionUnit(d)!==executionUnit(n)||loops(n,executionUnit(n)).size)return null;
    if(d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
    for(const node of nodes)if(ts.isExportSpecifier(node)&&checker.getExportSpecifierLocalTargetSymbol(node)===k)return null;
    let object=init;while(object&&transparent(object))object=object.expression;
    if(!object||!ts.isObjectLiteralExpression(object)||!closedFresh(object))return null;
    return closedProperty(object,key);
  }
  // A digest selector may be a direct property of a closed data literal
  // or a one-read local constant holding that literal. No getters, spreads,
  // computed key evaluation, escapes, exported dictionaries, loops or
  // shared/parameter-owned objects are assumed immutable. Keep this specific
  // to Node digest selectors rather than widening general provider resolution.
  function nodeDigestSelector(n,bindings){
    const direct=staticString(n,0,bindings);if(direct!==null)return direct;
    while(n&&transparent(n))n=n.expression;
    // A captured option can be an earlier closed table member. Follow
    // only bounded immutable lexical aliases to the original read; do
    // not recursively restart staticString at every alias.
    for(let depth=0;n&&ts.isIdentifier(n);depth++){
      if(depth>=8){selectorLimit=true;return null;}
      n=constInitializer(n);while(n&&transparent(n))n=n.expression;
    }
    if(!n||ts.isOptionalChain(n))return null;
    const table=tableMember(n,'primitive',bindings);if(table)return staticString(table,0,bindings);
    // A mixed own-data table/factory record may hold the exact primitive
    // digest option next to its named provider field. No general member
    // execution and no fresh recursive selector budget in patternKey.
    const primitive=providerTable(n,'primitive');if(primitive)return staticString(primitive,0,bindings);
    const key=member(n);if(key===null)return null;
    let object=n.expression;while(object&&transparent(object))object=object.expression;
    if(object&&ts.isIdentifier(object)){
      const d=declaration(object);
      if(!d||executionUnit(d)!==executionUnit(n)||loops(n,executionUnit(n)).size)return null;
      object=constInitializer(object,true);
      while(object&&transparent(object))object=object.expression;
    }
    if(!object||!ts.isObjectLiteralExpression(object)||!closedFresh(object,bindings,0,n))return null;
    return staticString(closedProperty(object,key),0,bindings);
  }
  const digestAt=(n,bindings=new Map())=>HASH.get(spelling(HASH_SPELLINGS,nodeDigestSelector(n,bindings)))??null;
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
  const validPath=p=>typeof p==='string'&&p.length<=1024&&p.isWellFormed()&&
    !p.includes('\\')&&!p.includes('\0')&&!p.includes(':')&&!p.startsWith('/')&&p.split('/').every(x=>x&&x!=='.'&&x!=='..');
  // One spelling per admitted virtual source; reject conflicting identities
  // even when the consumer's spelling itself is present. No filesystem or
  // host platform fallback. Cache this invariant for the immutable scan map.
  const validModulePaths=modules&&[...modules.keys()].every(validPath);
  const foldedPaths=validModulePaths?new Set([...modules.keys()].map(path=>path.toLowerCase())):null;
  const moduleAdmission=foldedPaths?.size===modules?.size&&!!foldedPaths;
  const localPath=(from,spec)=>{
    if(!moduleAdmission||!validPath(from)||foldedPaths.has(from.toLowerCase())&&!modules.has(from)||
       typeof spec!=='string'||!(spec.startsWith('./')||spec.startsWith('../'))||spec.includes('\\'))return null;
    const target=posix.normalize(posix.join(posix.dirname(from),spec));
    if(!validPath(target))return null;
    const emitted=/\.(js|mjs|cjs)$/.exec(target);
    if(emitted&&modules.has(target)){
      const stem=target.slice(0,-emitted[0].length);
      const sourceSuffixes=emitted[1]==='mjs'?['.mts']:emitted[1]==='cjs'?['.cts']:['.ts','.tsx'];
      if(sourceSuffixes.some(suffix=>foldedPaths.has((stem+suffix).toLowerCase())))return null;
    }
    // Explicit .cts source and .cjs emitted spelling use the same
    // admission-only bridge. Do not claim host runtime interop or select
    // a declaration, emitted rival, different-case spelling or directory.
    if(from.endsWith('.cts')&&target.endsWith('.cjs')&&!spec.endsWith('/')){
      const stem=target.slice(0,-4),source=stem+'.cts';
      if(modules.has(source)){
        const rivals=[stem,stem+'.cjs',stem+'.d.cts',source].map(x=>x.toLowerCase());
        if([...modules.keys()].some(path=>path!==source&&(rivals.includes(path.toLowerCase())||
           path.toLowerCase().startsWith(stem.toLowerCase()+'/'))))return null;
        const resolved=ts.resolveModuleName(spec,from,{moduleResolution:ts.ModuleResolutionKind.Node10},
          {fileExists:path=>modules.has(path),readFile:()=>undefined}).resolvedModule;
        return resolved?.resolvedFileName===source?source:null;
      }
    }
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
      if(!parsed.parseDiagnostics.length&&!program.getSyntacticDiagnostics(parsed).length&&parsed.statements.length<=MAX_NODES)file=parsed;
    }
    moduleAst.set(from,file);return file;
  }
  // A closed module may snapshot an imported lexical named value into
  // top-level const aliases. This is not general evaluation of module
  // code. Audit all declarations in the small extension of the existing
  // import/re-export grammar, with unique bindings and source-order
  // dominance (ESM imports are hoisted). An alias must eventually refer
  // to an explicit named import; never select an unbound identifier,
  // property/getter, arbitrary initializer, mutable binding or runtime
  // statement. Erased TS declarations do not perform a runtime load.
  const aliasShapes=new Map();
  const onlyType=(statement)=>{
    if(ts.isImportDeclaration(statement)){
      const ic=statement.importClause;
      return !!(ic?.isTypeOnly||ic&&!ic.name&&ic.namedBindings&&ts.isNamedImports(ic.namedBindings)&&
        ic.namedBindings.elements.length&&ic.namedBindings.elements.every(e=>e.isTypeOnly));
    }
    if(ts.isExportDeclaration(statement))return !!(statement.isTypeOnly||statement.exportClause&&
      ts.isNamedExports(statement.exportClause)&&statement.exportClause.elements.length&&statement.exportClause.elements.every(e=>e.isTypeOnly));
    return ts.isTypeAliasDeclaration(statement)||ts.isInterfaceDeclaration(statement)||
      ts.isImportEqualsDeclaration(statement)&&statement.isTypeOnly;
  };
  const inertAtom=value=>!!value&&(literal(value)!==null||ts.isNumericLiteral(value)||
    [ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(value.kind));
  // An unrelated explicit export of a literal or a function that can only
  // return a literal/actual parameter contributes no provider authority,
  // but it also need not poison a separate exact named re-export. Keep
  // module purity closed even if the other exported function is invoked.
  function inertCallable(fn,depth=0,method=false){
    if(depth>4||!(ts.isFunctionDeclaration(fn)||ts.isFunctionExpression(fn)||ts.isArrowFunction(fn)||method&&ts.isMethodDeclaration(fn))||
       !fn.body||fn.asteriskToken||fn.modifiers?.some(m=>method||![ts.SyntaxKind.ExportKeyword,ts.SyntaxKind.DefaultKeyword].includes(m.kind))||
       fn.parameters.length>8)return false;
    const parameters=new Set();
    for(const p of fn.parameters){
      if(!ts.isIdentifier(p.name)||p.initializer||p.dotDotDotToken||p.name.text==='this'||p.modifiers?.length||parameters.has(p.name.text))return false;
      parameters.add(p.name.text);
    }
    const returned=!ts.isBlock(fn.body)?fn.body:fn.body.statements.length===1&&ts.isReturnStatement(fn.body.statements[0])?fn.body.statements[0].expression:null;
    function inertReturn(value,level=0){
      if(!value||level+depth>4)return false;
      while(transparent(value))value=value.expression;
      if(inertAtom(value)||ts.isIdentifier(value)&&parameters.has(value.text)||method&&level===0&&value.kind===ts.SyntaxKind.ThisKeyword)return true;
      if(!ts.isObjectLiteralExpression(value)||value.properties.length>64)return false;
      const names=new Set();
      for(const prop of value.properties){
        const key=prop.name?.text;if(!key||['__proto__','constructor','prototype'].includes(key)||
           ts.isComputedPropertyName(prop.name)||names.has(key))return false;
        names.add(key);
        if(ts.isPropertyAssignment(prop)&&inertReturn(prop.initializer,level+1))continue;
        if(ts.isShorthandPropertyAssignment(prop)&&!prop.objectAssignmentInitializer&&parameters.has(key))continue;
        // Fresh ordinary methods may return this, data or an actual
        // parameter, but never execute a call/accessor or read captures.
        if(ts.isMethodDeclaration(prop)&&inertCallable(prop,depth+level+1,true))continue;
        return false;
      }
      return true;
    }
    return inertReturn(returned);
  }
  function aliasShape(from,file){
    if(aliasShapes.has(from))return aliasShapes.get(from);
    // Do not change established pure re-export behavior on the original
    // forms; use a separate shape only where aliases/erased statements occur.
    if(!file.statements.some(st=>ts.isVariableStatement(st)||ts.isFunctionDeclaration(st)||ts.isTypeAliasDeclaration(st)||
       ts.isInterfaceDeclaration(st)||ts.isImportEqualsDeclaration(st)||
       (ts.isImportDeclaration(st)||ts.isExportDeclaration(st))&&onlyType(st)&&
       !(st.importClause?.isTypeOnly||st.isTypeOnly))){
      aliasShapes.set(from,undefined);return undefined;
    }
    aliasShapes.set(from,null);
    if(!/\.(?:js|mjs|ts|mts)$/.test(from)||file.statements.length>64)return null;
    const names=new Map(),aliases=new Map(),exports=new Set(),directExports=new Set();
    const occupied=(name,kind)=>{if(names.has(name))return false;names.set(name,kind);return true;};
    const exportName=name=>{if(exports.has(name))return false;exports.add(name);return true;};
    for(const st of file.statements){
      if(!ts.isImportDeclaration(st))continue;
      const ic=st.importClause;if(!ic||st.attributes||st.assertClause)return null;
      if(ic.name&&!occupied(ic.name.text,'other'))return null;
      const b=ic.namedBindings;
      if(b&&ts.isNamespaceImport(b)&&!occupied(b.name.text,'other'))return null;
      if(b&&ts.isNamedImports(b))for(const e of b.elements){
        if(!occupied(e.name.text,ic.isTypeOnly||e.isTypeOnly?'other':'named'))return null;
      }
    }
    const locals=[];
    for(const st of file.statements){
      if(ts.isEmptyStatement(st)||ts.isImportDeclaration(st)||onlyType(st))continue;
      if(ts.isVariableStatement(st)){
        if(!(st.declarationList.flags&ts.NodeFlags.Const)||st.modifiers?.some(m=>m.kind!==ts.SyntaxKind.ExportKeyword))return null;
        const exported=!!st.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword);
        for(const d of st.declarationList.declarations){
          let value=d.initializer;while(value&&transparent(value))value=value.expression;
          if(!ts.isIdentifier(d.name)||!value||d.exclamationToken)return null;
          const previous=ts.isIdentifier(value)?names.get(value.text):null;
          if(['named','alias'].includes(previous)){
            if(!occupied(d.name.text,'alias'))return null;
            aliases.set(d.name.text,aliases.get(value.text)??value.text);
          }else if(previous==='inert'||inertAtom(value)||inertCallable(value)){
            if(!occupied(d.name.text,'inert'))return null;
          }else return null;
          if(exported){if(!exportName(d.name.text))return null;directExports.add(d.name.text);}
        }
        continue;
      }
      if(ts.isFunctionDeclaration(st)&&inertCallable(st)){
        const exported=!!st.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword);
        const isDefault=!!st.modifiers?.some(m=>m.kind===ts.SyntaxKind.DefaultKeyword);
        if(st.name?!occupied(st.name.text,'inert'):!isDefault)return null;
        if(exported&&!exportName(isDefault?'default':st.name.text))return null;
        continue;
      }
      if(ts.isExportAssignment(st)&&!st.isExportEquals&&ts.isIdentifier(st.expression)){
        if(!exportName('default')||!names.has(st.expression.text))return null;
        continue;
      }
      if(ts.isExportDeclaration(st)&&st.exportClause&&!st.attributes&&!st.assertClause){
        if(ts.isNamespaceExport(st.exportClause)){if(!exportName(st.exportClause.name.text))return null;continue;}
        if(!ts.isNamedExports(st.exportClause))return null;
        for(const e of st.exportClause.elements)if(!e.isTypeOnly){
          if(!exportName(e.name.text))return null;
          if(!st.moduleSpecifier)locals.push((e.propertyName??e.name).text);
        }
        continue;
      }
      return null;
    }
    if(locals.some(name=>!names.has(name)))return null;
    const shape={aliases,directExports};aliasShapes.set(from,shape);return shape;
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
    const shape=aliasShape(from,file);if(shape===null)return null;
    const next=new Set(active);next.add(from);let span=1;
    for(const st of file.statements){
      if(ts.isEmptyStatement(st)||shape&&(ts.isVariableStatement(st)||ts.isFunctionDeclaration(st)||onlyType(st)))continue;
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
    const shape=aliasShape(from,file);if(shape===null)return null;
    if(!shape&&file.statements.some(x=>!ts.isExportDeclaration(x)&&!ts.isImportDeclaration(x)&&!ts.isEmptyStatement(x)&&
      !(ts.isExportAssignment(x)&&!x.isExportEquals&&ts.isIdentifier(x.expression))||
      ts.isImportDeclaration(x)&&!x.importClause))return null;
    const fromSpec=(spec,member)=>{
      if(PROVIDERS.has(spec)){
        const ns=member===null||member==='default',prop=ns?[]:[member];
        return {p:CRYPTO.has(spec)?'node:crypto':spec==='util'?'node:util':spec,prop,reexport:true,namespace:ns||CRYPTO.has(spec)&&['webcrypto','subtle'].includes(member)};
      }
      if(member===null)return null; // no arbitrary local namespace expansion
      const target=localPath(from,spec);return target?exportExact(target,member,next,depth+1):null;
    };
    function imported(original){
      const viaAlias=shape?.aliases.has(original);
      if(viaAlias)original=shape.aliases.get(original);
      const imports=[];
      for(const x of file.statements){
        if(!ts.isImportDeclaration(x)||!x.importClause||x.importClause.isTypeOnly)continue;
        const spec=literal(x.moduleSpecifier),ic=x.importClause,b=ic.namedBindings;
        if(ic.name?.text===original)imports.push(fromSpec(spec,'default'));
        if(b&&ts.isNamespaceImport(b)&&b.name.text===original)imports.push(fromSpec(spec,null));
        if(b&&ts.isNamedImports(b))for(const a of b.elements)if(!a.isTypeOnly&&a.name.text===original)imports.push(fromSpec(spec,(a.propertyName??a.name).text));
      }
      const resolved=imports.length===1?imports[0]:null;
      // A const snapshot only adds receiver-independent known public Node
      // callable provenance. A mutable namespace object or detached
      // WebCrypto receiver is not an equivalent value proof.
      if(viaAlias&&!(resolved?.p==='node:crypto'&&!resolved.namespace&&
        resolved.prop.length===1&&Object.hasOwn(NODE,resolved.prop[0])))return null;
      return resolved;
    }
    const found=[];
    if(shape?.directExports.has(name))found.push(imported(name));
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
  // A CommonJS bridge is not an ESM namespace. Admit only explicit .cjs
  // source in the supplied graph, with a terminal single module.exports
  // data object and direct immutable crypto require bindings. Every sibling
  // declaration/export must be supported. No execution, arbitrary module
  // loading, property accessors, assignment aliases or path guessing.
  // Unrelated admitted files may still access the CommonJS loader or
  // mutate its provider/object before this consumer. Do not infer their
  // effects from a search for require spellings: accept only a tiny closed,
  // inert declaration subset. No getters, calls, member reads, aliases from
  // other files, globals, computed keys, IIFEs or reflective expressions.
  function inertCjsSibling(file){
    const names=new Set();let fuel=512;
    function value(n,depth=0){
      if(!n||depth>8||--fuel<0)return false;
      if(transparent(n))return value(n.expression,depth+1);
      if(inertAtom(n)||inertCallable(n))return true;
      if(ts.isIdentifier(n))return names.has(n.text);
      if(ts.isObjectLiteralExpression(n)){
        const fields=new Set();
        return n.properties.length<=64&&n.properties.every(p=>{
          const key=p.name?.text;
          if(!key||['__proto__','constructor','prototype'].includes(key)||fields.has(key)||ts.isComputedPropertyName(p.name))return false;
          fields.add(key);
          if(ts.isShorthandPropertyAssignment(p))return !p.objectAssignmentInitializer&&names.has(key);
          return ts.isPropertyAssignment(p)&&value(p.initializer,depth+1);
        });
      }
      const entries=literalEntries(n);
      return !!entries&&[...entries.values()].every(x=>value(x,depth+1));
    }
    const sts=file.statements.filter(st=>!ts.isEmptyStatement(st));
    if(sts.length>64)return false;
    for(const [i,st] of sts.entries()){
      if(ts.isImportDeclaration(st)&&st.importClause?.isTypeOnly||
         ts.isExportDeclaration(st)&&st.isTypeOnly)continue;
      if(ts.isVariableStatement(st)&&(!st.modifiers?.length||st.modifiers.every(m=>m.kind===ts.SyntaxKind.ExportKeyword))&&
         st.declarationList.flags&ts.NodeFlags.Const){
        for(const d of st.declarationList.declarations){
          if(!ts.isIdentifier(d.name)||['require','module','exports','global','globalThis','process'].includes(d.name.text)||
             names.has(d.name.text)||!value(d.initializer))return false;
          names.add(d.name.text);
        }
        continue;
      }
      if(i===sts.length-1&&ts.isExpressionStatement(st)&&isAssignment(st.expression)&&st.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken){
        const {left,right}=st.expression;
        if(ts.isPropertyAccessExpression(left)&&left.name.text==='exports'&&ts.isIdentifier(left.expression)&&left.expression.text==='module'&&value(right))continue;
      }
      if(i===sts.length-1&&ts.isExportAssignment(st)&&!st.isExportEquals&&value(st.expression))continue;
      return false;
    }
    return true;
  }
  // Host data observations after an immediate immutable named-value
  // capture need not invalidate that lexical capture: unknown getters do
  // not give us a runtime guarantee, but they also cannot rebind the
  // already-captured const. Model this only for a provider-independent
  // bare function snapshot acquired in the initial closed require prefix
  // of the current explicit CJS module. Never permit a later namespace
  // read, second bridge load, dynamic global path or loader escape.
  function initialCjsSnapshot(bridge){
    for(const st of sf.statements){
      if(ts.isEmptyStatement(st)||ts.isExpressionStatement(st)&&ts.isStringLiteral(st.expression)||
         options.modulePath?.endsWith('.cts')&&onlyType(st))continue;
      if(!ts.isVariableStatement(st)||st.modifiers?.length||!(st.declarationList.flags&ts.NodeFlags.Const)||
         st.declarationList.declarations.length!==1)return null;
      const d=st.declarationList.declarations[0],call=d.initializer;
      if(!call||!ts.isCallExpression(call)||call.questionDotToken||!ts.isIdentifier(call.expression)||call.expression.text!=='require'||
         symbol(call.expression)?.declarations?.length||call.arguments.length!==1)return null;
      const spec=literal(call.arguments[0]);if(spec===null)return null;
      const isBridge=localPath(options.modulePath,spec)===bridge;
      if(!isBridge&&!CRYPTO.has(spec)&&!['util','node:util'].includes(spec))return null;
      if(ts.isObjectBindingPattern(d.name)&&d.name.elements.length&&d.name.elements.length<=64){
        const names=new Set();
        for(const e of d.name.elements){
          const key=e.propertyName??e.name;
          if(!ts.isIdentifier(e.name)||e.dotDotDotToken||e.initializer||!(ts.isIdentifier(key)||ts.isStringLiteral(key))||
             names.has(e.name.text)||['__proto__','constructor','prototype'].includes(key.text)||
             ['require','module','exports','eval','Function','global','globalThis','process'].includes(e.name.text))return null;
          names.add(e.name.text);
        }
        if(isBridge)return {call,end:st.getEnd()};
      }else if(isBridge||!ts.isIdentifier(d.name)||['require','module','exports','eval','Function','global','globalThis','process'].includes(d.name.text))return null;
    }
    return null;
  }
  function capturedHostDataRead(n,snapshot){
    if(!snapshot||n.getStart(sf)<snapshot.end||symbol(n)?.declarations?.length)return false;
    let base=n;while(base.parent&&transparent(base.parent)&&base.parent.expression===base)base=base.parent;
    let value=base.parent;
    if(!value||!ts.isPropertyAccessExpression(value)||value.expression!==base||value.questionDotToken||
       ['__proto__','constructor','prototype','require','module','exports','global','globalThis','process','eval','Function'].includes(value.name.text))return false;
    while(value.parent&&transparent(value.parent)&&value.parent.expression===value)value=value.parent;
    const use=value.parent;
    if(ts.isVariableDeclaration(use)&&use.initializer===value&&ts.isIdentifier(use.name)&&
       ts.isVariableDeclarationList(use.parent)&&(use.parent.flags&ts.NodeFlags.Const)&&executionUnit(use)===sf)return true;
    return ts.isConditionalExpression(use)&&use.condition===value&&executionUnit(use)===sf;
  }
  const cjsGraphMemo=new Map();
  function cjsGraphSafe(bridge){
    if(cjsGraphMemo.has(bridge))return cjsGraphMemo.get(bridge);
    cjsGraphMemo.set(bridge,false);
    // Unlike ESM immutable binding syntax, an exported CommonJS object
    // may be mutated by any other importer. Require an uncontested admitted
    // bridge and reject dynamic/unresolved loading or provider access in
    // sibling files, before granting the current consumer local provenance.
    if(bridge===options.modulePath||!validPath(options.modulePath))return false;
    let fuel=MAX_NODES;
    const paths=new Set(modules.keys());paths.add(options.modulePath);
    for(const path of paths){
      if(path===bridge)continue;
      const current=path===options.modulePath;
      const file=current?sf:moduleFile(path);if(!file)return false;
      if(!current){if(!inertCjsSibling(file))return false;continue;}
      const request=spec=>{
        if(spec===null)return false;
        if(spec.startsWith('./')||spec.startsWith('../')){
          const target=localPath(path,spec);return !!target&&(current||target!==bridge);
        }
        // Another module with a runtime provider request may patch the live
        // provider before our CommonJS snapshot is created. Do not infer
        // inter-module execution order. Current-file explicit crypto imports
        // are checked separately against ordered mutation/escape evidence.
        return current&&PROVIDERS.has(spec);
      };
      let snapshot=null,usesHostData=false,hasRuntimeEsm=false;const bridgeCalls=[];
      const todo=[file];
      while(todo.length){
        if(--fuel<0){resolutionLimit=true;return false;}
        const n=todo.pop();
        if(ts.isImportDeclaration(n)&&!onlyType(n)){
          hasRuntimeEsm=true;if(!request(literal(n.moduleSpecifier)))return false;
        }
        if(ts.isExportDeclaration(n)&&!onlyType(n)){
          hasRuntimeEsm=true;if(n.moduleSpecifier&&!request(literal(n.moduleSpecifier)))return false;
        }
        if(ts.isImportEqualsDeclaration(n)&&!n.isTypeOnly)return false;
        if(ts.isCallExpression(n)&&n.expression.kind===ts.SyntaxKind.ImportKeyword)return false;
        if(ts.isIdentifier(n)&&n.text==='require'){
          const call=n.parent;
          if(!ts.isCallExpression(call)||call.expression!==n||call.questionDotToken||call.arguments.length!==1||
             !request(literal(call.arguments[0])))return false;
          if(localPath(path,literal(call.arguments[0]))===bridge)bridgeCalls.push(call);
        }
        if(ts.isIdentifier(n)&&n.text==='globalThis'){
          if(!usesHostData){snapshot=initialCjsSnapshot(bridge);usesHostData=true;}
          if(!capturedHostDataRead(n,snapshot))return false;
        }
        if(ts.isIdentifier(n)&&['eval','Function','global','process'].includes(n.text))return false;
        if((ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n))&&
           ['constructor','prototype','__proto__'].includes(member(n)))return false;
        if(ts.isIdentifier(n)&&n.text==='module'&&
           !(ts.isPropertyAccessExpression(n.parent)&&n.parent.expression===n&&n.parent.name.text==='exports'))return false;
        ts.forEachChild(n,x=>{todo.push(x);});
      }
      if(usesHostData&&(hasRuntimeEsm||bridgeCalls.length!==1||bridgeCalls[0]!==snapshot?.call))return false;
    }
    cjsGraphMemo.set(bridge,true);return true;
  }
  const cjsMemo=new Map();
  function cjsExports(from){
    if(!/\.(?:cjs|cts)$/.test(from??'')||!modules||!validPath(from))return null;
    if(cjsMemo.has(from))return cjsMemo.get(from);
    cjsMemo.set(from,null);
    if([...modules.keys()].some(key=>!validPath(key)||key!==from&&key.toLowerCase()===from.toLowerCase())||!cjsGraphSafe(from))return null;
    const file=moduleFile(from);if(!file||file.statements.length>64)return null;
    const bindings=new Map(), blocked=new Set(['require','module','exports','__proto__','constructor','prototype']);
    const bind=(id,value)=>{
      if(!ts.isIdentifier(id)||blocked.has(id.text)||bindings.has(id.text))return false;
      bindings.set(id.text,value);return true;
    };
    const directRequire=n=>{
      if(!n||!ts.isCallExpression(n)||n.questionDotToken||!ts.isIdentifier(n.expression)||n.expression.text!=='require'||
         n.arguments.length!==1||!CRYPTO.has(literal(n.arguments[0])))return null;
      return {p:'node:crypto',prop:[],namespace:true};
    };
    const callable=(base,key)=>{
      if(!base?.namespace||key===null||!Object.hasOwn(NODE,key))return null;
      return {p:'node:crypto',prop:[key],namespace:false,reexport:true,cjsAuthority:true};
    };
    function ref(n){
      while(n&&transparent(n))n=n.expression;if(!n)return null;
      if(ts.isIdentifier(n)){const b=bindings.get(n.text);return b&&!b.namespace?b:null;}
      if(inertAtom(n)||inertCallable(n))return {inert:true};
      const sel=member(n);if(sel===null)return null;
      const base=ts.isIdentifier(n.expression)?bindings.get(n.expression.text):directRequire(n.expression);
      return callable(base,sel);
    }
    let output=null;
    const erased=st=>from.endsWith('.cts')&&onlyType(st);
    // Keep the wrapper-name refusal in erased declarations, matching the
    // explicit CJS graph audit rather than treating a TS annotation as
    // an authority claim.
    for(const st of file.statements)if(erased(st)){
      let ok=true,fuel=MAX_NODES;const todo=[st];while(todo.length){
        if(--fuel<0)return null;const n=todo.pop();
        if(ts.isIdentifier(n)&&['module','exports','require','eval'].includes(n.text)){ok=false;break;}
        ts.forEachChild(n,x=>{todo.push(x);});
      }
      if(!ok)return null;
    }
    const sts=file.statements.filter(x=>!ts.isEmptyStatement(x)&&!erased(x));
    for(const [i,st] of sts.entries()){
      if(ts.isExpressionStatement(st)&&i===sts.length-1&&isAssignment(st.expression)&&
         st.expression.operatorToken.kind===ts.SyntaxKind.EqualsToken){
        const {left,right}=st.expression;
        if(!ts.isPropertyAccessExpression(left)||left.name.text!=='exports'||!ts.isIdentifier(left.expression)||left.expression.text!=='module'||
           !ts.isObjectLiteralExpression(right)||right.properties.length>64)return null;
        output=new Map();const fields=new Set();
        for(const prop of right.properties){
          const key=prop.name?.text;
          if(!key||blocked.has(key)||fields.has(key)||ts.isComputedPropertyName(prop.name))return null;
          const value=ts.isPropertyAssignment(prop)?ref(prop.initializer):
            ts.isShorthandPropertyAssignment(prop)&&!prop.objectAssignmentInitializer?ref(prop.name):null;
          if(!value)return null;
          fields.add(key);if(!value.inert)output.set(key,value);
        }
        continue;
      }
      if(!ts.isVariableStatement(st)||st.modifiers?.length||!(st.declarationList.flags&ts.NodeFlags.Const))return null;
      for(const d of st.declarationList.declarations){
        if(!d.initializer)return null;
        const base=directRequire(d.initializer);
        if(ts.isIdentifier(d.name)){
          const value=base??ref(d.initializer);
          if(!value||!bind(d.name,value))return null;
        }else if(base&&ts.isObjectBindingPattern(d.name)){
          for(const e of d.name.elements){
            if(e.dotDotDotToken||e.initializer||!ts.isIdentifier(e.name)||e.propertyName&&ts.isComputedPropertyName(e.propertyName))return null;
            const value=callable(base,(e.propertyName??e.name).text);
            if(!value||!bind(e.name,value))return null;
          }
        }else return null;
      }
    }
    if(!output?.size)return null;
    cjsMemo.set(from,output);return output;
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
    if(PROVIDERS.has(p))return {p:CRYPTO.has(p)?'node:crypto':p==='util'?'node:util':p,prop,namespace:prop.length===0||CRYPTO.has(p)&&['webcrypto','subtle'].includes(prop.join('.'))};
    const path=localPath(options.modulePath,p);if(!path)return null;
    if(prop.length===1)return exportReference(path,prop[0]);
    if(!prop.length)return {localNamespace:path,prop:[]};
    return null;
  };
  // Direct relative ESM value projection: prove a closed module of
  // exported single-return ordinary functions/type-only imports. Only
  // returning one actual parameter is allowed; no execution, defaults,
  // rest, unknown dependencies or arbitrary parameter-use body.
  const identityMemo=new Map();
  function projectProjection(call){
    if(!ts.isCallExpression(call)||call.questionDotToken||call.arguments.some(ts.isSpreadElement))return null;
    let callee=call.expression;
    while(callee&&transparent(callee))callee=callee.expression;
    if(!callee||!ts.isIdentifier(callee))return null;
    const d=declaration(callee);
    if(!d||!ts.isImportSpecifier(d)||d.isTypeOnly||d.parent.parent.isTypeOnly)return null;
    const path=localPath(options.modulePath,literal(d.parent.parent.parent.moduleSpecifier));
    if(!path||path.endsWith('.cjs'))return null;
    if(!identityMemo.has(path)){
      identityMemo.set(path,null);
      const file=moduleFile(path), names=new Map();
      if(!file||file.statements.length>64)return null;
      for(const st of file.statements){
        if(ts.isEmptyStatement(st)||ts.isImportDeclaration(st)&&st.importClause?.isTypeOnly)continue;
        if(!ts.isFunctionDeclaration(st)||!st.name||names.has(st.name.text)||
           !st.modifiers?.some(x=>x.kind===ts.SyntaxKind.ExportKeyword)||
           st.modifiers.some(x=>x.kind!==ts.SyntaxKind.ExportKeyword)||st.asteriskToken||
           st.parameters.length<1||st.parameters.length>8||!st.body||st.body.statements.length!==1)return null;
        const parameters=new Map();
        for(const [i,p] of st.parameters.entries()){
          if(!ts.isIdentifier(p.name)||p.initializer||p.dotDotDotToken||p.name.text==='this'||p.modifiers?.length||parameters.has(p.name.text))return null;
          parameters.set(p.name.text,i);
        }
        const r=st.body.statements[0];let expr=ts.isReturnStatement(r)?r.expression:null;
        while(expr&&transparent(expr))expr=expr.expression;
        if(!expr||!ts.isIdentifier(expr)||!parameters.has(expr.text))return null;
        names.set(st.name.text,{arity:parameters.size,index:parameters.get(expr.text)});
      }
      identityMemo.set(path,names);
    }
    const result=identityMemo.get(path)?.get((d.propertyName??d.name).text);
    if(!result||result.arity!==call.arguments.length)return null;
    // For ignored actuals, prove side-effect-free syntax rather than
    // skipping evaluation of a getter, arbitrary call or host global.
    // A lexical binding's value may be unknown, but reading it cannot
    // change the provider argument selected by this closed function.
    for(const [i,a] of call.arguments.entries())if(i!==result.index){
      let value=a;while(value&&transparent(value))value=value.expression;
      if(!value||!(ts.isIdentifier(value)&&declaration(value)||
         literal(value)!==null||ts.isNumericLiteral(value)||
         [ts.SyntaxKind.TrueKeyword,ts.SyntaxKind.FalseKeyword,ts.SyntaxKind.NullKeyword].includes(value.kind)))return null;
    }
    return result.index;
  }
  // A local, unexported constant table can preserve an exact provider value.
  // It must be a closed data literal (or a fresh zero-argument, one-return
  // helper result), and every reference must select its known own property.
  // Never infer provider ownership from an object's name, shape, annotation,
  // getter, prototype, arbitrary factory, escaped table or reassigned field.
  // Provider tables have their own closed literal grammar. Shorthand
  // property syntax is a lexical value read, not an accessor; resolve its
  // distinct checker value symbol via the same declaration identity.
  function providerEntries(object){
    if(!object||!ts.isObjectLiteralExpression(object)||object.properties.length>64)return null;
    const entries=new Map();
    for(const p of object.properties){
      if(!(ts.isPropertyAssignment(p)||ts.isShorthandPropertyAssignment(p)&&!p.objectAssignmentInitializer)||
         ts.isComputedPropertyName(p.name)||['__proto__','constructor','prototype'].includes(p.name.text)||entries.has(p.name.text))return null;
      entries.set(p.name.text,ts.isPropertyAssignment(p)?p.initializer:p.name);
    }
    return entries;
  }
  function providerKey(n){
    const direct=member(n);if(direct!==null)return direct;
    if(!ts.isElementAccessExpression(n)||ts.isOptionalChain(n))return null;
    let key=n.argumentExpression;while(key&&transparent(key))key=key.expression;
    // Only a fixed lexical constant selector. Don't widen to a getter,
    // dynamic parameter or mutable selector, even if its name is familiar.
    return key&&ts.isIdentifier(key)&&constInitializer(key)?staticString(key):null;
  }
  function namedSnapshot(v,site,depth=0){
    if(!v||depth>8)return false;
    if(transparent(v))return namedSnapshot(v.expression,site,depth+1);
    if(snapshotFunction(v))return true;
    if(!ts.isIdentifier(v))return false;
    const d=declaration(v);
    if(!d||laterDeclaration(d,v,site))return false;
    // Local ESM named imports may have been resolved through the same
    // closed export proof as an explicit provider named import. The
    // actual provider/callable is still checked after resolve().
    if(ts.isImportSpecifier(d)&&!d.isTypeOnly&&!d.parent.parent.isTypeOnly&&
       localPath(options.modulePath,literal(d.parent.parent.parent.moduleSpecifier)))return true;
    if(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&ts.isVariableDeclaration(d.parent.parent)&&
       ts.isVariableDeclarationList(d.parent.parent.parent)&&(d.parent.parent.parent.flags&ts.NodeFlags.Const)&&
       !d.dotDotDotToken&&!d.initializer&&!laterDeclaration(d.parent.parent,v,site)&&
       /\.(?:cjs|cts)$/.test(options.modulePath??'')){
      const load=d.parent.parent.initializer;
      if(load&&ts.isCallExpression(load)&&!load.questionDotToken&&ts.isIdentifier(load.expression)&&
         requireReference(load.expression)&&load.arguments.length===1&&localPath(options.modulePath,literal(load.arguments[0])))return true;
    }
    return namedSnapshot(constInitializer(v),site,depth+1);
  }
  // Reading an initialized lexical function value or constructing a
  // function expression does not execute its body. Such an unselected
  // field may coexist with an exact provider field in a private table.
  // Never infer a provider from these functions or admit a table whose
  // unknown function field is read, invoked or exposed through that table.
  function unusedFunctionValue(v,site,depth=0){
    if(!v||depth>8)return false;
    if(transparent(v))return unusedFunctionValue(v.expression,site,depth+1);
    if(ts.isArrowFunction(v)||ts.isFunctionExpression(v))return true;
    if(!ts.isIdentifier(v))return false;
    const d=declaration(v),k=symbol(v);
    if(!d||!k||exportedSymbols.has(k)||laterDeclaration(d,v,site))return false;
    if(ts.isFunctionDeclaration(d))return k.declarations?.length===1&&!!d.body&&
      !d.modifiers?.length&&executionUnit(d.parent)===executionUnit(site)&&d.getStart(sf)<site.getStart(sf);
    if(!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return false;
    return unusedFunctionValue(constInitializer(v),site,depth+1);
  }
  // Exact named ESM zero-argument record factory. The other source is
  // an admitted, parse-checked, module-local function, not an executed
  // import or externally discovered package. The entire module consists
  // only of that exported function, known named public Node imports and
  // erased type declarations. Return fields may carry a primitive or a
  // recognized immutable lexical named callable; no getters/calls/body
  // effects, namespace methods, arbitrary captures or unbound values.
  const projectFactoryMemo=new Map();
  function projectRecordFactory(call){
    if(!ts.isCallExpression(call)||call.questionDotToken||call.arguments.length||!ts.isIdentifier(call.expression))return null;
    const d=declaration(call.expression);
    if(!d||!ts.isImportSpecifier(d)||d.isTypeOnly||d.parent.parent.isTypeOnly)return null;
    const path=localPath(options.modulePath,literal(d.parent.parent.parent.moduleSpecifier));
    if(!path||!/\.(?:js|mjs|ts|mts)$/.test(path))return null;
    if(!projectFactoryMemo.has(path)){
      projectFactoryMemo.set(path,null);
      const file=moduleFile(path),imports=new Map();let factory=null;
      if(!file||file.statements.length>64)return null;
      for(const st of file.statements){
        if(ts.isEmptyStatement(st)||onlyType(st))continue;
        if(ts.isImportDeclaration(st)){
          const ic=st.importClause,b=ic?.namedBindings;
          if(!CRYPTO.has(literal(st.moduleSpecifier))||!ic||ic.name||!b||!ts.isNamedImports(b)||
             st.attributes||st.assertClause)return null;
          for(const e of b.elements)if(!e.isTypeOnly){
            const member=(e.propertyName??e.name).text;
            if(imports.has(e.name.text)||!Object.hasOwn(NODE,member))return null;
            imports.set(e.name.text,member);
          }
          continue;
        }
        if(factory||!ts.isFunctionDeclaration(st)||!st.name||!st.body||st.asteriskToken||st.parameters.length||
           st.modifiers?.length!==1||st.modifiers[0].kind!==ts.SyntaxKind.ExportKeyword||
           st.body.statements.length!==1||!ts.isReturnStatement(st.body.statements[0]))return null;
        factory=st;
      }
      if(!factory||imports.has(factory.name.text))return null;
      let value=factory.body.statements[0].expression;while(value&&transparent(value))value=value.expression;
      const entries=providerEntries(value);if(!entries)return null;
      const proof=new Map();
      for(const [name,field] of entries){
        let x=field;while(x&&transparent(x))x=x.expression;
        if(inertAtom(x)){proof.set(name,{primitive:x});continue;}
        if(!x||!ts.isIdentifier(x)||!imports.has(x.text))return null;
        proof.set(name,{provider:{p:'node:crypto',prop:[imports.get(x.text)],namespace:false,
          reexport:true,tableSource:true,tableCallable:true}});
      }
      if(!proof.size)return null;
      projectFactoryMemo.set(path,{name:factory.name.text,proof});
    }
    const result=projectFactoryMemo.get(path);
    return result?.name===(d.propertyName??d.name).text?result.proof:null;
  }
  // A closed private object may destructure a mixed pair of known
  // receiver-independent named callable snapshots and primitive options.
  // Prove every binding and every use of the record, rather than accepting
  // a property label or trusting a TS type. No getter, spread, dynamic
  // selector, alias escape, unrelated field evaluation or reassignment.
  const mixedRecordMemo=new Map();
  function patternKey(element){
    if(!ts.isIdentifier(element.name)||element.dotDotDotToken||element.initializer)return null;
    const p=element.propertyName;
    if(!p)return element.name.text;
    if(ts.isIdentifier(p)||ts.isStringLiteral(p))return p.text;
    if(!ts.isComputedPropertyName(p))return null;
    // Do not re-enter staticString/literalBinding with a fresh selector
    // budget while the record proof itself is incomplete. Only a direct
    // literal or a bounded chain of immutable lexical literal aliases
    // is a computed destructuring key in this lane.
    function closedKey(k,depth=0){
      if(!k)return null;
      if(depth>8){selectorLimit=true;return null;}
      const direct=literal(k);if(direct!==null)return direct;
      if(transparent(k))return closedKey(k.expression,depth+1);
      if(ts.isIdentifier(k))return closedKey(constInitializer(k),depth+1);
      return null;
    }
    return closedKey(p.expression);
  }
  function mixedRecordField(element){
    if(!element||!ts.isBindingElement(element)||!ts.isObjectBindingPattern(element.parent))return null;
    const selected=patternKey(element),decl=element.parent.parent;
    if(selected===null||!ts.isVariableDeclaration(decl)||!ts.isVariableDeclarationList(decl.parent)||
       !(decl.parent.flags&ts.NodeFlags.Const))return null;
    const unit=executionUnit(decl);
    if(!(ts.isExternalModule(sf)||moduleAdmission&&/\.(?:cjs|cts)$/.test(options.modulePath??''))||
       loops(decl,unit).size||decl.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
    let object=decl.initializer,site=decl;
    while(object&&transparent(object))object=object.expression;
    if(!object)return null;
    const reads=[decl];
    if(ts.isIdentifier(object)){
      const owner=declaration(object),key=symbol(object);
      if(!owner||!key||!ts.isVariableDeclaration(owner)||!ts.isVariableDeclarationList(owner.parent)||
         !(owner.parent.flags&ts.NodeFlags.Const)||!ts.isIdentifier(owner.name)||symbol(owner.name)!==key||
         executionUnit(owner)!==unit||laterDeclaration(owner,object,decl)||loops(owner,unit).size||
         exportedSymbols.has(key)||owner.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
      site=owner;
      const refs=refNodes.get(key)??[];
      if(refs.length>129)return null;reads.length=0;
      for(const ref of refs){
        if(ref===owner.name)continue;
        let value=ref;while(value.parent&&transparent(value.parent)&&value.parent.expression===value)value=value.parent;
        const use=value.parent;
        if(!ts.isVariableDeclaration(use)||use.initializer!==value||!ts.isVariableDeclarationList(use.parent)||
           !(use.parent.flags&ts.NodeFlags.Const)||!ts.isObjectBindingPattern(use.name)||
           executionUnit(use)!==unit||laterDeclaration(owner,ref,use)||loops(use,unit).size||
           use.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
        reads.push(use);
      }
      object=owner.initializer;while(object&&transparent(object))object=object.expression;
    }
    // A fresh zero-argument local or imported factory record may be
    // destructured immediately or through one immutable private owner.
    // Use the allocation site, not a shared factory-return AST node, as
    // the memo key: another allocation has different lexical references.
    const identity=object;let projected=null;
    if(object&&ts.isCallExpression(object)&&!object.questionDotToken&&!object.arguments.length){
      const local=simpleReturn(object.expression,object.arguments,new Map(),object);
      if(local){object=local.expr;while(object&&transparent(object))object=object.expression;}
      else projected=projectRecordFactory(object);
    }
    if(!projected&&(!object||!ts.isObjectLiteralExpression(object)))return null;
    if(mixedRecordMemo.has(identity))return mixedRecordMemo.get(identity)?.get(selected)??null;
    mixedRecordMemo.set(identity,null);
    const props=projected??providerEntries(object),keys=new Set();
    if(!props||!reads.length)return null;
    for(const read of reads){
      if(read.name.elements.length>64)return null;
      const seen=new Set();
      for(const part of read.name.elements){
        const k=patternKey(part),binding=symbol(part.name);
        if(k===null||!props.has(k)||seen.has(k)||!binding||binding.declarations?.length!==1||
           writes.has(binding)||exportedSymbols.has(binding))return null;
        seen.add(k);keys.add(k);
      }
    }
    const proof=new Map();
    for(const [key,value] of props){
      if(projected){proof.set(key,value);continue;}
      if(tablePrimitive(value,site)){proof.set(key,{primitive:value});continue;}
      if(!keys.has(key)&&unusedFunctionValue(value,site))continue;
      if(!namedSnapshot(value,site))return null;
      const r=resolve(value,0,false,new Map(),site);
      if(!r||r.p!=='node:crypto'||r.namespace||r.receiver||
         r.prop.length!==1||!Object.hasOwn(NODE,r.prop[0]))return null;
      proof.set(key,{provider:{...r,tableSource:true,tableCallable:true}});
    }
    if([...keys].some(key=>!proof.has(key)))return null;
    mixedRecordMemo.set(identity,proof);return proof.get(selected)??null;
  }
  const providerTableMemo=new Map();let hasProviderTable=false;
  function providerTable(n,kind='provider'){
    const key=providerKey(n),target=n.expression;
    if(key===null||['__proto__','constructor','prototype'].includes(key)||!ts.isIdentifier(target))return null;
    const d=declaration(target),k=symbol(target);
    if(!d||!k||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       !(d.parent.flags&ts.NodeFlags.Const)||!(ts.isExternalModule(sf)||moduleAdmission&&/\.(?:cjs|cts)$/.test(options.modulePath??''))||laterDeclaration(d,target)||
       exportedSymbols.has(k)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
    if(providerTableMemo.has(k)){
      const memo=providerTableMemo.get(k);return (kind==='primitive'?memo?.primitives:memo?.providers)?.get(key)??null;
    }
    providerTableMemo.set(k,null);
    let initial=d.initializer;
    while(initial&&transparent(initial))initial=initial.expression;
    if(!initial)return null;
    let bindings=new Map(),site=initial,projected=null;
    if(ts.isCallExpression(initial)&&!initial.questionDotToken&&initial.arguments.length===0){
      const result=simpleReturn(initial.expression,initial.arguments,new Map(),initial);
      if(result){
        initial=result.expr;bindings=result.bindings;
        while(initial&&transparent(initial))initial=initial.expression;
      }else projected=projectRecordFactory(initial);
    }
    if(!projected&&(!initial||!ts.isObjectLiteralExpression(initial)))return null;
    const props=projected??providerEntries(initial),refs=refNodes.get(k)??[];
    if(!props||refs.length>129||!props.has(key))return null;
    // Only primitive/syntactically direct lexical provider fields, with no
    // object allocation effects, no getter and no calls in a field value.
    const results=new Map(),primitives=new Map(),unselectedFunctions=new Set();
    function directRead(v,depth=0){
      if(!v||depth>8)return false;
      if(transparent(v))return directRead(v.expression,depth+1);
      if(ts.isIdentifier(v))return true;
      const m=member(v);
      return m!==null&&!['constructor','prototype','__proto__'].includes(m)&&directRead(v.expression,depth+1);
    }
    for(const [name,value] of props){
      if(['__proto__','constructor','prototype'].includes(name))return null;
      if(projected){if(value.primitive)primitives.set(name,value.primitive);else if(value.provider)results.set(name,value.provider);continue;}
      if(purePrimitive(value,bindings,0,site)){primitives.set(name,value);continue;}
      if(unusedFunctionValue(value,site)){
        unselectedFunctions.add(name);continue;
      }
      if(!directRead(value))return null;
      const r=resolve(value,0,false,bindings,site);
      // Mix closed public provider namespaces with exact *named*
      // receiver-independent Node callable snapshots. A saved WebCrypto
      // method still requires its original receiver and cannot qualify.
      const callable=namedSnapshot(value,site)&&r?.p==='node:crypto'&&!r.namespace&&!r.receiver&&r.prop.length===1&&Object.hasOwn(NODE,r.prop[0]);
      const namespace=r?.p==='node:crypto'&&r.namespace&&!r.receiver&&['','webcrypto','subtle','webcrypto.subtle'].includes(r.prop.join('.'));
      if(!callable&&!namespace)return null;
      results.set(name,{...r,tableSource:true,...(callable?{tableCallable:true}:{}),...(r.lookupNode&&executionUnit(r.lookupNode)===executionUnit(initial)&&site!==initial?{lookupNode:site}:{})});
    }
    // Reject a direct write/assignment-pattern target, including a nested
    // destructuring target, for the table's selected property. Subsequent
    // accesses on the selected *provider* are tracked independently by the
    // existing mutation and escape analysis. Whole-table exposure is unsafe.
    function directWrite(v){
      for(let q=v,p=v.parent;p;q=p,p=p.parent){
        if(transparent(p)&&p.expression===q)continue;
        if(ts.isDeleteExpression(p)&&p.expression===q||
           (ts.isPrefixUnaryExpression(p)||ts.isPostfixUnaryExpression(p))&&
              [ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(p.operator)&&p.operand===q||
           isAssignment(p)&&p.left===q||
           (ts.isForInStatement(p)||ts.isForOfStatement(p))&&p.initializer===q)return true;
        if(ts.isArrayLiteralExpression(p)||ts.isObjectLiteralExpression(p)||
           ts.isPropertyAssignment(p)&&p.initializer===q||ts.isSpreadElement(p)||ts.isSpreadAssignment(p))continue;
        return false;
      }
      return false;
    }
    const unit=executionUnit(d);
    for(const ref of refs){
      if(ref===d.name)continue;
      let v=ref;while(v.parent&&transparent(v.parent)&&v.parent.expression===v)v=v.parent;
      const access=v.parent,selected=access?.expression===v?providerKey(access):null;
      if(selected===null||!props.has(selected)||unselectedFunctions.has(selected)||
         directWrite(access)||laterDeclaration(d,ref)||loops(ref,executionUnit(ref)).size)return null;
      // A selected field is a value, not exposure of the private table;
      // every reference still has exact own-member geometry.
    }
    providerTableMemo.set(k,{providers:results,primitives});if(results.size)hasProviderTable=true;
    return (kind==='primitive'?primitives:results).get(key)??null;
  }
  // A returned provider-valued closure is not a general executor. Admit a
  // direct, immutable, local one-use factory, returning a zero-argument arrow
  // with only closed const captures. A passed/exported/reassigned closure or
  // opaque body may expose or replace that provider and remains unresolved.
  let hasProviderClosure=false,hasAsyncValue=false;
  function providerClosure(n){
    if(!ts.isCallExpression(n)||n.questionDotToken||n.arguments.length||!ts.isIdentifier(n.expression))return null;
    const d=declaration(n.expression),k=symbol(n.expression),unit=executionUnit(n);
    if(!d||!k||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       !(d.parent.flags&ts.NodeFlags.Const)||executionUnit(d)!==unit||laterDeclaration(d,n.expression,n)||
       exportedSymbols.has(k)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)||loops(n,unit).size)return null;
    const refs=refNodes.get(k)??[];
    if(refs.length>129||refs.some(ref=>ref!==d.name&&
       (executionUnit(ref)!==unit||loops(ref,unit).size||
        !ts.isCallExpression(ref.parent)||ref.parent.expression!==ref||ref.parent.questionDotToken||ref.parent.arguments.length)))return null;
    let init=d.initializer;while(init&&transparent(init))init=init.expression;
    if(!init||!ts.isCallExpression(init)||init.questionDotToken||init.arguments.length||!ts.isIdentifier(init.expression))return null;
    const factory=localFunction(init.expression,init),factorySym=symbol(init.expression);
    if(!factory||!factorySym||factory.parameters.length||factory.asteriskToken||
       factory.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword||m.kind===ts.SyntaxKind.ExportKeyword)||exportedSymbols.has(factorySym)||
       valueRefs.get(factorySym)!==2||!ts.isFunctionDeclaration(factory)||!factory.name||symbol(factory.name)!==factorySym)return null;
    if(!ts.isBlock(factory.body)||factory.body.statements.length<1||factory.body.statements.length>9)return null;
    const statements=factory.body.statements, last=statements.at(-1);
    if(!ts.isReturnStatement(last)||!last.expression)return null;
    const captureBindings=new Map();
    for(const statement of statements.slice(0,-1)){
      if(!ts.isVariableStatement(statement)||statement.modifiers?.length||!(statement.declarationList.flags&ts.NodeFlags.Const)||
         statement.declarationList.declarations.length!==1)return null;
      const x=statement.declarationList.declarations[0],id=ts.isIdentifier(x.name)?symbol(x.name):null;
      if(!id||writes.has(id)||!x.initializer||captureBindings.has(id))return null;
      // Only primitive values or an exact direct lexical provider read, no
      // calls, accessors or unresolved values in a capture initializer.
      if(!purePrimitive(x.initializer,captureBindings,0,init)){
        let v=x.initializer;while(v&&transparent(v))v=v.expression;
        if(!v||!ts.isIdentifier(v))return null;
        const b=resolve(v,0,false,captureBindings,init);
        if(!b||b.p!=='node:crypto'||!b.namespace||b.receiver||!['','webcrypto','subtle','webcrypto.subtle'].includes(b.prop.join('.')))return null;
      }
      captureBindings.set(id,{node:x.initializer,bindings:new Map(captureBindings)});
    }
    let fn=last.expression;while(fn&&transparent(fn))fn=fn.expression;
    if(!fn||!ts.isArrowFunction(fn)||fn.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||fn.parameters.length)return null;
    let expr=ts.isBlock(fn.body)?fn.body.statements.length===1&&ts.isReturnStatement(fn.body.statements[0])?fn.body.statements[0].expression:null:fn.body;
    while(expr&&transparent(expr))expr=expr.expression;
    if(!expr||!ts.isIdentifier(expr))return null;
    const result=resolve(expr,0,false,captureBindings,init);
    if(result?.p==='node:crypto'&&result.namespace&&!result.receiver&&['','webcrypto','subtle','webcrypto.subtle'].includes(result.prop.join('.'))){hasProviderClosure=true;return {...result,closureSource:true};}
    return null;
  }
  // A single private forwarding helper can bind the formal parameter of
  // its direct inline callback. Prove the helper's complete call-reference
  // set, unique declaration, exact sole return cb(value), ordinary callback
  // parameter and lexical provider value before using any such binding.
  // Exported/aliased/opaque helpers, multiple call sites and callback writes
  // do not establish this contextual parameter identity.
  const callbackValues=new Map(),knownInlineCalls=new Set();
  function indexInlineCallbacks(){
    for(const call of nodes){
      if(!ts.isCallExpression(call)||call.questionDotToken||call.arguments.length!==1||!ts.isIdentifier(call.expression))continue;
      let cb=call.arguments[0];while(cb&&transparent(cb))cb=cb.expression;
      if(!cb||!(ts.isArrowFunction(cb)||ts.isFunctionExpression(cb))||cb.asteriskToken||
         cb.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||cb.parameters.length!==1)continue;
      const formal=cb.parameters[0],id=ts.isIdentifier(formal.name)?symbol(formal.name):null;
      if(!id||writes.has(id)||formal.dotDotDotToken||formal.initializer)continue;
      const factory=localFunction(call.expression,call),factorySym=symbol(call.expression);
      if(!factory||!factorySym||!ts.isFunctionDeclaration(factory)||!factory.name||symbol(factory.name)!==factorySym||
         valueRefs.get(factorySym)!==2||exportedSymbols.has(factorySym)||
         factory.modifiers?.length||factory.parameters.length!==1||factory.asteriskToken)continue;
      const fp=factory.parameters[0],fpid=ts.isIdentifier(fp.name)?symbol(fp.name):null;
      if(!fpid||writes.has(fpid)||fp.dotDotDotToken||fp.initializer||valueRefs.get(fpid)!==2)continue;
      const ret=simpleReturn(call.expression,call.arguments,new Map(),call);
      let returned=ret?.expr;while(returned&&transparent(returned))returned=returned.expression;
      if(!returned||!ts.isCallExpression(returned)||returned.questionDotToken||returned.arguments.length!==1||
         !ts.isIdentifier(returned.expression)||symbol(returned.expression)!==fpid||ts.isSpreadElement(returned.arguments[0]))continue;
      let arg=returned.arguments[0];while(arg&&transparent(arg))arg=arg.expression;
      if(!arg||!ts.isIdentifier(arg))continue;
      const value=resolve(arg,0,false,ret.bindings,call);
      if(!value||value.p!=='node:crypto'||!value.namespace||value.receiver||!['','webcrypto','subtle','webcrypto.subtle'].includes(value.prop.join('.')))continue;
      callbackValues.set(id,{...value,callbackSource:true,...(value.lookupNode&&executionUnit(value.lookupNode)===factory?{lookupNode:call}:{})});
      knownInlineCalls.add(returned);
    }
  }
  // Awaited provider values additionally depend on Promise's thenable
  // assimilation. An own-prop mutation check alone cannot exclude an
  // inherited then override via Object.prototype, reflective mutation,
  // dynamic prototype selection or host-global replacement. A bounded
  // whole-file hazard check withholds only the optional async-return
  // proof; direct provider bindings and independent operations survive.
  let asyncProtocolMemo=null,asyncProtocolRefusal=false;
  function asyncProtocolHazard(){
    if(asyncProtocolMemo!==null)return asyncProtocolMemo;
    asyncProtocolMemo=false;
    const proto=new Set(['prototype','__proto__','getPrototypeOf','setPrototypeOf']);
    const hostNames=['Object','Reflect','Promise','globalThis','global','window','self'];
    function hostRef(n,name,depth=0){
      if(!n||depth>8)return false;
      if(transparent(n))return hostRef(n.expression,name,depth+1);
      if(!ts.isIdentifier(n))return false;
      if(hostGlobal(n,name))return true;
      // The no-lib JS checker may synthesize an identifier declaration at
      // the use of globalThis in a property assignment. This is not a
      // lexical declaration. Keep genuinely declared local shadows out of
      // the host guard while recognizing those synthesized globals.
      if(n.text===name&&!symbol(n)?.declarations?.some(d=>!ts.isIdentifier(d))&&
         (name!=='globalThis'||!scriptGlobalThis))return true;
      return hostRef(constInitializer(n),name,depth+1);
    }
    function globalRoot(n){
      for(let i=0;n&&i<8;i++){
        while(n&&transparent(n))n=n.expression;
        if(!n)return false;
        if(hostNames.some(name=>hostRef(n,name)))return true;
        if(!(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n)))return false;
        n=n.expression;
      }
      return false;
    }
    function writeContext(v){
      for(let q=v,p=v.parent;p;q=p,p=p.parent){
        if(transparent(p)&&p.expression===q)continue;
        if(ts.isDeleteExpression(p)&&p.expression===q||
           (ts.isPrefixUnaryExpression(p)||ts.isPostfixUnaryExpression(p))&&
             [ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(p.operator)&&p.operand===q||
           isAssignment(p)&&p.left===q||
           (ts.isForInStatement(p)||ts.isForOfStatement(p))&&p.initializer===q)return true;
        if(ts.isArrayLiteralExpression(p)||ts.isObjectLiteralExpression(p)||
           ts.isPropertyAssignment(p)&&p.initializer===q||ts.isSpreadElement(p)||ts.isSpreadAssignment(p))continue;
        return false;
      }
      return false;
    }
    function reflectiveMethod(fn,depth=0){
      if(!fn||depth>8)return null;
      if(transparent(fn))return reflectiveMethod(fn.expression,depth+1);
      if(ts.isIdentifier(fn))return reflectiveMethod(constInitializer(fn),depth+1);
      return ts.isPropertyAccessExpression(fn)||ts.isElementAccessExpression(fn)?rawMember(fn):null;
    }
    function containsThenProperty(v,depth=0){
      if(!v||depth>8)return false;
      if(transparent(v))return containsThenProperty(v.expression,depth+1);
      if(ts.isIdentifier(v))return containsThenProperty(constInitializer(v),depth+1);
      if(!ts.isObjectLiteralExpression(v))return false;
      return v.properties.some(p=>p.name&&(ts.isComputedPropertyName(p.name)?staticString(p.name.expression)==='then':p.name.text==='then'));
    }
    for(const node of nodes){
      if(ts.isPropertyAccessExpression(node)||ts.isElementAccessExpression(node)){
        const key=rawMember(node);
        if(proto.has(key)||key===null&&globalRoot(node.expression)||writeContext(node)&&(key==='then'||globalRoot(node))){
          asyncProtocolMemo=true;break;
        }
      }
      if(ts.isCallExpression(node)){
        const method=reflectiveMethod(node.expression),args=node.arguments;
        if(proto.has(method)||
           method==='get'&&args.length>=2&&proto.has(staticString(args[1]))||
           ['defineProperty','set','deleteProperty'].includes(method)&&args.length>=(method==='deleteProperty'?2:3)&&
             (staticString(args[1])==='then'||proto.has(staticString(args[1])))||
           ['defineProperties','assign'].includes(method)&&args.length>=2&&args.slice(1).some(x=>containsThenProperty(x))){
          asyncProtocolMemo=true;break;
        }
      }
      if(isAssignment(node)&&ts.isIdentifier(node.left)&&hostNames.some(name=>hostRef(node.left,name))){
        asyncProtocolMemo=true;break;
      }
    }
    return asyncProtocolMemo;
  }
  function resolve(n,depth=0,mutation=false,bindings=new Map(),useSite=null){
    if(!n||ts.isOptionalChain(n))return null;
    if(depth>16||--resolutionRemaining<0){resolutionLimit=true;return null;}
    if(transparent(n))return resolve(n.expression,depth+1,mutation,bindings,useSite);
    if(ts.isAwaitExpression(n)){
      let call=n.expression;while(call&&transparent(call))call=call.expression;
      if(!call||!ts.isCallExpression(call)||call.questionDotToken||call.arguments.length)return null;
      const returned=simpleReturn(call.expression,call.arguments,bindings,useSite??call,true);
      if(!returned)return null;
      let expr=returned.expr;while(expr&&transparent(expr))expr=expr.expression;
      if(!expr||!ts.isIdentifier(expr))return null;
      const r=resolve(expr,depth+1,mutation,returned.bindings,useSite??call);
      if(!r||r.p!=='node:crypto'||!r.namespace||r.receiver||!['','webcrypto','subtle','webcrypto.subtle'].includes(r.prop.join('.')))return null;
      if(asyncProtocolHazard()){asyncProtocolRefusal=true;return null;}
      // Await uses the actual value's thenable protocol. Preserve an
      // extra mutation/escape check for its 'then' lookup at this site.
      hasAsyncValue=true;
      return {...r,asyncSource:true,awaited:[...(r.awaited??[]),{p:r.p,prop:[...r.prop,'then'],site:n}]};
    }
    if(ts.isConditionalExpression(n)){
      let a=n.whenTrue,b=n.whenFalse;
      while(a&&transparent(a))a=a.expression;while(b&&transparent(b))b=b.expression;
      // Equal branches can select the same builtin WebCrypto object.
      // Exclude arbitrary getter reads, computed names and optional owners.
      if(ts.isPropertyAccessExpression(a)&&ts.isPropertyAccessExpression(b)&&
         !ts.isOptionalChain(a)&&!ts.isOptionalChain(b)&&a.name.text==='webcrypto'&&b.name.text==='webcrypto'&&
         ts.isIdentifier(a.expression)&&ts.isIdentifier(b.expression)&&symbol(a.expression)&&
         symbol(a.expression)===symbol(b.expression)){
        const proven=resolve(a,depth+1,mutation,bindings,useSite);
        if(proven?.p==='node:crypto'&&!proven.receiver&&proven.prop.join('.')==='webcrypto')return proven;
      }
      // Only identical lexical snapshots on both branches; no unknown
      // alternatives, dynamic property evaluations or receiver synthesis.
      // A repeated static property path rooted in the same lexical binding
      // also agrees. Only literal own provider member paths are considered:
      // dynamic element reads or different roots don't prove agreement.
      function samePath(x,y,remaining=5){
        while(x&&transparent(x))x=x.expression;while(y&&transparent(y))y=y.expression;
        if(!x||!y||remaining<0)return false;
        if(ts.isIdentifier(x)&&ts.isIdentifier(y))return !!symbol(x)&&symbol(x)===symbol(y);
        const xm=providerKey(x),ym=providerKey(y);
        return xm!==null&&xm===ym&&!['__proto__','prototype','constructor'].includes(xm)&&samePath(x.expression,y.expression,remaining-1);
      }
      if(samePath(a,b)){
        const r=resolve(a,depth+1,mutation,bindings,useSite);
        // A namespace/member access occurs after the condition. Preserve
        // the selection/lookup time for an ordered mutation check.
        return r&&r.namespace&&r.lookupNode&&!ts.isIdentifier(a)?{...r,lookupNode:n}:r;
      }
      return null;
    }
    if(ts.isCallExpression(n)&&!n.questionDotToken){
      const selected=projectProjection(n);
      if(selected!==null)return resolve(n.arguments[selected],depth+1,mutation,bindings,useSite);
    }

    if(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n)){
      const selected=tableMember(n,'function',bindings);
      if(selected)return resolve(selected,depth+1,mutation,bindings,useSite);
      const stored=providerTable(n);if(stored)return stored;
    }
    let m=member(n);if(m===null&&ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n))m=staticString(n.argumentExpression,0,bindings);
    if(m!==null){
      const b=resolve(n.expression,depth+1,mutation,bindings,useSite);
      if(b?.localNamespace){const r=b.cjsNamespace?cjsExports(b.localNamespace)?.get(m):exportReference(b.localNamespace,m);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:n}:null;}
      // Keep a receiver's original factory lookup, not its later method
      // access: an opaque namespace escape must not resurrect a factory
      // acquired after escape, nor invalidate an earlier genuine snapshot.
      return b?{...b,prop:[...b.prop,m],...(b.namespace&&!b.receiver?{lookupNode:n}:{})}:null;
    }
    if(ts.isCallExpression(n)&&n.arguments.some(ts.isSpreadElement))return null;
    if(ts.isCallExpression(n)&&!n.questionDotToken&&n.arguments.length===1&&requireReference(n.expression)){
      if(/\.m[jt]s$/i.test(options.modulePath??''))return null;
      const req=staticString(n.arguments[0],0,bindings);
      if(PROVIDERS.has(req))return provider(req);
      const p=/\.(?:cjs|cts)$/.test(options.modulePath??'')?localPath(options.modulePath,req):null;
      return p&&cjsExports(p)?{localNamespace:p,cjsNamespace:true,prop:[]}:null;
    }
    // A receiver's exact constructor is enough for syntax-level finalizer
    // provenance, without making any claim that it ran.
    if(ts.isCallExpression(n)&&!n.questionDotToken){
      const closed=providerClosure(n);if(closed)return closed;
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
      // Hash.copy creates a fresh receiver. Keep ancestor sites so writes or
      // escapes before each copy cannot launder an invalid original receiver.
      if(b?.p==='node:crypto'&&b.receiver&&b.prop.join('.')==='createHash.copy'&&
         exactReceiver(n.expression,b,bindings)&&n.arguments.length<=1)
        return {...b,prop:[b.prop[0]],receiverSite:n,lineage:[...(b.lineage??[]),{site:b.receiverSite,copy:n}]};
      if(b?.p==='jose'&&b.receiver&&b.prop.length===2&&
         joseBuilderForward.has(b.prop[1])&&exactReceiver(n.expression,b,bindings)){
        const method=b.prop[1];
        // Do not propagate methods outside the exact constructor's role.
        if(method==='setUnprotectedHeader'&&b.prop[0]!=='FlattenedSign'||
           !joseBuilderHeaders.has(method)&&method!=='setUnprotectedHeader'&&b.prop[0]!=='SignJWT')return null;
        return {...b,prop:[b.prop[0]]};
      }
      // Only hash/HMAC update returns the same receiver. Cipher.update
      // returns data, not a Cipher; do not infer a chained finalizer.
      if(b?.p==='node:crypto'&&b.receiver&&b.prop.length===2&&b.prop[1]==='update'&&['createHash','createHmac','createSign','createVerify'].includes(b.prop[0])&&exactReceiver(n.expression,b,bindings))return {...b,prop:[b.prop[0]]};
      if(b?.p==='internal/crypto/keys'&&!b.receiver&&b.prop.join('.')==='getCryptoKeyHandle'&&n.arguments.length===1)return {...b,receiver:true,receiverSite:n};
      if(b?.p==='internal/crypto/webcrypto_util'&&!b.receiver&&['importSecretKey','importJwkSecretKey'].includes(b.prop.join('.'))&&n.arguments.length>=1)return {...b,receiver:true,receiverSite:n};
      if(b&&['node:util','util'].includes(b.p)&&b.prop.join('.')==='promisify'&&n.arguments.length===1){
        const target=resolve(n.arguments[0],depth+1,mutation,bindings,useSite);
        if(target?.p==='node:crypto'&&target.prop.length===1&&callbackAPIs.has(target.prop[0])&&!target.adapter)
          return {...target,adapter:{origin:b,target,call:n}};
      }
    }
    if(ts.isNewExpression(n)&&n.arguments?.length>=1&&!n.arguments.some(ts.isSpreadElement)){
      const b=resolve(n.expression,depth+1,mutation,bindings,useSite);
      if(b?.p==='node:crypto'&&!b.receiver&&b.prop.join('.')==='X509Certificate')return {...b,receiver:true,receiverSite:n};
      if(b?.p==='jose'&&!b.receiver&&b.prop.length===1&&joseBuilders.has(b.prop[0])&&n.arguments.length===1)return {...b,receiver:true,receiverSite:n};
    }
    if(!ts.isIdentifier(n))return null;
    const actual=bindings.get(symbol(n));if(actual)return resolve(actual.node,depth+1,mutation,actual.bindings,useSite);
    const contextual=callbackValues.get(symbol(n));if(contextual&&!writes.has(symbol(n)))return contextual;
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
      if(!mutation&&!laterDeclaration(d.parent.parent,n,useSite)){
        const mixed=mixedRecordField(d);if(mixed?.provider){hasProviderTable=true;return mixed.provider;}
      }
      const b=!mutation&&laterDeclaration(d.parent.parent,n,useSite)?null:resolve(d.parent.parent.initializer,depth+1,mutation,bindings,useSite);const member=d.propertyName&&ts.isComputedPropertyName(d.propertyName)?staticString(d.propertyName.expression,0,bindings):(d.propertyName??d.name).text;if(member===null)return null;if(b?.localNamespace){const r=b.cjsNamespace?cjsExports(b.localNamespace)?.get(member):exportReference(b.localNamespace,member);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:d}:null;}return b?{...b,prop:[...b.prop,member],...(b.namespace?{lookupNode:d}:{})}:null;
    }
    return null;
  }
  // A method of a constructed receiver needs evidence of that receiver
  // at the actual invocation, never a detached function reference.
  function exactReceiver(expression,b,bindings=new Map()){
    while(expression&&transparent(expression))expression=expression.expression;
    if(!expression||(!ts.isPropertyAccessExpression(expression)&&!ts.isElementAccessExpression(expression)))return false;
    let selected=member(expression);
    if(selected===null&&ts.isElementAccessExpression(expression)&&!ts.isOptionalChain(expression))
      selected=staticString(expression.argumentExpression,0,bindings);
    // resolve(expression) can produce this constructed receiver/property
    // pair only by appending the exact member to a resolved base. Avoid a
    // second recursive walk of chained receiver expressions.
    return !!b.receiver&&b.prop.length===2&&selected===b.prop.at(-1);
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
  const mockMethods=new Set(['mock','doMock','unstable_mockModule']);
  // No-lib TS can synthesize an undeclared globalThis even for a
  // script-level declaration of that name. Such a script does not prove
  // the unbound host global; keep local mocks from poisoning independent
  // explicit API imports.
  const scriptGlobalThis= !ts.isExternalModule(sf)&&nodes.some(n=>{
    if(!ts.isIdentifier(n)||n.text!=='globalThis')return false;
    const d=symbol(n)?.declarations?.find(x=>x.name===n);
    if(!d)return false;
    let owner=d;while(ts.isBindingElement(owner))owner=owner.parent.parent;
    const scoped=ts.isVariableDeclaration(owner)&&ts.isVariableDeclarationList(owner.parent)&&
      Boolean(owner.parent.flags&(ts.NodeFlags.Let|ts.NodeFlags.Const));
    for(let p=owner.parent;p&&!ts.isSourceFile(p);p=p.parent){
      if(ts.isFunctionLike(p)||ts.isClassLike(p)||ts.isModuleBlock(p))return false;
      if(scoped&&(ts.isBlock(p)||ts.isCaseBlock(p)||ts.isIterationStatement(p,false)))return false;
    }
    return true;
  });
  function hostGlobal(n,name,depth=0){
    if(!n||depth>8)return false;
    if(transparent(n))return hostGlobal(n.expression,name,depth+1);
    if(!ts.isIdentifier(n))return false;
    if(n.text===name&&!symbol(n)?.declarations?.length)return name!=='globalThis'||!scriptGlobalThis;
    return hostGlobal(constInitializer(n),name,depth+1);
  }
  function rawMember(n){
    if(ts.isPropertyAccessExpression(n))return n.name.text;
    if(ts.isElementAccessExpression(n))return staticString(n.argumentExpression);
    return null;
  }
  function hostMock(n){
    if(!n)return false;
    if(ts.isIdentifier(n))return ['jest','vi'].some(name=>hostGlobal(n,name));
    return (ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n))&&hostGlobal(n.expression,'globalThis')&&['jest','vi'].includes(rawMember(n));
  }
  function valueRead(n){
    return !(ts.isPropertyAccessExpression(n.parent)&&n.parent.name===n)&&
      !(ts.isPropertyAssignment(n.parent)&&n.parent.name===n);
  }
  function dynamicGlobal(n){
    const access=ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n);
    if(ts.isIdentifier(n)&&n.text==='eval'&&!symbol(n)?.declarations?.length&&valueRead(n))return true;
    if(access&&hostGlobal(n.expression,'globalThis')&&rawMember(n)==='eval')return true;
    const parent=n.parent;
    if((ts.isIdentifier(n)&&['jest','vi'].includes(n.text)&&!symbol(n)?.declarations?.length&&valueRead(n)||
        access&&hostMock(n))&&
       !((ts.isPropertyAccessExpression(parent)||ts.isElementAccessExpression(parent))&&parent.expression===n))return true;
    if(!access||!hostMock(n.expression))return false;
    const key=rawMember(n);
    if(key===null)return true;
    if(!mockMethods.has(key))return false;
    if(!ts.isCallExpression(parent)||parent.expression!==n)return true;
    const requested=staticString(parent.arguments[0]);
    return requested===null||PROVIDERS.has(requested);
  }
  indexInlineCallbacks();
  for(const n of nodes){
    if(isAssignment(n)){mark(n.left,n);if(ts.isIdentifier(n.left)&&n.left.text==='require'&&!symbol(n.left)?.declarations?.length)dynamic=true;}
    if(ts.isDeleteExpression(n))mark(n.expression,n);
    if((ts.isForInStatement(n)||ts.isForOfStatement(n))&&!ts.isVariableDeclarationList(n.initializer))mark(n.initializer,n);
    if((ts.isPrefixUnaryExpression(n)||ts.isPostfixUnaryExpression(n))&&[ts.SyntaxKind.PlusPlusToken,ts.SyntaxKind.MinusMinusToken].includes(n.operator))mark(n.operand,n);
    if(ts.isWithStatement(n)||dynamicGlobal(n))dynamic=true;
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
    // A captured public callback function is still a mutable object. The
    // direct function invocation remains lexical, but its custom-promisify
    // symbol can be assigned by any holder of that object.
    if(b.p==='node:crypto'&&!b.receiver&&b.prop.length===1&&callbackAPIs.has(b.prop[0]))
      return {kind:'callable',p:b.p,method:b.prop[0]};
    if(b.localNamespace)return {kind:'local',path:b.localNamespace};
    const pp=b.prop.join('.');
    if(b.namespace&&!b.receiver&&(b.prop.length===0||b.p==='node:crypto'&&['webcrypto','subtle','webcrypto.subtle'].includes(pp)))return {kind:'namespace',p:b.p,prefix:pp};
    return null;
  }
  function collectEscape(n,call,depth=0){
    if(!n||depth>8||escapeCap)return;
    const value=escapedObject(n);
    if(value){
      if(escapes.length>=MAX_ESCAPES){escapeCap=true;return;}
      // A proven util.promisify use does not itself mutate its callable.
      // Record the origin for later safety review; if that adapter was
      // rebound/escaped, the call is still an ordinary possible escape.
      let adapterUse=null;
      if(depth===0&&value.kind==='callable'&&ts.isCallExpression(call)&&call.arguments.length===1&&call.arguments[0]===n){
        const result=resolve(call);
        if(result?.adapter?.call===call&&result.prop[0]===value.method)adapterUse=result.adapter.origin;
      }
      escapes.push({...value,call,unit:executionUnit(call),end:call.end,...(adapterUse?{adapterUse,adapterCall:call}:{})});return;
    }
    if(transparent(n)||ts.isSpreadElement(n)||ts.isSpreadAssignment(n))return collectEscape(n.expression,call,depth+1);
    if(ts.isConditionalExpression(n)){
      collectEscape(n.whenTrue,call,depth+1);collectEscape(n.whenFalse,call,depth+1);return;
    }
    if(ts.isBinaryExpression(n)){
      const op=n.operatorToken.kind;
      if(op===ts.SyntaxKind.CommaToken)return collectEscape(n.right,call,depth+1);
      if([ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken,ts.SyntaxKind.QuestionQuestionToken].includes(op)){
        collectEscape(n.left,call,depth+1);collectEscape(n.right,call,depth+1);return;
      }
    }
    if(ts.isAwaitExpression(n))return collectEscape(n.expression,call,depth+1);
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
    // The only callback invocation in a proven single-use helper activates
    // the exact inline function already analyzed with its contextual formal.
    if(knownInlineCalls.has(n))return true;
    if(projectProjection(n)!==null){
      const b=resolve(n);return !!b?.p&&!b.receiver;
    }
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
  for(const n of nodes){
    if((ts.isCallExpression(n)||ts.isNewExpression(n))&&!pureForward(n))for(const a of n.arguments??[])collectEscape(a,n);
    if((ts.isThrowStatement(n)||ts.isYieldExpression(n)||ts.isAwaitExpression(n))&&n.expression)collectEscape(n.expression,n);
    if(ts.isTaggedTemplateExpression(n)&&ts.isTemplateExpression(n.template))for(const span of n.template.templateSpans)collectEscape(span.expression,n);
    if(ts.isPropertyAccessExpression(n)||ts.isElementAccessExpression(n)){
      // Optional access to a known member is not a dynamic property
      // read. The operation there is still admitted only by its own exact
      // optional-call rule (e.g. timingSafeEqual).
      const key=rawMember(n);
      // An opaque member or prototype path can expose mutable receiver
      // internals. Preserve earlier snapshots but not a later lookup.
      if(key===null||['__proto__','prototype','constructor'].includes(key))collectEscape(n.expression,n);
    }
    if(ts.isReturnStatement(n)&&n.expression||ts.isArrowFunction(n)&&!ts.isBlock(n.body)){
      // Returning a mutable API object is not by itself an opaque escape.
      // Retain the evidence for a callback which is exposed to an unknown
      // consumer, and keep a proven local read() forwarding path intact.
      const at=escapes.length,expr=ts.isReturnStatement(n)?n.expression:n.body;
      collectEscape(expr,n);
      for(let i=at;i<escapes.length;i++)escapes[i].callbackReturn=true;
    }
    if(ts.isExportAssignment(n))collectEscape(n.expression,n);
    if(ts.isVariableDeclaration(n)&&n.initializer&&ts.isIdentifier(n.name)&&
       (exportedSymbols.has(symbol(n.name))||ts.isVariableDeclarationList(n.parent)&&
        n.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)))collectEscape(n.initializer,n);
    if((ts.isImportSpecifier(n)||ts.isNamespaceImport(n)||ts.isImportClause(n))&&n.name&&exportedSymbols.has(symbol(n.name)))collectEscape(n.name,n);
    if(isAssignment(n)&&(ts.isPropertyAccessExpression(n.left)||ts.isElementAccessExpression(n.left)))collectEscape(n.right,n);
  }
  // A known local invocation or possible callback activation can make
  // a captured receiver escape before a later lookup. Async body ordering
  // is unknown after the first await; conservatively record potential
  // escape at invocation. Generator creation alone is inert: admitted
  // const aliases record the later use (e.g. next, iteration or escape).
  // Never execute callbacks, infer dynamic dispatch or unbound execution.
  if(escapes.some(e=>ts.isFunctionLike(e.unit))&&!escapeCap){
    const callSites=new Map();let edges=0,callbackFuel=Math.min(250000,Math.max(8192,nodes.length*16));
    function localCallee(expr,depth=0){
      if(depth>8||--callbackFuel<0){escapeCap=true;return null;}
      while(expr&&transparent(expr))expr=expr.expression;
      if(!expr)return null;
      if(ts.isCallExpression(expr)&&!expr.questionDotToken){
        const returned=simpleReturn(expr.expression,expr.arguments,new Map(),expr);
        return returned?localCallee(returned.expr,depth+1):null;
      }
      if(ts.isFunctionExpression(expr)||ts.isArrowFunction(expr))return expr.body?expr:null;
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
      if(d&&ts.isCallExpression(d))return localCallee(d,depth+1);
      return d&&(ts.isFunctionDeclaration(d)||ts.isFunctionExpression(d)||ts.isArrowFunction(d))&&d.body?d:null;
    }
    function addSite(target,event,kind='invoke'){
      if(!target||!event||escapeCap)return;
      let set=callSites.get(target);if(!set){set=new Map();callSites.set(target,set);}
      const prior=set.get(event);
      if(prior){if(kind==='opaque'||kind==='return'&&prior==='invoke')set.set(event,kind);return;}
      if(++edges>2048){escapeCap=true;return;}
      set.set(event,kind);
    }
    function wrappedValue(n){
      while(n.parent&&transparent(n.parent)&&n.parent.expression===n)n=n.parent;
      return n;
    }
    function generatorUses(target,value,seen=new Set(),depth=0){
      if(escapeCap)return;
      if(depth>8||--callbackFuel<0){escapeCap=true;return;}
      const use=wrappedValue(value),parent=use.parent;
      if(!parent)return;
      if(ts.isExpressionStatement(parent))return; // unused generator, body not started
      if(ts.isVariableDeclaration(parent)&&parent.initializer===use&&ts.isIdentifier(parent.name)&&
         ts.isVariableDeclarationList(parent.parent)&&(parent.parent.flags&ts.NodeFlags.Const)){
        const k=symbol(parent.name);
        if(!k||seen.has(k)||writes.has(k)||exportedSymbols.has(k)||parent.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)){
          addSite(target,use);return;
        }
        const next=new Set(seen);next.add(k);
        for(const ref of refNodes.get(k)??[])if(ref!==parent.name)generatorUses(target,ref,next,depth+1);
        return;
      }
      if((ts.isPropertyAccessExpression(parent)||ts.isElementAccessExpression(parent))&&parent.expression===use){
        // Exact .next/.return/.throw or opaque property exposure can
        // activate the iterator. A later syntactic call remains later.
        const outer=wrappedValue(parent).parent;
        addSite(target,outer&&ts.isCallExpression(outer)&&outer.expression===wrappedValue(parent)?outer:parent);
        return;
      }
      // for-of activates its iterator before the body executes. A general
      // unknown consumer, mutable assignment or returned alias may consume
      // the generator at that bounded expression or statement.
      if(ts.isForOfStatement(parent)&&parent.expression===use){addSite(target,use);return;}
      addSite(target,parent);
    }
    function callbackUses(expr,event,depth=0,kind='opaque'){
      if(!expr||escapeCap)return;
      if(depth>8||--callbackFuel<0){escapeCap=true;return;}
      const target=localCallee(expr);if(target){addSite(target,event,kind);return;}
      // The table proof has already distinguished a returned data field
      // from a returned callback. Walking into the factory expression here
      // would invent an opaque callback activation for an exact provider
      // receiver or its recognized method. Actual namespace escape is
      // still collected separately (arguments, writes and exports).
      const value=hasProviderTable||hasProviderClosure||hasAsyncValue?resolve(expr):null;
      if(value?.tableCallable&&value.p==='node:crypto'&&!value.receiver&&value.prop.length===1&&Object.hasOwn(NODE,value.prop[0]))return;
      if((value?.tableSource||value?.closureSource||value?.asyncSource)&&value.p==='node:crypto'&&value.namespace&&!value.receiver){
        const path=value.prop.join('.');
        if(['','webcrypto','subtle','webcrypto.subtle'].includes(path)||
           ['subtle','webcrypto.subtle'].includes(value.prop.slice(0,-1).join('.'))&&Object.hasOwn(WEB,value.prop.at(-1)))return;
      }
      if(transparent(expr)||ts.isSpreadElement(expr)||ts.isSpreadAssignment(expr))return callbackUses(expr.expression,event,depth+1,kind);
      if(ts.isConditionalExpression(expr)){
        callbackUses(expr.whenTrue,event,depth+1,kind);callbackUses(expr.whenFalse,event,depth+1,kind);return;
      }
      if(ts.isBinaryExpression(expr)&&[ts.SyntaxKind.AmpersandAmpersandToken,ts.SyntaxKind.BarBarToken,ts.SyntaxKind.QuestionQuestionToken].includes(expr.operatorToken.kind)){
        callbackUses(expr.left,event,depth+1,kind);callbackUses(expr.right,event,depth+1,kind);return;
      }
      if(ts.isIdentifier(expr)){const init=constInitializer(expr);if(init)callbackUses(init,event,depth+1,kind);return;}
      if(ts.isCallExpression(expr)&&!expr.questionDotToken){
        // Here the call's result itself is reaching a possible opaque
        // consumer. A returned API object may be changed there even when
        // the direct local invocation was known.
        const invoked=localCallee(expr.expression);
        if(invoked)addSite(invoked,event,kind);
        const returned=simpleReturn(expr.expression,expr.arguments,new Map(),expr);
        if(returned)callbackUses(returned.expr,event,depth+1,kind);
        return;
      }
      if(ts.isPropertyAccessExpression(expr)||ts.isElementAccessExpression(expr))return callbackUses(expr.expression,event,depth+1,kind);
      if(ts.isArrayLiteralExpression(expr))for(const x of expr.elements)callbackUses(x,event,depth+1,kind);
      if(ts.isObjectLiteralExpression(expr))for(const x of expr.properties){
        if(ts.isPropertyAssignment(x))callbackUses(x.initializer,event,depth+1,kind);
        if(ts.isShorthandPropertyAssignment(x))callbackUses(x.name,event,depth+1,kind);
        if(ts.isSpreadAssignment(x))callbackUses(x.expression,event,depth+1,kind);
      }
    }
    for(const n of nodes){
      if(escapeCap)break;
      if((ts.isCallExpression(n)||ts.isNewExpression(n))&&!n.questionDotToken){
        const target=localCallee(n.expression);
        if(target){if(target.asteriskToken)generatorUses(target,n);else addSite(target,n);}
        else if(!hasProviderClosure||!providerClosure(n))callbackUses(n.expression,n);
        // Unknown callbacks, Promise.then and constructors are possible
        // activations; do not assume a callback is never invoked.
        for(const arg of n.arguments??[])callbackUses(arg,n);
      }
      if(ts.isTaggedTemplateExpression(n)&&ts.isTemplateExpression(n.template))for(const span of n.template.templateSpans)callbackUses(span.expression,n);
      if(ts.isExportAssignment(n))callbackUses(n.expression,n);
      if(ts.isReturnStatement(n)&&n.expression)callbackUses(n.expression,n,0,'return');
      if(ts.isArrowFunction(n)&&!ts.isBlock(n.body))callbackUses(n.body,n,0,'return');
      if(ts.isVariableDeclaration(n)&&ts.isIdentifier(n.name)&&n.initializer&&
         (exportedSymbols.has(symbol(n.name))||ts.isVariableDeclarationList(n.parent)&&n.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)))
        callbackUses(n.initializer,n);
      if(ts.isFunctionDeclaration(n)&&n.name&&(exportedSymbols.has(symbol(n.name))||n.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)))addSite(n,n,'opaque');
      if(isAssignment(n)&&(ts.isPropertyAccessExpression(n.left)||ts.isElementAccessExpression(n.left)))callbackUses(n.right,n);
    }
    for(const first of [...escapes]){
      if(escapeCap)break;
      const seen=new Set(),pending=[{event:first,depth:0}];
      while(pending.length&&!escapeCap){
        const {event,depth}=pending.pop();
        for(const [call,kind] of callSites.get(event.unit)??[]){
          if(event.callbackReturn&&kind==='invoke'||seen.has(call))continue;seen.add(call);
          if(depth>=8||escapes.length>=MAX_ESCAPES){escapeCap=true;break;}
          const exportedFunction=kind==='opaque'&&ts.isFunctionDeclaration(call);
          const derived={...event,call,unit:executionUnit(exportedFunction?call.parent:call),
            end:exportedFunction?0:call.end,callbackReturn:kind==='return'};
          escapes.push(derived);pending.push({event:derived,depth:depth+1});
        }
      }
    }
  }
  function canonicalNamespace(p,path){
    // Node's public crypto.subtle is an alias of crypto.webcrypto.subtle.
    // Treat mutations/escapes on either admitted spelling as the same
    // object path, without making unrelated methods interchangeable.
    return p==='node:crypto'&&(path==='subtle'||path.startsWith('subtle.'))?'webcrypto.'+path:path;
  }
  function prefixAffected(p,prefix,prop){
    const a=canonicalNamespace(p,prefix),b=canonicalNamespace(p,prop);
    return !a||a===b||b.startsWith(a+'.');
  }
  function isWithin(ancestor,n){for(let p=n;p;p=p.parent)if(p===ancestor)return true;return false;}
  function invalidEscape(b,n){
    for(const e of escapes){
      // A nested argument escape can precede a wrapper's returned
      // namespace lookup or a receiver's invocation even though its
      // source interval starts inside the enclosing call. Do not count
      // the call's own event as an earlier escape.
      if(e.callbackReturn)continue;
      const unit=executionUnit(n),same=unit===e.unit;
      // An event in a lexically enclosing execution unit may precede this
      // nested invocation. Uninvoked/unknown sibling bodies are not
      // treated as executed; their known activation is propagated above.
      if(!same&&!isWithin(e.unit,n)||same&&(e.call===n||!sharedLoop(e.call,n,e.unit)&&(e.end>n.getEnd()||mutuallyExclusive(e.call,n,e.unit))))continue;
      if(e.kind==='receiver'&&b.receiverSite===e.site)return true;
      // A snapshot of an imported function taken before the escape retains
      // its source-local binding even if a subsequent property lookup may
      // have changed. A lookup inside another execution unit is not ordered.
      if(!b.lookupNode)continue;
      const lookupUnit=executionUnit(b.lookupNode);
      if(lookupUnit===e.unit&&!sharedLoop(e.call,b.lookupNode,e.unit)&&b.lookupNode.getEnd()<e.end)continue;
      if(lookupUnit!==e.unit&&!isWithin(e.unit,b.lookupNode))continue;
      if(e.kind==='local'&&b.localNamespaceOrigin===e.path)return true;
      const prop=b.prop.join('.');
      if(e.kind==='namespace'&&(b.namespace||b.cjsAuthority)&&b.p===e.p&&prefixAffected(b.p,e.prefix,prop))return true;
    }
    return false;
  }
  function potentialPriorEvent(e,n){
    if(e.callbackReturn)return false;
    const unit=executionUnit(n),same=unit===e.unit;
    if(!same)return isWithin(e.unit,n);
    return e.call!==n&&(sharedLoop(e.call,n,e.unit)||e.end<=n.getEnd()&&!mutuallyExclusive(e.call,n,e.unit));
  }
  function invalidAdaptedTarget(adapter){
    const {target,call}=adapter,method=target.prop[0];
    const callable=e=>e.kind==='callable'&&e.p===target.p&&e.method===method;
    // Unlike a namespace member replacement, passing the function object
    // itself (or a namespace containing it) may attach a custom adapter to
    // the earlier captured function. No ordinary direct-call claim is lost.
    if(mutations.some(e=>callable(e)&&potentialPriorEvent(e,call)))return true;
    for(const e of escapes){
      if(!potentialPriorEvent(e,call)||!(callable(e)||e.kind==='namespace'&&e.p===target.p&&prefixAffected(target.p,e.prefix,method)))continue;
      if(e.adapterUse&&!dirty.has(e.adapterUse.p)&&!invalidMutation(e.adapterUse,e.adapterCall)&&!invalidEscape(e.adapterUse,e.adapterCall))continue;
      return true;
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
        e.kind==='namespace'&&(b.namespace||b.cjsAuthority)&&b.p===e.p&&prefixAffected(b.p,e.prefix,prop);
      if(!affected)continue;
      const lookup=b.lookupNode;
      if(b.cjsAuthority&&e.kind==='namespace'&&e.p===b.p&&potentialPriorEvent(e,n))return true;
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
  // Optional WebCrypto access is a source-only potential call on an
  // already known receiver, not evidence that the call executes. No optional
  // result is fed back into generic resolve (including detached/stored methods).
  function optionalWebBinding(call,access){
    if(!ts.isCallExpression(call)||(!ts.isOptionalChain(access)&&!call.questionDotToken))return null;
    while(access&&transparent(access))access=access.expression;
    if(!access||!(ts.isPropertyAccessExpression(access)||ts.isElementAccessExpression(access)))return null;
    const last=ts.isPropertyAccessExpression(access)?access.name.text:literal(access.argumentExpression);
    if(!last||!Object.hasOwn(WEB,last))return null;
    const path=[last];let base=access.expression;
    for(let i=0;base&&i<4;i++){
      while(base&&transparent(base))base=base.expression;
      if(!base)return null;
      const b=resolve(base);
      if(b){
        // A local CommonJS namespace can be replaced before an optional
        // lookup. Require a direct import for an unselected namespace.
        if(!b.prop.length){
          const local=ts.isIdentifier(base)&&declaration(base);
          if(!local||!(ts.isImportClause(local)||ts.isNamespaceImport(local)))return null;
        }
        const parts=[...b.prop,...path];
        return b.p==='node:crypto'&&b.namespace&&!b.receiver&&['subtle','webcrypto.subtle'].includes(parts.slice(0,-1).join('.'))?
          {...b,prop:parts,lookupNode:access}:null;
      }
      const prop=ts.isPropertyAccessExpression(base)?base.name.text:ts.isElementAccessExpression(base)?literal(base.argumentExpression):null;
      if(!prop||!['webcrypto','subtle'].includes(prop))return null;
      path.unshift(prop);base=base.expression;
    }
    return null;
  }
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
  // Resolve a CryptoKey through an exact awaited key-producing call (or
  // immutable same-unit aliases of that result). The operation dictionary is
  // never a digest selector for sign/verify; the requested key algorithm and
  // usage must both be established at the actual key factory. No promise,
  // external key, unawaited result, dynamic usage or detached subtle method.
  function hmacKeyFamily(value,site,operation,depth=0){
    if(!value||depth>8)return null;
    while(value&&transparent(value))value=value.expression;
    if(ts.isIdentifier(value)){
      const d=declaration(value);
      if(!d||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
         !(d.parent.flags&ts.NodeFlags.Const)||executionUnit(d)!==executionUnit(site)||
         laterDeclaration(d,value,site)||exportedSymbols.has(symbol(value))||
         d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword))return null;
      return hmacKeyFamily(d.initializer,site,operation,depth+1);
    }
    if(!ts.isAwaitExpression(value)||executionUnit(value)!==executionUnit(site))return null;
    let invoke=value.expression;while(invoke&&transparent(invoke))invoke=invoke.expression;
    if(!invoke||!ts.isCallExpression(invoke)||invoke.questionDotToken||invoke.arguments.some(ts.isSpreadElement))return null;
    const b=resolve(invoke.expression),method=b?.prop.at(-1),path=b?.prop.slice(0,-1).join('.');
    if(!b||b.p!=='node:crypto'||!['subtle','webcrypto.subtle'].includes(path)||
       !['importKey','generateKey'].includes(method)||!exactWebReceiver(invoke.expression,path,method)||
       dirty.has(b.p)||invalidMutation(b,invoke)||invalidEscape(b,invoke))return null;
    const imported=method==='importKey';
    if(invoke.arguments.length!==(imported?5:3)||
       imported&&!['raw','jwk'].includes(staticString(invoke.arguments[0])))return null;
    let usage=invoke.arguments[imported?4:2];
    while(usage&&transparent(usage))usage=usage.expression;
    if(!usage||!ts.isArrayLiteralExpression(usage))return null;
    const names=usage.elements.map(literal);
    if(!names.includes(operation)||names.some(x=>!['sign','verify'].includes(x))||new Set(names).size!==names.length)return null;
    const family=algorithmAt(invoke.arguments[imported?2:0],method);
    return ['HMAC-SHA1','HMAC-SHA256','HMAC-SHA384','HMAC-SHA512'].includes(family)?family:null;
  }
  // A directly invoked local immutable closure returned by a simple helper
  // can retain the captured primitive selector. Only a lexical direct call
  // is considered: no alias/export/opaque callback activation inference.
  function closureReturn(n){
    if(!ts.isIdentifier(n.expression))return null;
    const d=declaration(n.expression),k=symbol(n.expression),unit=executionUnit(n);
    if(!d||!ts.isVariableDeclaration(d)||!ts.isVariableDeclarationList(d.parent)||
       !(d.parent.flags&ts.NodeFlags.Const)||executionUnit(d)!==unit||laterDeclaration(d,n.expression,n)||
       exportedSymbols.has(k)||d.parent.parent.modifiers?.some(m=>m.kind===ts.SyntaxKind.ExportKeyword)||
       loops(n,unit).size)return null;
    const refs=refNodes.get(k)??[];if(refs.length>129)return null;
    for(const ref of refs){
      if(ref===d.name||ref===n.expression)continue;
      if(executionUnit(ref)!==unit||loops(ref,unit).size)return null;
      if(ref.getStart(sf)<n.getStart(sf)&&(!ts.isCallExpression(ref.parent)||ref.parent.expression!==ref||ref.parent.questionDotToken))return null;
    }
    let init=d.initializer;while(init&&transparent(init))init=init.expression;
    if(!init||!ts.isCallExpression(init)||init.questionDotToken)return null;
    const outer=simpleReturn(init.expression,init.arguments,new Map(),init);
    let fn=outer?.expr;while(fn&&transparent(fn))fn=fn.expression;
    if(!fn||!ts.isArrowFunction(fn)||fn.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||fn.parameters.length!==n.arguments.length)return null;
    const next=new Map(outer.bindings);
    for(const [i,p] of fn.parameters.entries()){
      if(!ts.isIdentifier(p.name)||p.dotDotDotToken||p.initializer)return null;
      const id=symbol(p.name);if(!id||writes.has(id)||next.has(id))return null;
      next.set(id,{node:n.arguments[i],bindings:new Map()});
    }
    const expr=!ts.isBlock(fn.body)?fn.body:fn.body.statements.length===1&&ts.isReturnStatement(fn.body.statements[0])?fn.body.statements[0].expression:null;
    return expr?{expr,bindings:next}:null;
  }
  // A direct wrapper call can preserve the distinct operation in its exact
  // single return expression. Configuration remains configuration, update
  // remains update, and only a known fresh digest finalizer has terminal role.
  // A detached/shared receiver or unresolved selector is not promoted.
  function forwardedOperation(n){
    if(!ts.isCallExpression(n)||n.questionDotToken||n.arguments.some(ts.isSpreadElement))return null;
    const r=simpleReturn(n.expression,n.arguments,new Map(),n)??closureReturn(n);
    if(!r)return null;
    let terminal=r.expr;while(terminal&&transparent(terminal))terminal=terminal.expression;
    if(!terminal||!ts.isCallExpression(terminal)||terminal.questionDotToken||terminal.arguments.some(ts.isSpreadElement))return null;
    let b=resolve(terminal.expression,0,false,r.bindings,n);
    if(!b||b.p!=='node:crypto'||b.adapter||b.lineage)return null;
    if(!b.receiver){
      const method=b.prop.join('.');
      // A wrapper returning an unkeyed hash object is not another
      // digest operation. The constructor and actual finalizer own their sites.
      if(!['createHmac','hash'].includes(method)||
         terminal.arguments.length<2||!digestAt(terminal.arguments[0],r.bindings))return null;
    }else{
      const method=b.prop.at(-1);
      if(!b.algorithm||!b.receiverSite||!isWithin(terminal,b.receiverSite)||
         !['createHash.digest','createHmac.digest','createHash.update','createHmac.update'].includes(b.prop.join('.'))||
         method==='digest'&&terminal.arguments.length>1||method==='update'&&!(terminal.arguments.length>=1&&terminal.arguments.length<=2)||
         !exactReceiver(terminal.expression,b,r.bindings))return null;
    }
    // A lookup evaluated in the wrapper is at the invocation, not the
    // declaration. Preserve earlier immutable snapshots outside it.
    if(b.lookupNode&&executionUnit(b.lookupNode)===executionUnit(terminal))b={...b,lookupNode:n};
    return {binding:b,expression:terminal.expression,args:terminal.arguments,bindings:r.bindings};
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
    const optionalWeb=optionalWebBinding(n,expression);
    const direct=resolve(expression)??optionalComparison(n,expression)??optionalWeb;
    const forwarded=direct?null:forwardedOperation(n);
    const b=direct??forwarded?.binding;if(!b||dirty.has(b.p)||invalidMutation(b,n)||
      b.adapter&&(dirty.has(b.adapter.origin.p)||invalidMutation(b.adapter.origin,b.adapter.call))||
      b.lineage?.some(({site,copy})=>invalidMutation({...b,receiverSite:site},copy)))continue;
    if(b.awaited?.some(({p,prop,site})=>invalidMutation({...b,p,prop,lookupNode:site},site)||invalidEscape({...b,p,prop,lookupNode:site},site))||
       invalidEscape(b,n)||b.adapter&&(invalidEscape(b.adapter.origin,b.adapter.call)||invalidAdaptedTarget(b.adapter))||b.lineage?.some(({site,copy})=>invalidEscape({...b,receiverSite:site},copy))){reasons.add('provider-escape');continue;}
    const path=b.prop.join('.'), method=b.prop.at(-1);let spec=null, owner=b.p;
    // Conditional calls are source-only. Never forward an optional result.
    if(n.questionDotToken&&!optionalWeb&&(!ts.isIdentifier(expression)||b.p!=='node:crypto'||
       path!=='randomUUID'||b.receiver||n.arguments.length!==0))continue;
    if(instanceCheck){
      if(b.p==='node:crypto'&&path==='KeyObject')spec=api('Key API','configuration','key-type-check','configuration');
    }else if(constructing){
      if(b.p==='node:crypto'&&!b.receiver&&path==='X509Certificate'&&n.arguments?.length>=1)spec=api('X.509','certificate','certificate-loading');
      if(b.p==='jose'&&!b.receiver&&joseBuilders.has(path)&&n.arguments?.length===1)spec=api('Signature API','configuration','signature-configuration','configuration');
      if(b.p==='internal/crypto/keys'&&!b.receiver&&path==='InternalCryptoKey'&&n.arguments?.length===4)spec=api('Key API','configuration','key-preparation','configuration');
    }else if(b.p==='node:crypto'&&!b.receiver&&b.prop.length===1){
      spec=Object.hasOwn(NODE,method)?NODE[method]:null;if(spec&&['createHash','hash','createHmac'].includes(method)){
        const alg=digestAt((forwarded?.args??n.arguments)[0],forwarded?.bindings);
        if(alg&&[...HASH.values()].includes(alg))spec={...spec,family:method==='createHmac'?'HMAC-'+alg.replace('SHA-','SHA'):alg};
      }
      // RSA byte operations do not establish signing, verification, padding
      // selection or successful encryption/decryption.
      if(spec&&rsaByteMethods.has(method)&&n.arguments.length<2)spec=null;
      if(spec&&method==='createECDH'&&n.arguments.length!==1)spec=null;
      if(spec&&method==='diffieHellman'&&!(n.arguments.length===1||n.arguments.length===2))spec=null;
      if(spec&&method==='encapsulate'&&!(n.arguments.length===1||n.arguments.length===2))spec=null;
      if(spec&&method==='decapsulate'&&!(n.arguments.length===2||n.arguments.length===3))spec=null;
      if(spec&&['generateKeyPair','generateKeyPairSync','generateKey','generateKeySync'].includes(method)){
        const pair=method==='generateKeyPair'||method==='generateKeyPairSync';
        const selector=staticString(n.arguments[0]);
        const min=pair?(method==='generateKeyPairSync'?1:2):(method==='generateKeySync'?2:3);
        // The documented asynchronous key-pair API permits omitted options
        // for fixed-parameter Ed/X types. Only a proven, unmodified util
        // promisify adapter removes the callback argument requirement.
        const adaptedFixedPair=method==='generateKeyPair'&&!!b.adapter&&n.arguments.length===1&&
          ['ed25519','ed448','x25519','x448'].includes(selector);
        if(n.arguments.length>=min||adaptedFixedPair){
          const selected=(pair?nodePairFamilies:nodeSecretFamilies).get(selector);
          if(selected)spec={...spec,family:selected};
        }
      }
      if(spec&&['createCipheriv','createDecipheriv'].includes(method)){
        if(n.arguments.length<3)spec=null;
        else{const family=cipherFamily(staticString(n.arguments[0]));if(family)spec={...spec,family};}
      }
    }else if(b.p==='node:crypto'&&b.receiver&&b.prop.length===2){
      if(!exactReceiver(forwarded?.expression??expression,b)){continue;}
      const create=b.prop[0];
      if(['createHash','createHmac'].includes(create)&&['digest','update'].includes(method))
        spec=api(create==='createHmac'?(b.algorithm?'HMAC-'+b.algorithm.replace('SHA-','SHA'):'HMAC'):(b.algorithm??'Digest API'),create==='createHmac'?'mac':'digest',method==='update'?'update':create==='createHmac'?'mac':'digest');
      if(create==='createECDH'&&method==='generateKeys'&&n.arguments.length<=2)spec=keygen('ECDH');
      if(create==='createECDH'&&method==='computeSecret'&&n.arguments.length>=1&&n.arguments.length<=3)spec=api('ECDH','kdf','key-derivation');
      if(create==='createSign'&&method==='sign')spec=api('Signature API','signing','signing');
      if(create==='createVerify'&&method==='verify')spec=api('Signature API','verification','verification');
      if(['createCipheriv','createDecipheriv'].includes(create)&&['update','final'].includes(method)&&(method!=='update'||n.arguments.length>=1))
        spec=api(b.algorithm??'Cipher API',create==='createCipheriv'?'encryption':'decryption',method==='update'?'update':'finalization');
      if(['AES-GCM','ChaCha20-Poly1305'].includes(b.algorithm)){
        // These are AAD/tag configuration APIs, not payload encryption or
        // verification results. Preserve direction, not success.
        if(['createCipheriv','createDecipheriv'].includes(create)&&method==='setAAD'&&n.arguments.length>=1&&n.arguments.length<=2)
          spec=api(b.algorithm,create==='createCipheriv'?'encryption':'decryption','configuration','configuration');
        if(create==='createDecipheriv'&&method==='setAuthTag'&&n.arguments.length===1)spec=api(b.algorithm,'decryption','configuration','configuration');
        if(create==='createCipheriv'&&method==='getAuthTag'&&n.arguments.length===0)spec=api(b.algorithm,'encryption','configuration','configuration');
      }
      if(create==='X509Certificate'&&method==='verify'&&n.arguments.length>=1)spec=api('X.509','certificate-validation','verification');
      if(keyFactories.has(create)&&method==='export')spec=keyexport('Key API');
    }else if(b.p==='jose'&&b.receiver&&b.prop.length===2){
      if(!exactReceiver(expression,b))continue;
      if(method==='sign'&&n.arguments.length>=1&&n.arguments.length<=2)spec=api('Signature API','signing','signing');
      if(method==='setProtectedHeader'&&n.arguments.length===1){
        const selected=JOSE_ALGS.get(staticString(closedProperty(n.arguments[0],'alg')));
        spec=api(selected??'Signature API','configuration','signature-configuration','configuration');
      }
    }else if(b.p==='node:crypto'&&['webcrypto.subtle','subtle'].includes(b.prop.slice(0,-1).join('.'))){
      owner='webcrypto';spec=Object.hasOwn(WEB,method)?WEB[method]:null;if(spec){
        if(!optionalWeb&&!exactWebReceiver(expression,b.prop.slice(0,-1).join('.'),method)){
          reasons.add('unbound-webcrypto-method');continue;
        }
        const idx=method==='importKey'?2:method==='unwrapKey'||method==='wrapKey'?3:0;
        const alg=algorithmAt(n.arguments[idx],method);
        if(validWebFamily(method,alg)){
          spec={...spec,family:alg};
          if(alg.startsWith('HMAC')&&['sign','verify'].includes(method)){
            // Preserve the optional inventory's established MAC taxonomy.
            // A proven key refines only the family, not a runtime result.
            const keyFamily=n.arguments.length===(method==='sign'?3:4)?hmacKeyFamily(n.arguments[1],n,method):null;
            spec={...spec,family:keyFamily??'HMAC',operation:'mac',role:method==='sign'?'mac-signing':'mac-verification'};
          }
        }
      }
    }else if(b.p==='node:crypto'&&['webcrypto.getRandomValues','webcrypto.randomUUID'].includes(path)){
      if(!exactWebReceiver(expression,'webcrypto',method)){reasons.add('unbound-webcrypto-method');continue;}
      spec=api('CSPRNG','randomness','generation');
    }
    else if(b.receiver&&b.prop.length===2&&exactReceiver(expression,b)&&['export','exportJwk'].includes(method)&&(method!=='exportJwk'||n.arguments.length>=1)&&
      (b.p==='internal/crypto/keys'&&b.prop[0]==='getCryptoKeyHandle'||b.p==='internal/crypto/webcrypto_util'&&['importSecretKey','importJwkSecretKey'].includes(b.prop[0])))
      spec=keyexport('Key API');
    else if(['jws','jsonwebtoken','jose'].includes(b.p)&&b.prop.length===1){
      if((b.p==='jws'||b.p==='jsonwebtoken')&&method==='sign'&&n.arguments.length>=1)
        spec=api('Signature API','signing','signing');
      if(b.p==='jws'&&method==='createSign')spec=api('Signature API','signing','signature-configuration','configuration');
      if((b.p==='jws'||b.p==='jsonwebtoken')&&method==='verify'&&n.arguments.length>=1||
         b.p==='jose'&&['jwtVerify','compactVerify','flattenedVerify','generalVerify'].includes(method)&&n.arguments.length>=2)
        spec=api('Signature API','verification','verification');
      if(b.p==='jws'&&method==='createVerify')spec=api('Signature API','verification','verification-configuration','configuration');
      if(((b.p==='jws'||b.p==='jsonwebtoken')&&method==='decode'||b.p==='jose'&&['decodeJwt','decodeProtectedHeader'].includes(method))&&n.arguments.length>=1)
        spec=api('Signature API','token-decoding','token-decoding');
      if(b.p==='jose'){
        if(['importJWK','importPKCS8','importSPKI','importX509'].includes(method))spec=keyimport('Key API');
        if(['exportJWK','exportPKCS8','exportSPKI'].includes(method))spec=keyexport('Key API');
        if(['generateKeyPair','generateSecret'].includes(method)&&n.arguments.length>=1)
          spec=keygen('Key API');
      }
      // Exact JOSE syntax only; reject spreads/duplicates and never infer a
      // selected algorithm from an allowed list or an arbitrary identifier.
      let selected=null;
      if(b.p==='jws'&&['sign','createSign'].includes(method))
        selected=jwtAlgorithmProperty(closedProperty(n.arguments[0],'header',true),'alg');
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
      uncertainty:'provider-runtime-unverified',explanation:forwarded?'Bounded lexical wrapper invocation of a recognized provider operation; no execution or effective protection claim.':b.cjsAuthority?'Exact admitted static CommonJS export and provider API syntax; no execution or effective protection claim.':b.reexport?'Exact admitted re-export chain and provider API syntax; no execution or effective protection claim.':'Explicit lexical import and recognized API syntax; no execution or effective protection claim.'});
    if(facts.length>=MAX_FACTS){reasons.add('fact-cap');break;}
  }
  if(asyncProtocolRefusal)reasons.add('provider-escape');
  if(selectorLimit)reasons.add('selector-analysis-cap');
  if(resolutionLimit)reasons.add('binding-resolution-cap');
  return profiled({status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts});
}

// Deep/malformed AST and compiler failures fail closed, without leaking text.
export function scanRecoveryJavaScript(source,language,options={}){
  try{return scan(source,language,options);}
  catch{return {status:'partial',reasons:['parser-or-analysis-limit'],facts:[]};}
}

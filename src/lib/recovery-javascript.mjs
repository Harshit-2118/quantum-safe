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
const normalize = s => typeof s==='string' ? s.toLowerCase().replace(/[-_]/g,'') : '';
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
function selectAlgorithm(n) {
  if (!n) return null;
  if (ts.isObjectLiteralExpression(n)) {
    // A spread or computed name may override the literal; do not guess.
    if(n.properties.some(p=>!ts.isPropertyAssignment(p)||ts.isComputedPropertyName(p.name))) return null;
    const names=n.properties.filter(p=>(p.name.text??'')==='name');
    if(names.length!==1) return null;
    const name=literal(names[0].initializer);
    if(normalize(name)==='hmac'){
      const hs=n.properties.filter(p=>p.name.text==='hash');
      if(hs.length===1){
        const h=selectAlgorithm(hs[0].initializer);
        if(h&&[...HASH.values()].includes(h)) return 'HMAC-'+h.replace('SHA-','SHA');
      }
    }
    return selectAlgorithm(names[0].initializer);
  }
  const key=normalize(literal(n));
  return HASH.get(key)??ALGS.get(key)??null;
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
  randomUUID:api('CSPRNG','randomness','generation'),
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
const signature=f=>api(f,'signature','sign-or-verify');
const cipher=f=>api(f,'cipher','cipher-or-wrap');
const INTERNAL={
 'internal/crypto/rsa':{rsaKeyGenerate:keygen('RSA'),rsaImportKey:keyimport('RSA'),rsaSignVerify:signature('RSA'),rsaCipher:cipher('RSA-OAEP')},
 'internal/crypto/cfrg':{cfrgGenerateKey:keygen('CFRG'),cfrgImportKey:keyimport('CFRG'),eddsaSignVerify:signature('EdDSA')},
 'internal/crypto/ec':{ecGenerateKey:keygen('EC'),ecImportKey:keyimport('EC'),ecdsaSignVerify:signature('ECDSA')},
 'internal/crypto/aes':{aesGenerateKey:keygen('AES'),aesImportKey:keyimport('AES'),aesCipher:cipher('AES')},
 'internal/crypto/chacha20_poly1305':{c20pGenerateKey:keygen('ChaCha20-Poly1305'),c20pImportKey:keyimport('ChaCha20-Poly1305'),c20pCipher:cipher('ChaCha20-Poly1305')},
 'internal/crypto/ml_dsa':{mlDsaGenerateKey:keygen('ML-DSA'),mlDsaImportKey:keyimport('ML-DSA'),mlDsaSignVerify:signature('ML-DSA')},
 'internal/crypto/ml_kem':{mlKemGenerateKey:keygen('ML-KEM'),mlKemImportKey:keyimport('ML-KEM')},
 'internal/crypto/kem_hybrids':{kemHybridGenerateKey:keygen('Hybrid KEM'),kemHybridImportKey:keyimport('Hybrid KEM'),kemHybridGetPublicKey:keyimport('Hybrid KEM')},
 'internal/crypto/diffiehellman':{ecdhDeriveBits:api('ECDH','kdf','key-derivation')},
 'internal/crypto/hkdf':{hkdfDeriveBits:api('HKDF','kdf','key-derivation')},
 'internal/crypto/pbkdf2':{pbkdf2DeriveBits:api('PBKDF2','kdf','key-derivation')},
 'internal/crypto/argon2':{argon2DeriveBits:api('Argon2','kdf','key-derivation')},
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
function member(n){
  if(ts.isPropertyAccessExpression(n)&&!ts.isOptionalChain(n))return n.name.text;
  if(ts.isElementAccessExpression(n)&&!ts.isOptionalChain(n))return literal(n.argumentExpression);
  return null;
}
function selector(n){return ts.isPropertyAccessExpression(n)?n.name:ts.isElementAccessExpression(n)?n.argumentExpression:n;}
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
  const symbol=n=>checker.getSymbolAtLocation(n);
  // A unique syntactic declaration alone is not enough for var/let/function
  // authority. Record writes by lexical symbol, including destructuring.
  const writes=new Set();
  function noteWrite(n){
    if(!n)return;
    if(ts.isIdentifier(n)){const k=symbol(n);if(k)writes.add(k);return;}
    if(ts.isArrayLiteralExpression(n)||ts.isObjectLiteralExpression(n)){
      for(const v of (n.elements??n.properties)){
        if(ts.isShorthandPropertyAssignment(v)){const k=checker.getShorthandAssignmentValueSymbol(v);if(k)writes.add(k);}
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
  // Follow only a zero-argument lexical wrapper with one return and no
  // async/generator semantics. This establishes return provenance, not
  // execution or proof that the wrapper was invoked at runtime.
  function simpleReturn(n){
    if(!ts.isIdentifier(n))return null;
    let d=declaration(n);
    if(d&&ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent))d=d.initializer;
    if(!d||!(ts.isFunctionDeclaration(d)||ts.isFunctionExpression(d)||ts.isArrowFunction(d))||
      d.parameters.length||d.asteriskToken||d.modifiers?.some(m=>m.kind===ts.SyntaxKind.AsyncKeyword)||!d.body)return null;
    if(!ts.isBlock(d.body))return d.body;
    const st=d.body.statements;return st.length===1&&ts.isReturnStatement(st[0])?st[0].expression:null;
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
      if(CRYPTO.has(spec)||PROVIDERS.has(spec))return {p:CRYPTO.has(spec)?'node:crypto':spec,prop:[member],reexport:true};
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
    if(PROVIDERS.has(p))return {p:CRYPTO.has(p)?'node:crypto':p,prop,namespace:prop.length===0};
    const path=localPath(options.modulePath,p);if(!path)return null;
    if(prop.length===1)return exportExact(path,prop[0]);
    if(!prop.length)return {localNamespace:path,prop:[]};
    return null;
  };
  function resolve(n,depth=0,mutation=false){
    if(!n||depth>16||ts.isOptionalChain(n))return null;
    if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n))return resolve(n.expression,depth+1,mutation);
    const m=member(n);if(m!==null){const b=resolve(n.expression,depth+1,mutation);if(b?.localNamespace){const r=exportExact(b.localNamespace,m);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:n}:null;}return b?{...b,prop:[...b.prop,m],...(b.namespace?{lookupNode:n}:{})}:null;}
    if(ts.isCallExpression(n)&&!n.questionDotToken&&n.arguments.length===1&&ts.isIdentifier(n.expression)&&n.expression.text==='require'&&!symbol(n.expression)?.declarations?.length){
      const req=literal(n.arguments[0]);return PROVIDERS.has(req)?provider(req):null;
    }
    // A receiver's exact constructor is enough for syntax-level finalizer
    // provenance, without making any claim that it ran.
    if(ts.isCallExpression(n)&&!n.questionDotToken){
      if(n.arguments.length===0){const returned=simpleReturn(n.expression);if(returned){const r=resolve(returned,depth+1,mutation);if(r)return r;}}
      const b=resolve(n.expression,depth+1,mutation);
      if(b?.p==='node:crypto'&&b.prop.length===1&&['createHash','createHmac','createSign','createVerify'].includes(b.prop[0])){
        const selected=selectAlgorithm(n.arguments[0]);return {...b,receiver:true,receiverSite:n,algorithm:DIGESTS.has(selected)?selected:null};
      }
      if(b?.p==='node:crypto'&&b.receiver&&b.prop.length===2&&b.prop[1]==='update')return {...b,prop:[b.prop[0]]};
      if(b&&['node:util','util'].includes(b.p)&&b.prop.join('.')==='promisify'&&n.arguments.length===1){
        const target=resolve(n.arguments[0],depth+1,mutation);
        if(target?.p==='node:crypto'&&target.prop.length===1&&['sign','verify'].includes(target.prop[0]))return target;
      }
    }
    if(!ts.isIdentifier(n))return null;
    const d=declaration(n,mutation);if(!d)return null;
    if(ts.isNamespaceImport(d)){if(d.parent.isTypeOnly)return null;const p=d.parent.parent.moduleSpecifier;return provider(literal(p));}
    if(ts.isImportSpecifier(d)){
      if(d.isTypeOnly||d.parent.parent.isTypeOnly)return null;
      return provider(literal(d.parent.parent.parent.moduleSpecifier),[(d.propertyName??d.name).text]);
    }
    if(ts.isImportClause(d)&&!d.isTypeOnly){const spec=literal(d.parent.moduleSpecifier);return provider(spec,PROVIDERS.has(spec)?[]:['default']);}
    if(ts.isVariableDeclaration(d)&&ts.isVariableDeclarationList(d.parent))
      return resolve(d.initializer,depth+1,mutation);
    if(ts.isBindingElement(d)&&ts.isObjectBindingPattern(d.parent)&&ts.isVariableDeclaration(d.parent.parent)&&
      ts.isVariableDeclarationList(d.parent.parent.parent)&&
      !d.dotDotDotToken&&!d.initializer&&(!d.propertyName||ts.isIdentifier(d.propertyName)||ts.isStringLiteral(d.propertyName))){
      const b=resolve(d.parent.parent.initializer,depth+1,mutation);const member=(d.propertyName??d.name).text;if(b?.localNamespace){const r=exportExact(b.localNamespace,member);return r?{...r,localNamespaceOrigin:b.localNamespace,lookupNode:d}:null;}return b?{...b,prop:[...b.prop,member],...(b.namespace?{lookupNode:d}:{})}:null;
    }
    return null;
  }
  // Invalidate provider authority if an apparent provider receiver is
  // overwritten, including property writes through aliases. Source-only
  // unknowns are preferable to claiming a rebound lookalike.
  const dirty=new Set();let dynamic=false;let internal=false;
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
    if(ts.isParenthesizedExpression(n)||ts.isAsExpression(n)||ts.isNonNullExpression(n)||ts.isSpreadElement(n)||ts.isSpreadAssignment(n))return collectEscape(n.expression,call,depth+1);
    if(ts.isArrayLiteralExpression(n))for(const x of n.elements)collectEscape(x,call,depth+1);
    if(ts.isObjectLiteralExpression(n))for(const x of n.properties){
      if(ts.isPropertyAssignment(x))collectEscape(x.initializer,call,depth+1);
      if(ts.isSpreadAssignment(x))collectEscape(x.expression,call,depth+1);
      if(ts.isShorthandPropertyAssignment(x)){
        const k=checker.getShorthandAssignmentValueSymbol(x);
        if(k&&!writes.has(k)){const d=k.declarations?.find(a=>ts.isVariableDeclaration(a));if(d)collectEscape(d.initializer,call,depth+1);}
      }
    }
  }
  for(const n of nodes)if(ts.isCallExpression(n)||ts.isNewExpression(n))for(const a of n.arguments??[])collectEscape(a,n);
  function invalidEscape(b,n){
    for(const e of escapes){
      if(executionUnit(n)!==e.unit||e.end>n.getStart(sf)||mutuallyExclusive(e.call,n,e.unit))continue;
      if(e.kind==='receiver'&&b.receiverSite===e.site)return true;
      // A snapshot of an imported function taken before the escape retains
      // its source-local binding even if a subsequent property lookup may
      // have changed. A lookup inside another execution unit is not ordered.
      if(!b.lookupNode||executionUnit(b.lookupNode)!==e.unit||b.lookupNode.getStart(sf)<e.end)continue;
      if(e.kind==='local'&&b.localNamespaceOrigin===e.path)return true;
      const prop=b.prop.join('.');
      if(e.kind==='namespace'&&b.namespace&&!b.receiver&&b.p===e.p&&(!e.prefix||prop===e.prefix||prop.startsWith(e.prefix+'.')))return true;
    }
    return false;
  }
  if(dynamic)return empty('partial','dynamic-scope');
  if(escapeCap)return empty('partial','provider-escape-cap');
  const facts=[], reasons=new Set();if(internal)reasons.add('privileged-binding-unverified');
  if(dirty.size)reasons.add('provider-mutation');
  const points=new Uint32Array(source.length+1);let count=0;for(let i=0;i<source.length;){const size=source.codePointAt(i)>0xffff?2:1;points[i]=count;if(size===2)points[i+1]=count;i+=size;points[i]=++count;}const cp=n=>points[n];
  for(const n of nodes){
    const instanceCheck=ts.isBinaryExpression(n)&&n.operatorToken.kind===ts.SyntaxKind.InstanceOfKeyword;
    if(!instanceCheck&&(!ts.isCallExpression(n)||n.questionDotToken||n.arguments.some(ts.isSpreadElement)))continue;
    const expression=instanceCheck?n.right:n.expression;
    const b=resolve(expression);if(!b||dirty.has(b.p))continue;if(invalidEscape(b,n)){reasons.add('provider-escape');continue;}
    const path=b.prop.join('.'), method=b.prop.at(-1);let spec=null, owner=b.p;
    if(instanceCheck){
      if(b.p==='node:crypto'&&path==='KeyObject')spec=api('Key API','configuration','key-type-check','configuration');
    }else if(b.p==='node:crypto'&&b.prop.length===1){
      spec=Object.hasOwn(NODE,method)?NODE[method]:null;if(spec&&['createHash','hash','createHmac'].includes(method)){
        const alg=selectAlgorithm(n.arguments[0]);
        if(alg&&[...HASH.values()].includes(alg))spec={...spec,family:method==='createHmac'?'HMAC-'+alg.replace('SHA-','SHA'):alg};
      }
    }else if(b.p==='node:crypto'&&b.receiver&&b.prop.length===2){
      const create=b.prop[0];
      if(['createHash','createHmac'].includes(create)&&['digest','update'].includes(method))
        spec=api(create==='createHmac'?(b.algorithm?'HMAC-'+b.algorithm.replace('SHA-','SHA'):'HMAC'):(b.algorithm??'Digest API'),create==='createHmac'?'mac':'digest',method==='update'?'update':create==='createHmac'?'mac':'digest');
      if(create==='createSign'&&method==='sign')spec=api('Signature API','signing','signing');
      if(create==='createVerify'&&method==='verify')spec=api('Signature API','verification','verification');
    }else if(b.p==='node:crypto'&&['webcrypto.subtle','subtle'].includes(b.prop.slice(0,-1).join('.'))){
      owner='webcrypto';spec=Object.hasOwn(WEB,method)?WEB[method]:null;if(spec){
        const idx=method==='importKey'?2:method==='unwrapKey'||method==='wrapKey'?3:0;
        const alg=selectAlgorithm(n.arguments[idx]);
        if(validWebFamily(method,alg)){
          spec={...spec,family:alg};
          if(alg.startsWith('HMAC')&&['sign','verify'].includes(method))spec={...spec,operation:'mac',role:method==='sign'?'mac-signing':'mac-verification'};
        }
      }
    }else if(b.p==='node:crypto'&&path==='webcrypto.getRandomValues')spec=api('CSPRNG','randomness','generation');
    else if(['jws','jsonwebtoken','jose'].includes(b.p)&&b.prop.length===1){
      if(['sign','createSign','jwtSign'].includes(method))spec=api('Signature API','signing',method==='createSign'?'signature-configuration':'signing',method==='createSign'?'configuration':'call');
      if(['verify','createVerify','jwtVerify','compactVerify','flattenedVerify','generalVerify'].includes(method))spec=api('Signature API','verification',method==='createVerify'?'verification-configuration':'verification',method==='createVerify'?'configuration':'call');
      // Exact JOSE syntax only; reject spreads/duplicates and never infer a
      // selected algorithm from an allowed list or an arbitrary identifier.
      let selected=null;
      if(b.p==='jws'&&['sign','createSign'].includes(method))
        selected=closedProperty(closedProperty(n.arguments[0],'header'),'alg');
      if(b.p==='jws'&&method==='verify')selected=n.arguments[1];
      if(b.p==='jsonwebtoken'&&method==='sign')selected=closedProperty(n.arguments[2],'algorithm');
      const family=JOSE_ALGS.get(literal(selected));
      if(spec&&family)spec={...spec,family};
      const allowed=b.p==='jsonwebtoken'&&method==='verify'?closedProperty(n.arguments[2],'algorithms'):null;
      if(allowed&&ts.isArrayLiteralExpression(allowed)&&allowed.elements.length&&allowed.elements.every(x=>JOSE_ALGS.has(literal(x)))){
        const start=cp(allowed.getStart(sf)),end=cp(allowed.getEnd());
        facts.push({...api('Signature API','configuration','algorithm-allowlist','configuration'),start,end,anchorStart:start,anchorEnd:end,provider:b.p,
          evidenceTier:'source-only',uncertainty:'provider-runtime-unverified',explanation:'Explicit allowlist syntax; no effective algorithm selection or verification claim.'});
      }
    }else if(b.prop.length===1&&Object.hasOwn(INTERNAL,b.p)&&Object.hasOwn(INTERNAL[b.p],method))spec=INTERNAL[b.p][method];
    if(!spec||typeof spec.family!=='string')continue;
    const a=selector(expression), start=cp(n.getStart(sf)),end=cp(n.getEnd());
    const anchorStart=cp(a.getStart(sf)),anchorEnd=cp(a.getEnd());
    facts.push({...spec,start,end,anchorStart,anchorEnd,provider:owner,evidenceTier:'source-only',
      uncertainty:'provider-runtime-unverified',explanation:b.reexport?'Exact admitted re-export chain and provider API syntax; no execution or effective protection claim.':'Explicit lexical import and recognized API syntax; no execution or effective protection claim.'});
    if(facts.length>=MAX_FACTS){reasons.add('fact-cap');break;}
  }
  return {status:reasons.size?'partial':'parsed',reasons:[...reasons].sort(),facts};
}

// Deep/malformed AST and compiler failures fail closed, without leaking text.
export function scanRecoveryJavaScript(source,language,options={}){
  try{return scan(source,language,options);}
  catch{return {status:'partial',reasons:['parser-or-analysis-limit'],facts:[]};}
}

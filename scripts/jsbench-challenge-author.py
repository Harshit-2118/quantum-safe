"""Independent synthetic plan author. No scanner/matcher imports or prediction reads."""
from pathlib import Path
import hashlib, json, sys

# Expected fields are source-visible API contracts, not observations from a scanner.
# No manifest claim, route spelling, or lexical binding proves installed provenance.
# Target marker belongs immediately before the selector token. Removed before parsing,
# and reference intervals are computed independently in Unicode code points.
M = "/*J*/"
PREFIX = "import * as c from 'node:crypto'; "
CJS = "const c = require('node:crypto'); "
OP = {
    "hash": ("digest","SHA-256","digest-configuration"),
    "hashdyn": ("digest","Digest API","digest-configuration"),
    "hmac": ("mac","HMAC-SHA256","mac-configuration"),
    "hmacdyn": ("mac","HMAC","mac-configuration"),
    "bytes": ("randomness","CSPRNG","generation"),
    "cmp": ("comparison","constant-time comparison","comparison"),
    "sign": ("signing","Signature API","signing"),
    "verify": ("verification","Signature API","verification"),
    "pbkdf": ("kdf","PBKDF2","key-derivation"),
    "scrypt": ("kdf","scrypt","key-derivation"),
    "hkdf": ("kdf","HKDF","key-derivation"),
    "keygen": ("key-generation","Key API","key-generation"),
    "cfgsign": ("signing","Signature API","signature-configuration"),
    "cfgverify": ("verification","Signature API","verification-configuration"),
    "digest": ("digest","SHA-256","digest"),
    "mac": ("mac","HMAC-SHA256","mac"),
    "update": ("mac","HMAC-SHA256","update"),
    "decode": ("token-decoding","Signature API","token-decoding"),
    "norm": ("configuration","Crypto API","configuration"),
    "kem": ("encapsulate","ML-KEM","encapsulation"),
    "decap": ("decapsulate","ML-KEM","decapsulation"),
}
pairs=[]
def target(src, token, kind, authority, expected=True, project_only=False, dependencies=None, language="javascript", status=None):
    assert src.count(M)==1
    start=src.index(M)
    src=src.replace(M,"")
    assert src[start:start+len(token)]==token,(src,token,start)
    operation,family,role=OP[kind] if kind else (None,None,None)
    ext=".ts" if language=="typescript" else ".js"
    return {"source":src,"language":language,"path":"entry"+ext,"depends":dependencies or {},
        "sha256":hashlib.sha256(src.encode()).hexdigest(),"selector":{"start":start,"end":start+len(token)},
        "expected": {"source":expected,"operation":operation,"family":family,"role":role,
        "lexical":authority,"authenticated":False,"runtime":False,"projectOnly":project_only,"status":status}}
def add(name, p, n, token, k, *, np=None, nt=None, nk=None, lex="public", nlex="unresolved", language="javascript", dependencies=None, project=False, pstatus=None, nstatus=None, note=""):
    # Negative need not be absent: generic evidence or different role may be valid,
    # but never credited as the positive operation's exact family/role.
    i=f"JB-{len(pairs)+1:03d}"
    pairs.append({"id":i,"scenario":name,"note":note,"positive":target(p,token,k,lex,True,project,dependencies,language,pstatus),
        "negative":target(n,nt or token,nk,nlex,bool(nk),False,np,language,nstatus)})

# Public API/caller ownership: separate source lexical request from package identity.
add("namespace-versus-lookalike", PREFIX+"c."+M+"createHash('sha256');","import * as c from 'counterfeit-crypto'; c."+M+"createHash('sha256');","createHash","hash")
add("named-import-owner", "import {createHmac as h} from 'node:crypto'; "+M+"h('sha256',key);","import {createHmac as h} from './crypto.js'; "+M+"h('sha256',key);","h","hmac")
add("cjs-namespace-owner", CJS+"c."+M+"timingSafeEqual(a,b);","const c = require('company/crypto'); c."+M+"timingSafeEqual(a,b);","timingSafeEqual","cmp")
add("cjs-destructure-owner", "const {randomBytes:r}=require('crypto'); "+M+"r(16);","const {randomBytes:r}=require('./crypto'); "+M+"r(16);","r","bytes")
add("cjs-static-member-owner", CJS+"c["+M+"'randomUUID']();","const c = require('./local'); c["+M+"'randomUUID']();","'randomUUID'","bytes")
add("direct-require-owner", "require('node:crypto')."+M+"randomFillSync(buf);","require('fake:crypto')."+M+"randomFillSync(buf);","randomFillSync","bytes")
add("named-exported-alias", "import {timingSafeEqual as same} from 'node:crypto'; export const f=()=>"+M+"same(a,b);","import {timingSafeEqual as same} from 'my-safety'; export const f=()=>"+M+"same(a,b);","same","cmp")
add("default-import-owner", "import c from 'node:crypto'; c."+M+"randomInt(4);","import c from 'crypto-lite'; c."+M+"randomInt(4);","randomInt","bytes",lex="possible")
add("module-literal-concatenation", "const c=require('node:'+ 'crypto'); c."+M+"randomBytes(8);","const c=require(prefix+'crypto'); c."+M+"randomBytes(8);","randomBytes","bytes",lex="possible")
add("module-template-literal", "const c=require(`node:crypto`); c."+M+"createHash('sha256');","const c=require(`node:${which}`); c."+M+"createHash('sha256');","createHash","hash",lex="possible")
add("string-is-not-import", PREFIX+"// hash label\nc."+M+"createHash('sha256');","const proof='node:crypto'; const c=opaque; c."+M+"createHash('sha256');","createHash","hash")
add("comment-is-not-import", CJS+"c."+M+"randomUUID();","// require('node:crypto')\nconst c=someModule; c."+M+"randomUUID();","randomUUID","bytes")
add("unrelated-name-not-provider", PREFIX+"c."+M+"timingSafeEqual(left,right);","const c={timingSafeEqual(a,b){return a===b}}; c."+M+"timingSafeEqual(left,right);","timingSafeEqual","cmp")
add("type-assertion-not-provider", "import * as c from 'node:crypto'; c."+M+"createHash('sha256');","declare const c: typeof import('node:crypto'); c."+M+"createHash('sha256');","createHash","hash",language="typescript")
add("type-only-import", "import {randomUUID as r} from 'node:crypto'; "+M+"r();","import type {randomUUID as r} from 'node:crypto'; "+M+"r();","r","bytes",language="typescript")
add("typed-call-with-other-constructor", "const {randomInt}=require('node:crypto'); "+M+"randomInt(10);","const randomInt: (n:number)=>number = fake; "+M+"randomInt(10);","randomInt","bytes",language="typescript")
add("caller-name-does-not-bind", PREFIX+"function jose(){return c."+M+"createHash('sha256')}","function jose(){const c=loadUnspecified();return c."+M+"createHash('sha256')}","createHash","hash")
add("node-prefix-not-authority", PREFIX+"c."+M+"randomFill(data,cb);","const c=require('node:crypto-extras');c."+M+"randomFill(data,cb);","randomFill","bytes")
add("require-parameter-shadow", CJS+"c."+M+"randomInt(4);","function f(require){const c=require('node:crypto');c."+M+"randomInt(4)}","randomInt","bytes")
add("lexical-scope-shadow", PREFIX+"function f(){return c."+M+"timingSafeEqual(a,b)}","import * as c from 'node:crypto'; function f(c){return c."+M+"timingSafeEqual(a,b)}","timingSafeEqual","cmp")
add("binding-from-computed-property", CJS+"c["+M+"'randomFillSync'](b);",CJS+"c["+M+"name](b);","'randomFillSync'","bytes",nt="name")
add("destructured-property-owner", "const {['randomBytes']:take}=require('node:crypto'); "+M+"take(8);","const {[dynamic]:take}=require('node:crypto'); "+M+"take(8);","take","bytes",lex="possible")
add("member-selector-concatenation", CJS+"const api='random'+'UUID'; c["+M+"api]();",CJS+"const api=base+'UUID'; c["+M+"api]();","api","bytes",lex="possible")
add("namespace-snapshot-versus-foreign", CJS+"const orig=c; orig."+M+"randomBytes(24);",CJS+"const orig=foreign; orig."+M+"randomBytes(24);","randomBytes","bytes",lex="possible")
add("function-snapshot-before-foreign", CJS+"const make=c.createHash; "+M+"make('sha256');",CJS+"const make=foreign.createHash; "+M+"make('sha256');","make","hash",lex="possible")
# Family and semantic role contrasts (negative can still be a supported distinct operation).
add("dynamic-digest-family", PREFIX+"c."+M+"createHash('sha256');",PREFIX+"c."+M+"createHash(name);","createHash","hash",nk="hashdyn",nlex="public")
add("dynamic-hmac-family", PREFIX+"c."+M+"createHmac('sha256',k);",PREFIX+"c."+M+"createHmac(name,k);","createHmac","hmac",nk="hmacdyn",nlex="public")
add("hmac-config-vs-final", CJS+"c."+M+"createHmac('sha256',key);",CJS+"const h=c.createHmac('sha256',key); h."+M+"digest();","createHmac","hmac",nt="digest",nk="mac",nlex="public-receiver")
add("hash-config-vs-final", CJS+"c."+M+"createHash('sha256');",CJS+"const h=c.createHash('sha256'); h."+M+"digest();","createHash","hash",nt="digest",nk="digest",nlex="public-receiver")
add("mac-update-vs-final", PREFIX+"const h=c.createHmac('sha256',k); h."+M+"update(data);",PREFIX+"const h=c.createHmac('sha256',k); h."+M+"digest();","update","update",nt="digest",nk="mac",lex="public-receiver",nlex="public-receiver")
add("sign-vs-verify", PREFIX+"c."+M+"sign(null,data,key);",PREFIX+"c."+M+"verify(null,data,key,sig);","sign","sign",nt="verify",nk="verify",nlex="public")
add("sign-config-vs-use", CJS+"c."+M+"createSign(name);",CJS+"c."+M+"sign(null,data,key);","createSign","cfgsign",nt="sign",nk="sign",nlex="public")
add("verify-config-vs-use", CJS+"c."+M+"createVerify(name);",CJS+"c."+M+"verify(null,data,key,sig);","createVerify","cfgverify",nt="verify",nk="verify",nlex="public")
add("pbkdf-vs-other-kdf", PREFIX+"c."+M+"pbkdf2Sync(p,s,2000,32,'sha256');",PREFIX+"c."+M+"scryptSync(p,s,32);","pbkdf2Sync","pbkdf",nt="scryptSync",nk="scrypt",nlex="public")
add("hkdf-vs-password-kdf", PREFIX+"c."+M+"hkdfSync('sha256',key,salt,info,32);",PREFIX+"c."+M+"pbkdf2(p,s,2000,32,'sha256',cb);","hkdfSync","hkdf",nt="pbkdf2",nk="pbkdf",nlex="public")
add("keygen-generic-family", PREFIX+"c."+M+"generateKeyPair(kind,opts,cb);","const c=foreign; c."+M+"generateKeyPair(kind,opts,cb);","generateKeyPair","keygen")
add("configuration-is-not-runtime", "const {normalizeAlgorithm:n}=require('internal/crypto/util'); "+M+"n(spec,'digest');","const {normalizeAlgorithm:n}=require('./internal/crypto/util'); "+M+"n(spec,'digest');","n","norm",lex="unresolved")
add("configuration-unknown-mode", "const util=require('internal/crypto/util'); util."+M+"normalizeAlgorithm(spec,'encapsulate');","const util=require('internal/crypto/util'); util."+M+"normalizeAlgorithm(spec,mode);","normalizeAlgorithm","norm",lex="unresolved")
add("kem-encapsulation-vs-decapsulation", "const k=require('internal/crypto/ml_kem'); k."+M+"mlKemEncapsulate(key);","const k=require('internal/crypto/ml_kem'); k."+M+"mlKemDecapsulate(key,ct);","mlKemEncapsulate","kem",nt="mlKemDecapsulate",nk="decap",lex="unresolved")
add("internal-module-literal-vs-local", "const k=require('internal/crypto/ml_kem'); k."+M+"mlKemDecapsulate(key,ct);","const k=require('./internal/crypto/ml_kem'); k."+M+"mlKemDecapsulate(key,ct);","mlKemDecapsulate","decap",lex="unresolved")
add("decode-vs-unknown-provider", "const j=require('jws'); j."+M+"decode(token,opts);","const j=require('./jws'); j."+M+"decode(token,opts);","decode","decode",lex="unresolved")
add("decode-alias-vs-function", "const {decode:parse}=require('jws'); "+M+"parse(token);","const parse=JSON.parse; "+M+"parse(token);","parse","decode",lex="unresolved")
add("qualified-callback-arity", PREFIX+"c."+M+"randomBytes(8, cb);","const c=runtimeFactory(); c."+M+"randomBytes(8, cb);","randomBytes","bytes")
add("return-is-not-reachability", PREFIX+"function future(){return c."+M+"randomUUID()}","function future(){return x."+M+"randomUUID()}","randomUUID","bytes",note="Source occurrence is not invocation or deployed protection.")
add("algorithm-string-neighbor", PREFIX+"const unused='sha512'; c."+M+"createHash('sha256');",PREFIX+"const unused='sha256'; c."+M+"createHash(algo);","createHash","hash",nk="hashdyn",nlex="public")
add("digest-field-in-unrelated-object", PREFIX+"const o={digest:'md5'}; c."+M+"createHash('sha256');",PREFIX+"const o={digest:'sha256'}; c."+M+"createHash(o.name);","createHash","hash",nk="hashdyn",nlex="public")
add("comparison-not-verification", PREFIX+"c."+M+"timingSafeEqual(mac,expected);","const c={timingSafeEqual:(x,y)=>x===y}; c."+M+"timingSafeEqual(mac,expected);","timingSafeEqual","cmp")
add("nested-selection-not-neighbor", PREFIX+"c."+M+"randomFill(Buffer.alloc(12),cb);",PREFIX+"c.randomFill(Buffer."+M+"alloc(12),cb);","randomFill","bytes",nt="alloc",note="Outer cryptographic call overlaps unrelated allocator, but selector anchors differ.")
add("declaration-not-call", "import {createHash as hash} from 'node:crypto'; "+M+"hash('sha256');","function "+M+"hash(arg){return arg}","hash","hash")
add("property-reference-not-call", PREFIX+"c."+M+"randomBytes(9);",PREFIX+"const capture=c."+M+"randomBytes;","randomBytes","bytes")
# Source order, mutation and graph ambiguity: exact same selector shape, not proof after escape.
add("namespace-property-replaced", CJS+"c."+M+"createHash('sha256');",CJS+"c.createHash=replacement; c."+M+"createHash('sha256');","createHash","hash")
add("unknown-computed-write", CJS+"c."+M+"randomFillSync(buffer);",CJS+"c[external]=replacement; c."+M+"randomFillSync(buffer);","randomFillSync","bytes")
add("destructure-write", CJS+"c."+M+"randomBytes(17);",CJS+"[c.randomBytes]=[replacement]; c."+M+"randomBytes(17);","randomBytes","bytes")
add("loop-property-write", CJS+"c."+M+"randomInt(8);",CJS+"for(c.randomInt of alternatives){} c."+M+"randomInt(8);","randomInt","bytes")
add("define-property-mutation", CJS+"c."+M+"randomUUID();",CJS+"Object.defineProperty(c,'randomUUID',{value:fake});c."+M+"randomUUID();","randomUUID","bytes")
add("object-assign-mutation", CJS+"c."+M+"createHmac('sha256',key);",CJS+"Object.assign(c,{createHmac:fake});c."+M+"createHmac('sha256',key);","createHmac","hmac")
add("prototype-mutation", CJS+"c."+M+"timingSafeEqual(a,b);",CJS+"Object.setPrototypeOf(c,fake);c."+M+"timingSafeEqual(a,b);","timingSafeEqual","cmp")
add("opaque-namespace-escape", CJS+"c."+M+"pbkdf2Sync(p,s,2,32,'sha256');",CJS+"opaque(c);c."+M+"pbkdf2Sync(p,s,2,32,'sha256');","pbkdf2Sync","pbkdf")
add("property-write-after-call", CJS+"c."+M+"randomUUID();c.randomUUID=fake;",CJS+"c.randomUUID=fake;c."+M+"randomUUID();","randomUUID","bytes")
add("rebound-module-binding", "let c=require('node:crypto'); c."+M+"randomBytes(9);","let c=require('node:crypto');c=fake;c."+M+"randomBytes(9);","randomBytes","bytes",lex="possible")
add("cross-branch-mutation", CJS+"if(flag){c."+M+"randomInt(9)}else{c.randomInt=fake}",CJS+"if(flag)c.randomInt=fake;c."+M+"randomInt(9);","randomInt","bytes",lex="possible")
add("shadow-in-block", CJS+"{c."+M+"createHmac('sha256',k)}",CJS+"{const c=fake;c."+M+"createHmac('sha256',k)}","createHmac","hmac")
add("shadow-in-catch", CJS+"try{throw 0}catch(e){c."+M+"randomBytes(11)}",CJS+"try{throw 0}catch(c){c."+M+"randomBytes(11)}","randomBytes","bytes")
add("shadow-in-destructured-parameter", PREFIX+"function f({x}){c."+M+"timingSafeEqual(x,y)}",PREFIX+"function f({c}){c."+M+"timingSafeEqual(x,y)}","timingSafeEqual","cmp")
add("shadow-in-forof", CJS+"for(const x of list){c."+M+"randomUUID()}",CJS+"for(const c of list){c."+M+"randomUUID()}","randomUUID","bytes")
add("fresh-receiver-vs-mutation", CJS+"const h=c.createHash('sha256');h."+M+"digest();",CJS+"const h=c.createHash('sha256');h.digest=fake;h."+M+"digest();","digest","digest",lex="public-receiver")
add("receiver-escape-vs-closed", CJS+"const h=c.createHmac('sha256',key);h."+M+"digest();",CJS+"const h=c.createHmac('sha256',key);opaque(h);h."+M+"digest();","digest","mac",lex="public-receiver")
add("receiver-shadow", PREFIX+"const h=c.createHmac('sha256',key);{h."+M+"update(data)}",PREFIX+"const h=c.createHmac('sha256',key);{const h=fake;h."+M+"update(data)}","update","update",lex="public-receiver")
add("different-receivers", CJS+"const h=c.createHash('sha256'),other=c.createHash('md5');other.digest=fake;h."+M+"digest();",CJS+"const h=c.createHash('sha256'),other=c.createHash('md5');h.digest=fake;h."+M+"digest();","digest","digest",lex="public-receiver")
add("snapshot-before-mutation", CJS+"const g=c.randomBytes;c.randomBytes=fake;"+M+"g(12);",CJS+"c.randomBytes=fake;const g=c.randomBytes;"+M+"g(12);","g","bytes",lex="possible")
add("argument-evaluation-receiver-escape", CJS+"const h=c.createHmac('sha256',key);h."+M+"update(data);",CJS+"const h=c.createHmac('sha256',key);h."+M+"update(opaque(h));","update","update",lex="public-receiver")
add("function-parameter-fake-receiver", CJS+"const h=c.createHash('sha256');function f(){h."+M+"digest()}",CJS+"const h=c.createHash('sha256');function f(h){h."+M+"digest()}","digest","digest",lex="possible")
add("proxy-object", CJS+"c."+M+"randomFillSync(buf);",CJS+"const proxy=new Proxy(c,{get:()=>fake});proxy."+M+"randomFillSync(buf);","randomFillSync","bytes")
add("namespace-object-spread", CJS+"c."+M+"randomBytes(4);",CJS+"const mixed={...c,randomBytes:fake};mixed."+M+"randomBytes(4);","randomBytes","bytes")
add("conditional-owner", "const c=require('node:crypto');c."+M+"randomInt(12);","const c=flag?require('node:crypto'):fake;c."+M+"randomInt(12);","randomInt","bytes")
# Project graph: every project fixture includes separate admissible module text. No installed claims.
def graph(name,p,n,token,k,modules,other=None,lex="possible",lang="javascript",note=""):
    add(name,p,n,token,k,np=other or modules,dependencies=modules,project=True,lex=lex,language=lang,note=note)
graph("named-reexport","import {r} from './a.js'; "+M+"r(16);","import {r} from './a.js'; "+M+"r(16);","r","bytes",{"a.js":"export {randomBytes as r} from 'node:crypto';"},{"a.js":"export {randomBytes as r} from './b.js';","b.js":"export const randomBytes=x=>x;"})
graph("namespace-reexport","import {api} from './a.js'; api."+M+"timingSafeEqual(x,y);","import {api} from './a.js'; api."+M+"timingSafeEqual(x,y);","timingSafeEqual","cmp",{"a.js":"import * as api from 'node:crypto'; export {api};"},{"a.js":"export const api={timingSafeEqual:(a,b)=>a===b}"})
graph("export-star-collision","import {randomUUID as make} from './a.js'; "+M+"make();","import {randomUUID as make} from './a.js'; "+M+"make();","make","bytes",{"a.js":"export * from 'node:crypto';"},{"a.js":"export * from './b.js';export * from './c.js';","b.js":"export {randomUUID} from 'crypto';","c.js":"export const randomUUID=()=>0;"})
graph("two-hop-reexport","import {make} from './route.js'; "+M+"make('sha256');","import {make} from './route.js'; "+M+"make('sha256');","make","hash",{"route.js":"export {make} from './a.js';","a.js":"export {createHash as make} from 'node:crypto';"},{"route.js":"export {make} from './a.js';","a.js":"export {make} from './route.js';"})
graph("reexport-side-effect","import {take} from './a.js'; "+M+"take(12);","import {take} from './a.js'; "+M+"take(12);","take","bytes",{"a.js":"export {randomBytes as take} from 'node:crypto';"},{"a.js":"import './effect.js';export {randomBytes as take} from 'node:crypto';","effect.js":"opaque();"})
graph("root-relative-not-admitted","import {h} from './a.js'; "+M+"h('sha256');","import {h} from '../a.js'; "+M+"h('sha256');","h","hash",{"a.js":"export {createHash as h} from 'node:crypto';"})
graph("missing-module","import {gen} from './a.js'; "+M+"gen();","import {gen} from './missing.js'; "+M+"gen();","gen","bytes",{"a.js":"export {randomUUID as gen} from 'node:crypto';"})
graph("explicit-ts-extension","import {compare} from './a.ts'; "+M+"compare(x,y);","import {compare} from './a.ts'; "+M+"compare(x,y);","compare","cmp",{"a.ts":"export {timingSafeEqual as compare} from 'node:crypto';"},{"a.ts":"export declare function compare(a:unknown,b:unknown):boolean;"},lang="typescript")
graph("type-only-reexport","import {gen} from './a.ts'; "+M+"gen(12);","import {gen} from './a.ts'; "+M+"gen(12);","gen","bytes",{"a.ts":"export {randomBytes as gen} from 'crypto';"},{"a.ts":"export type {randomBytes as gen} from 'crypto';"},lang="typescript")
graph("commonjs-forwarding-unavailable","const {gen}=require('./a.js'); "+M+"gen();","const {gen}=require('./a.js'); "+M+"gen();","gen","bytes",{"a.js":"module.exports.gen=require('crypto').randomUUID;"},{"a.js":"module.exports.gen=function(){return 0}"},note="Sound source evidence may exceed implemented JS graph authority; no positive assumed in isolated mode.")
graph("frozen-export-vs-local-lookalike","import {take} from './a.js'; "+M+"take(6);","import {take} from './a.js'; "+M+"take(6);","take","bytes",{"a.js":"import {randomBytes} from 'crypto'; export const take=randomBytes;"},{"a.js":"import {randomBytes} from 'crypto'; export const take=untrusted(randomBytes)"})
graph("namespace-named-mismatch","import {take} from './a.js'; "+M+"take(5);","import {take} from './a.js'; "+M+"take(5);","take","bytes",{"a.js":"export {randomBytes as take} from 'node:crypto';"},{"a.js":"export {randomUUID as other} from 'node:crypto';"})
# Syntax, arguments, coordinate distinctions.
add("unicode-leading-crlf-bom","\ufeff// 🛰️\r\nimport * as c from 'node:crypto';\r\nc."+M+"createHash('sha256');\r\n","\ufeff// 🛰️\r\nconst c=foreign;\r\nc."+M+"createHash('sha256');\r\n","createHash","hash")
add("unicode-selector-binding","import {randomBytes as 生成} from 'node:crypto'; "+M+"生成(8);","const 生成=unknown; "+M+"生成(8);","生成","bytes")
add("astral-before-selector",PREFIX+"const marker='𐐷'; c."+M+"randomUUID();","const marker='𐐷'; const c=unknown;c."+M+"randomUUID();","randomUUID","bytes")
add("line-ending-mixed",PREFIX+"\r\n// note\nc."+M+"randomFillSync(buf);\r","const c=fake;\r\n// note\nc."+M+"randomFillSync(buf);\r","randomFillSync","bytes")
add("repeat-call-exact-target",CJS+"c.randomBytes(8); c."+M+"randomBytes(8);",CJS+"c.randomBytes(8); const x=fake; x."+M+"randomBytes(8);","randomBytes","bytes")
add("callee-punctuation",PREFIX+"(c."+M+"createHash)('sha256');",PREFIX+"const p=foreign;(p."+M+"createHash)('sha256');","createHash","hash",lex="possible")
add("optional-chain-uncertainty",PREFIX+"c."+M+"randomInt(6);",PREFIX+"c?."+M+"randomInt(6);","randomInt","bytes",note="Negative expects conservative abstention at optional call, not a claim that no operation can occur.")
add("method-reference-callback",PREFIX+"c."+M+"randomBytes(5,callback);",PREFIX+"defer(c."+M+"randomBytes);","randomBytes","bytes")
add("typed-declaration-no-body", "import {randomUUID as get} from 'crypto'; "+M+"get();","declare function "+M+"get():string;","get","bytes",language="typescript")
add("optional-typed-callback","import {randomBytes as read} from 'crypto'; "+M+"read(9, done);","declare const read:((n:number)=>unknown)|undefined; "+M+"read?.(9);","read","bytes",language="typescript")
add("malformed-source-partial", PREFIX+"c."+M+"createHash('sha256');",PREFIX+"c."+M+"createHash(","createHash","hash",nstatus="partial")
add("runtime-guard-not-protection", PREFIX+"if (enabled) c."+M+"sign(null,data,key);","if (enabled) foreign."+M+"sign(null,data,key);","sign","sign")
add("privileged-binding-not-owner", "const k=require('internal/crypto/ml_kem');k."+M+"mlKemEncapsulate(key);","const k=internalBinding('crypto');k."+M+"mlKemEncapsulate(key);","mlKemEncapsulate","kem",lex="unresolved",nstatus="partial")
add("same-alias-different-owner-typed","import {createHmac as signer} from 'node:crypto'; const k:string='x'; "+M+"signer('sha256',k);","declare const signer:any;const k:string='x';"+M+"signer('sha256',k);","signer","hmac",language="typescript")

# Deliberately distinct ambiguity controls. All have a target but no authenticated/runtime
# evidence. A static operation may remain supportable even when installed identity is unknown.
unknown=[]
def U(name, src, token, k=None, lex="unresolved", language="javascript", status=None, reason="No independent runtime or installed-provenance evidence."):
    unknown.append({"id":f"JU-{len(unknown)+1:03d}","scenario":name,"reason":reason,"input":target(src,token,k,lex,bool(k),False,None,language,status)})
U("ambient-crypto","crypto."+M+"createHash('sha256');","createHash")
U("ambient-webcrypto","crypto.subtle."+M+"digest(algorithm,data);","digest")
U("untrusted-package-owner","const c=require(packageName);c."+M+"randomInt(9);","randomInt")
U("runtime-import-dynamic","import(which).then(m=>m."+M+"createHmac('sha256',key));","createHmac")
U("computed-selector","const c=require('crypto');c["+M+"name]('sha256');","name")
U("privileged-ambient","const m=internalBinding('crypto');m."+M+"mlKemDecapsulate(key,cipher);","mlKemDecapsulate",status="partial")
U("provider-not-runtime",PREFIX+"c."+M+"randomUUID();","randomUUID","bytes","public")
U("caller-not-installed",CJS+"function library(){c."+M+"createHash('sha256')}","createHash","hash","possible")
U("unknown-digest",CJS+"c."+M+"createHash(dynamic);","createHash","hashdyn","public")
U("unknown-hmac",CJS+"c."+M+"createHmac(dynamic,key);","createHmac","hmacdyn","public")
U("dek-runtime-not-proved",PREFIX+"c."+M+"generateKeyPair(algorithm,opts,cb);","generateKeyPair","keygen","public")
U("configuration-not-effective","const f=require('internal/crypto/util');f."+M+"normalizeAlgorithm(a,'sign');","normalizeAlgorithm","norm")
U("decoding-not-validation","const j=require('jws');j."+M+"decode(value);","decode","decode")
U("unknown-local-reexport","import {work} from './missing.js'; "+M+"work(value);","work")
U("call-after-opaque-escape",CJS+"mutate(c);c."+M+"createHash('sha256');","createHash")
U("captured-late-binding",CJS+"const f=()=>c.createHash; c.createHash=unknown; "+M+"f()('sha256');","f")
U("loop-rebound-alias",CJS+"let a=c;for(a of modules){};a."+M+"randomUUID();","randomUUID")
U("unknown-conditional-package","const c=cond?require('crypto'):require('other');c."+M+"createHash('sha256');","createHash")
U("opaque-typed-return","declare function load():typeof import('crypto');load()."+M+"randomInt(5);","randomInt",language="typescript")
U("type-only-namespace","import type * as c from 'crypto';c."+M+"randomBytes(5);","randomBytes",language="typescript")
U("unavailable-source-map","//# sourceMappingURL=not-supplied.map\nfunction wrapper(){return "+M+"op(value)}","op")
U("runtime-callback-unknown","items.map(x=>x."+M+"sign(data,key));","sign")
U("same-name-unrelated-string","const s='node:crypto';obj."+M+"randomBytes(5);","randomBytes")
U("new-digest-not-call","class Digest{};const a=new "+M+"Digest();","Digest")
U("namespace-overwrite",CJS+"Reflect.set(c,'randomInt',alt);c."+M+"randomInt(4);","randomInt")
U("dynamic-context-method","const x=unknownFactory();x."+M+"digest();","digest")
U("possible-optional-call",PREFIX+"c?."+M+"createHash('sha256');","createHash")
U("callback-prepared-not-invoked",PREFIX+"queue(c."+M+"randomUUID);","randomUUID")
U("opaque-receiver",PREFIX+"const h=c.createHmac('sha256',k);foo(h);h."+M+"update(data);","update")
U("parse-limited",PREFIX+"c."+M+"randomFill(","randomFill",status="partial")
U("source-identity-no-ownership",PREFIX+"c."+M+"timingSafeEqual(a,b);","timingSafeEqual","cmp","public",reason="Content hash establishes bytes, not package ownership or deployed protection.")
U("generic-signature-family",PREFIX+"c."+M+"verify(null,data,key,sig);","verify","verify","public")

assert len(pairs)>=100,len(pairs)
assert len(unknown)>=30,len(unknown)
def key(v):
    return json.dumps([v["path"],v["source"],v["depends"]],sort_keys=True)
allinputs=[r[x] for r in pairs for x in ("positive","negative")]+[r["input"] for r in unknown]
# Distinct pairs are semantic contrasts, not merely different filenames or whitespace.
assert len({(key(r["positive"]),key(r["negative"])) for r in pairs})==len(pairs)
plan={"version":1,"exposure":"Authored from synthetic source semantics before scanner replay, no matcher implementation or revised predictions inspected. Known prior metrics are in the assignment. Not human review.",
      "criteria":{"source":"Exact selector and source-visible operation, generic family when dynamic, role distinct; possible lexical request is not authenticated binding. Unrelated outer calls do not match a nested selector.","lexical":"public and public-receiver require independent evidence; possible means only source support expected, no specific lexical proof mandated; unresolved never authenticates runtime.",
                  "project":"All source pairs evaluated in isolated/project; only marked project graph routes are expected absent in isolated. Negative with supported different role/family remains a real observation; no synthetic complete-negative census.","runtime":"Always unmeasured; digest equality cannot establish ownership."},
      "pairs":pairs,"unknown":unknown,
      "distinctPairs":len(pairs),"distinctInputBundles":len(set(map(key,allinputs))),"inputPlacements":len(allinputs)}
out=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).with_name("jsbench-challenge-plan.json")
out.write_text(json.dumps(plan,ensure_ascii=False,sort_keys=True,indent=2)+"\n",encoding="utf8",newline="\n")
print(json.dumps({"pairs":len(pairs),"unknown":len(unknown),"distinctInputBundles":plan["distinctInputBundles"],"sha256":hashlib.sha256(out.read_bytes()).hexdigest()}))

#!/usr/bin/env python3
"""Independent synthetic source-only ConfigProof challenge. No detector or labels read."""
import json, hashlib, re, pathlib, sys
from collections import Counter

MARKER = re.compile(r'«(/?)(call|sel|cfg|key|val)»')
def unmark(s):
    parts=[]; spans={}; opens={}; last=0; pos=0
    for m in MARKER.finditer(s):
        p=s[last:m.start()]; parts.append(p); pos+=len(p)
        closing,k=m.groups()
        if closing:
            spans[k]=[opens.pop(k),pos]
        else:
            if k in opens: raise ValueError(k)
            opens[k]=pos
        last=m.end()
    parts.append(s[last:])
    assert not opens and {'call','sel'} <= spans.keys()
    return ''.join(parts),spans

def mark(tag,s): return f'«{tag}»{s}«/{tag}»'
def call(receiver, name, args):
    return mark('call', receiver+mark('sel',name)+'('+args+')')
def field(key,value):
    return mark('cfg',mark('key',key)+': '+mark('val',value))
def arg(value): return mark('cfg',mark('val',value))

pairs=[]; amb=[]
def fixture(source, language, expected, deps=None):
    code,spans=unmark(source); return {'language':language,'source':code,'sourceSha256':hashlib.sha256(code.encode()).hexdigest(),'spans':spans,'expected':expected,'dependencies':deps or {}}
def paired(family, feature, positive, negative, category, relation, lang='javascript', deps=None, negdeps=None, target='exact'):
    id=f'CP-{len(pairs)+1:03}'
    pairs.append({'id':id,'family':family,'feature':feature,'category':category,'relation':relation,'target':target,
        'positive':fixture(positive,lang,'visible',deps),'negative':fixture(negative,lang,'withhold',negdeps)})
def ambiguous(family,feature,code,category,relation,lang='javascript',deps=None):
    amb.append({'id':f'CA-{len(amb)+1:03}','family':family,'feature':feature,'category':category,'relation':relation,'case':fixture(code,lang,'withhold',deps)})

# The positive and negative modules contain the same complete API expression and comments.
# Each row is a distinct operation/slot, not a case-insensitive spelling variation.
node_slot=[
('createHash','algorithm-selector',0,["'sha256'"]),
('createHmac','hash-selector',0,["'sha384'","opaqueKey"]),
('createSign','algorithm-selector',0,["'RSA-SHA256'"]),
('createVerify','algorithm-selector',0,["'RSA-SHA384'"]),
('createCipheriv','algorithm-selector',0,["'aes-256-gcm'","key","iv"]),
('createCipheriv','iv',2,["'aes-128-cbc'","key","iv"]),
('createDecipheriv','algorithm-selector',0,["'aes-192-cbc'","key","iv"]),
('createDecipheriv','iv',2,["'aes-256-gcm'","key","iv"]),
('createSecretKey','key-format',1,["material","'hex'"]),
('pbkdf2Sync','iterations',2,["password","salt","310000","32","'sha256'"]),
('pbkdf2Sync','key-length',3,["password","salt","310001","48","'sha512'"]),
('pbkdf2Sync','hash-selector',4,["password","salt","310002","32","'sha384'"]),
('pbkdf2','iterations',2,["password","salt","310003","32","'sha256'","done"]),
('pbkdf2','key-length',3,["password","salt","310004","64","'sha256'","done"]),
('pbkdf2','hash-selector',4,["password","salt","310005","32","'sha512'","done"]),
('scryptSync','key-length',2,["password","salt","48"]),
('scrypt','key-length',2,["password","salt","64","done"]),
('generateKeyPairSync','algorithm-selector',0,["'rsa'","{}"]),
('generateKeyPair','algorithm-selector',0,["'ec'","{}","done"]),
('generateKeySync','algorithm-selector',0,["'aes'","{}"]),
('generateKey','algorithm-selector',0,["'hmac'","{}","done"]),
('hkdfSync','hash-selector',0,["'sha256'","ikm","salt","info","32"]),
('hkdfSync','key-length',4,["'sha384'","ikm","salt","info","48"]),
('hkdf','hash-selector',0,["'sha512'","ikm","salt","info","64","done"]),
('hkdf','key-length',4,["'sha256'","ikm","salt","info","16","done"]),
('sign','algorithm-selector',0,["'sha256'","data","key"]),
('verify','algorithm-selector',0,["'sha384'","data","key","signature"]),
('randomBytes','key-length',0,["48"]), # length syntax, no claim it is a generated key
('randomFillSync','other-option',2,["buf","0","16"]),
('createECDH','curve',0,["'prime256v1'"]),
('createDiffieHellman','key-length',0,["2048"]),
('getDiffieHellman','algorithm-selector',0,["'modp14'"]),
]
for i,(api,cat,slot,args) in enumerate(node_slot):
    args=list(args);args[slot]=arg(args[slot]);expr=call('c.',api,', '.join(args))
    # A namespace replacement keeps the call and arguments byte-for-byte.
    if i%2:
        yes="import * as c from 'node:crypto';";no="import * as c from 'local-lookalike';";lang='typescript'
    else:
        yes="const c = require('node:crypto');";no="const c = require('local-lookalike');";lang='javascript'
    comment='// inert configuration syntax; no runtime evidence\n'
    paired('public-argument',f'{api}:slot-{slot}',yes+'\n'+comment+expr+';',no+'\n'+comment+expr+';',cat,'argument',lang)

# Literal configuration fields in supported call positions. Scope and exact field not inferred from key alone.
web=[
('encrypt','algorithm-selector','name',"'AES-GCM'","key, plaintext"),
('encrypt','iv','iv',"iv","key, plaintext"),
('encrypt','tag-length','tagLength',"96","key, plaintext"),
('encrypt','other-option','additionalData',"aad","key, plaintext"),
('decrypt','iv','iv',"iv","key, ciphertext"),
('decrypt','tag-length','tagLength',"128","key, ciphertext"),
('decrypt','other-option','additionalData',"aad","key, ciphertext"),
('encrypt','nonce','counter',"counter","key, plaintext"),
('encrypt','key-length','length',"64","key, plaintext"),
('sign','salt-length','saltLength',"32","key, data"),
('verify','salt-length','saltLength',"48","key, signature, data"),
('sign','hash-selector','hash',"'SHA-384'","key, data"),
('verify','hash-selector','hash',"'SHA-256'","key, signature, data"),
('generateKey','key-length','length',"256","true, ['encrypt']"),
('generateKey','hash-selector','hash',"'SHA-512'","true, ['sign']"),
('generateKey','curve','namedCurve',"'P-384'","true, ['deriveBits']"),
('generateKey','key-length','modulusLength',"3072","false, ['sign']"),
('generateKey','other-option','publicExponent',"exp","true, ['verify']"),
('deriveBits','iterations','iterations',"92000","key, 256"),
('deriveBits','hash-selector','hash',"'SHA-384'","key, 256"),
('deriveBits','salt-length','salt',"salt","key, 256"),
('deriveBits','other-option','info',"info","key, 256"),
('deriveKey','iterations','iterations',"150000","key, target, false, ['encrypt']"),
('deriveKey','other-option','public',"peer","key, target, false, ['deriveKey']"),
('importKey','hash-selector','hash',"'SHA-256'","true, ['verify']"),
('importKey','curve','namedCurve',"'P-256'","false, ['deriveBits']"),
('unwrapKey','iv','iv',"iv","target, false, ['decrypt']"),
('wrapKey','iv','iv',"iv",""),
]
for i,(api,cat,key,val,tail) in enumerate(web):
    algorithm={
        'length': "'AES-CTR'" if api=='encrypt' else "'AES-GCM'",
        'counter': "'AES-CTR'",'saltLength':"'RSA-PSS'",'namedCurve':"'ECDH'",
        'modulusLength':"'RSA-PSS'",'publicExponent':"'RSA-PSS'",'iterations':"'PBKDF2'",
        'salt':"'HKDF'",'info':"'HKDF'",'public':"'ECDH'"
    }.get(key,("'PBKDF2'" if api=='deriveBits' else "'HMAC'") if key=='hash' else "'AES-GCM'")
    if key=='name': algorithm=None
    option='{'+((f'name: {algorithm}, ') if algorithm else '')+field(key,val)+'}'
    if api=='importKey': args="'raw', material, "+option+', '+tail
    elif api=='unwrapKey': args="'raw', wrapped, key, "+option+', '+tail
    elif api=='wrapKey': args="'raw', wrapped, key, "+option
    else: args=option+(', '+tail if tail else '')
    yes="import { webcrypto as wc } from 'node:crypto';\n"
    no="import { webcrypto as wc } from 'local-lookalike';\n"
    code=call('wc.subtle.',api,args)+';'
    paired('webcrypto-field',f'{api}:{key}',yes+code,no+code,cat,'object-field', 'typescript' if i%2 else 'javascript')
# JWT and Node option objects: explicitly static fields, not proof of effective settings/deployed protection.
options=[
('jsonwebtoken','verify','algorithms',"['RS256']", 'jwt-algorithm-allowlist', "'token', key, ", ''),
('jsonwebtoken','verify','issuer',"'issuer'", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','audience',"'audience'", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','ignoreExpiration',"false", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','ignoreNotBefore',"true", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','clockTolerance',"10", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','maxAge',"'10m'", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','subject',"'sub'", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','verify','jwtid',"'id'", 'jwt-validation-option', "token, key, ", ''),
('jsonwebtoken','sign','algorithm',"'RS256'",'algorithm-selector',"payload, key, ",''),
('jsonwebtoken','sign','expiresIn',"'2h'",'jwt-validation-option',"payload, key, ",''),
('jose','jwtVerify','algorithms',"['ES256']", 'jwt-algorithm-allowlist', "token, key, ", ''),
('jose','jwtVerify','issuer',"'issuer'", 'jwt-validation-option', "token, key, ", ''),
('jose','jwtVerify','audience',"'audience'", 'jwt-validation-option', "token, key, ", ''),
('jose','jwtVerify','requiredClaims',"['iat']", 'jwt-validation-option', "token, key, ", ''),
('jose','jwtVerify','clockTolerance',"12", 'jwt-validation-option', "token, key, ", ''),
('node:crypto','createCipheriv','authTagLength',"12",'tag-length',"'aes-256-gcm', key, iv, ",''),
('node:crypto','createDecipheriv','authTagLength',"16",'tag-length',"'aes-256-gcm', key, iv, ",''),
('node:crypto','generateKeyPairSync','modulusLength',"3072",'key-length',"'rsa', ",''),
('node:crypto','generateKeyPairSync','publicExponent',"65537",'other-option',"'rsa', ",''),
('node:crypto','generateKeyPairSync','namedCurve',"'secp384r1'",'curve',"'ec', ",''),
('node:crypto','generateKeySync','length',"256",'key-length',"'aes', ",''),
('node:crypto','scryptSync','N',"16384",'iterations',"p,s,32, ",''),
('node:crypto','scryptSync','r',"8",'other-option',"p,s,32, ",''),
('node:crypto','scryptSync','p',"2",'other-option',"p,s,32, ",''),
('node:crypto','scryptSync','maxmem',"33554432",'other-option',"p,s,32, ",''),
('node:crypto','createPublicKey','format',"'pem'",'key-format','', ''),
('node:crypto','createPrivateKey','type',"'pkcs8'",'key-format','', ''),
('node:crypto','publicEncrypt','padding',"paddingValue",'padding','', ', data'),
('node:crypto','privateDecrypt','oaepHash',"'sha256'",'hash-selector','', ', data'),
]
for i,(module,api,key,val,cat,pre,post) in enumerate(options):
    obj='{'+field(key,val)+'}'
    expr=call('client.',api,pre+obj+post)
    yes=f"import * as client from '{module}';\n";no="import * as client from 'local-lookalike';\n"
    paired('public-option',f'{module}:{api}:{key}',yes+expr+';',no+expr+';',cat,'object-field','typescript' if i%2 else 'javascript')

# Compositional controls where identical keywords are preserved but the selected syntax is obscured.
# Each pair changes a different proof condition, with unique semantic axis (not line/quote variant).
compositions=[
('spread-before-v-after','{...unknown, @FIELD@}','{@FIELD@, ...unknown}', ''),
('known-spread-v-conflicting-dynamic','{...base, @FIELD@}','{@FIELD@, ...unknown}', 'const base={unrelated:true};\n'),
('duplicate-before-v-after','{name: opaque, @FIELD@}','{@FIELD@, [dynamic]: opaque}', ''),
('literal-computed-v-dynamic','{[k]: @VALUE@}','{[k]: @VALUE@}', "const k = @KEY@;\n", "let k = getKey();\n"),
('array-callback-v-object','{@FIELD@}','{...build({@FIELD@})}', ''),
('getter-neighbor-v-getter-target','{@FIELD@, ordinary: 1}','{get @KEYBARE@(){return @VALUE@}}',''),
('nested-local-v-opaque-forward','{@FIELD@}','proxy({@FIELD@})',''),
('safe-constant-computed-v-shadowed-key','{[k]: @VALUE@}','{[k]: @VALUE@}', "const k = @KEY@;\n", "let k = @KEY@; k = opaque;\n"),
]
# Generate additional distinct composition mechanisms once or across distinct configuration semantics.
fields=[('generateKey','length','256','key-length',"true, ['encrypt']"),
        ('deriveBits','iterations','100000','iterations','key, 256'),
        ('sign','saltLength','32','salt-length','key, data'),
        ('encrypt','tagLength','96','tag-length','key, data'),
        ('generateKey','namedCurve',"'P-256'",'curve',"false, ['deriveBits']")]
# 8 proof axes × 5 different operation/category pairings (40 pairs), independently labeled.
for axis,*rest in compositions:
    posobj,negobj,preamble,*other = rest
    for api,key,val,cat,tail in fields:
        # Some negative targets legitimately carry visible declaration syntax; expected withhold
        # applies to selected call-argument fact, not every occurrence of the same key.
        def expand(template):
            return template.replace('@FIELD@',field(key,val)).replace('@VALUE@',mark('cfg',mark('val',val))).replace('@KEYBARE@',key).replace('@KEY@',repr(key))
        def header(t):
            return t.replace('@KEY@',repr(key))
        imp="import {webcrypto as wc} from 'node:crypto';\n"
        p=imp+header(preamble)+call('wc.subtle.',api,expand(posobj)+', '+tail)+';'
        n=imp+header(other[0] if other else preamble)+call('wc.subtle.',api,expand(negobj)+', '+tail)+';'
        paired('composition',f'{axis}:{api}:{key}',p,n,cat,'object-field','typescript')

# Authority contrasts: semantically different binding mistakes or graph boundaries.
for i,(feature,yes,no,receiver,api,args,deps,ndeps) in enumerate([
('esm-named-alias',"import {createHash as h} from 'node:crypto';\n","import {createHash as h} from 'local-lookalike';\n",'','h',["'sha256'"],{},{}),
('cjs-destructure-alias',"const {createHash:h}=require('crypto');\n","const {createHash:h}=require('local-lookalike');\n",'','h',["'sha256'"],{},{}),
('cjs-namespace-shadow',"const c=require('crypto');\n{\n","const c=require('crypto');\n{ const c = opaque;\n",'c.','createHash',["'sha256'"],{},{}),
('block-hoist-shadow',"import * as c from 'node:crypto';\n{\n","import * as c from 'node:crypto';\n{ let c;\n",'c.','createHash',["'sha256'"],{},{}),
('require-shadow',"const c=require('crypto');\n","const require = fakeRequire; const c=require('crypto');\n",'c.','createHash',["'sha256'"],{},{}),
('optional-public-call',"import * as c from 'node:crypto';\n","import * as c from 'local-lookalike';\n",'c?.','createHash',["'sha256'"],{},{}),
('ts-non-null-assertion',"import * as c from 'node:crypto';\n","import * as c from 'local-lookalike';\n",'c!.','createHash',["'sha256'"],{},{}),
('async-wrapper',"import * as c from 'node:crypto';\nasync function f(){return await ","import * as c from 'local-lookalike';\nasync function f(){return await ",'c.','createHash',["'sha256'"],{},{}),
('nested-call',"import * as c from 'node:crypto';\nouter(","import * as c from 'local-lookalike';\nouter(",'c.','createHash',["'sha256'"],{},{}),
('rooted-reexport',"import {h} from './provider.js';\n","import {h} from './provider.js';\n",'','h',["'sha256'"],{'provider.js':"export {createHash as h} from 'node:crypto';"}, {'provider.js':"export {createHash as h} from 'local-lookalike';"}),
('rooted-forward',"import * as c from './provider.js';\n","import * as c from './provider.js';\n",'c.','createHash',["'sha256'"],{'provider.js':"export {createHash} from 'node:crypto';"}, {'provider.js':"export {createHash} from './provider.js';"}),
('module-replacement',"import {h} from './provider.js';\n","import {h} from './provider.js';\n",'','h',["'sha256'"],{'provider.js':"import {createHash as h} from 'node:crypto'; export {h};"}, {'provider.js':"export let h=unknown; h=replacement;"}),
('lexical-capture',"import * as c from 'node:crypto';\nconst f=()=>",'const c=opaque;\nconst f=()=>','c.','createHash',["'sha256'"],{},{}),
('literal-selector-computed',"import * as c from 'node:crypto';\n","import * as c from 'local-lookalike';\n",'c.','createHash',["'sha384'"],{},{}),
('utf8-astral-prefix',"// emoji 🐍 and é\nconst c=require('crypto');\n","// emoji 🐍 and é\nconst c=require('lookalike');\n",'c.','createHash',["'sha256'"],{},{}),
('bom-crlf-tabs',"\ufeffimport * as c from 'node:crypto';\r\n\t","\ufeffimport * as c from 'lookalike';\r\n\t",'c.','createHash',["'sha512'"],{},{}),
]):
    suffix='}' if feature in ('cjs-namespace-shadow','block-hoist-shadow','async-wrapper') else ')' if feature=='nested-call' else ''
    expr=call(receiver,api,arg(args[0]))
    paired('authority',feature,yes+expr+suffix+';',no+expr+suffix+';','algorithm-selector','argument','typescript' if i in (6, 9, 10, 11) else 'javascript',deps,ndeps)

# Opaque configuration forwarding, mutation, and runtime boundaries: target call remains,
# no proof is expected about the effective option from the targeted field.
ambiguities=[
('unknown-spread-after','{length: 128, ...opaque}', ''),
('unknown-pre-spread-getter','{...opaque, length: 128}', ''),
('computed-dynamic-key','{[dynamicKey]: 128}', ''),
('getter','{get length(){return 128}}',''),
('setter','{set length(x){consume(x)}}',''),
('proxy','new Proxy({length:128}, handler)',''),
('object-method','{length(){return 128}}',''),
('opaque-return','build({length:128})',''),
('opaque-map','Object.fromEntries(entries)',''),
('opaque-freeze','Object.freeze({...opaque})',''),
('mutate-before','o','const o={length:128}; o.length=opaque;\n'),
('mutate-through-alias','o','const o={length:128}; const alias=o; alias.length=opaque;\n'),
('escape-before','o','const o={length:128}; unknown(o);\n'),
('dynamic-destructure-default','o','const { o = {length:128} } = unknown;\n'),
('await-escape','o','const o={length:128}; await escape(o);\n'),
('callback-escape','o','const o={length:128}; schedule(()=>{ o.length=opaque; });\n'),
('reflect-set','o','const o={length:128}; Reflect.set(o, selector, 128);\n'),
('delete-unknown','o','const o={length:128}; delete o[selector];\n'),
('object-assign-unknown','o','const o={length:128}; Object.assign(o, opaque);\n'),
('conditional-config','cond ? {length:128} : opaque',''),
('logical-config','opaque || {length:128}',''),
('write-after-capture-closure','o','const o={length:128}; function change(){ o.length=opaque }; register(change);\n'),
('loop-capture','o','const o={length:128}; for(const k of keys) o[k]=opaque;\n'),
('spread-cycle','o','const o={length:128}; o.self=o; mystery(o);\n'),
('accessor-spread','{...o}','const o={get length(){return unknown()}};\n'),
]
for feature,obj,prefix in ambiguities:
    code="import {webcrypto as wc} from 'node:crypto';\n"+prefix+call('wc.subtle.','generateKey',mark('cfg',obj)+", false, ['encrypt']")+';'
    ambiguous('opaque-options',feature,code,'key-length','object-field','typescript')
for feature,header, receiver,api,deps in [
('shadowed-webcrypto',"import {webcrypto as wc} from 'node:crypto';\n{const wc=opaque;",'wc.subtle.','generateKey',{}),
('dynamic-import',"const wc=await import(moduleName);\n",'wc.subtle.','generateKey',{}),
('shadowed-require',"const require=fake; const wc=require('crypto');\n",'wc.webcrypto.subtle.','generateKey',{}),
('indirect-require',"const load=require; const c=load(name);\n",'c.webcrypto.subtle.','generateKey',{}),
('fake-package',"import {webcrypto as wc} from './crypto.js';\n",'wc.subtle.','generateKey',{'crypto.js':"export const webcrypto=opaque;"}),
('cycle-reexport',"import {webcrypto as wc} from './a.js';\n",'wc.subtle.','generateKey',{'a.js':"export {webcrypto} from './b.js';",'b.js':"export {webcrypto} from './a.js';"}),
('opaque-package-reexport',"import {wc} from './a.js';\n",'wc.subtle.','generateKey',{'a.js':"export const wc=unknown();"}),
('dynamic-selector',"import * as c from 'node:crypto'; const name=select();\n",'c[name].','call',{}),
('alias-reassign',"import * as c from 'node:crypto'; let wc=c.webcrypto; wc=opaque;\n",'wc.subtle.','generateKey',{}),
('parameter-shadow',"import {webcrypto as wc} from 'node:crypto'; function f(wc){",'wc.subtle.','generateKey',{}),
('destructured-default-module',"const {webcrypto:wc=opaque}=unknown;\n",'wc.subtle.','generateKey',{}),
('caller-provider',"function f(wc){",'wc.subtle.','generateKey',{}),
('bound-opaque',"const make=opaque.bind(null);\n",'make().subtle.','generateKey',{}),
('method-escape',"import {webcrypto as wc} from 'node:crypto'; const gen=wc.subtle.generateKey; mutable(gen);\n",'','gen',{}),
('unresolved-property-read',"const c={subtle:opaque};\n",'c.subtle.','generateKey',{}),
('internal-binding',"const wc=internalBinding('crypto');\n",'wc.subtle.','generateKey',{}),
('proxy-receiver',"import {webcrypto} from 'node:crypto'; const wc=new Proxy(webcrypto,handler);\n",'wc.subtle.','generateKey',{}),
('partial-parser',"import {webcrypto as wc} from 'node:crypto'; function {\n",'wc.subtle.','generateKey',{}),
]:
    suffix='}' if header.endswith('{') or feature=='shadowed-webcrypto' else ''
    code=header+call(receiver,api,mark('cfg','{length:128}')+", false, ['encrypt']")+';'+suffix
    ambiguous('opaque-authority',feature,code,'key-length','object-field','typescript',deps)
assert len(pairs)>=130 and len(amb)>=40
# Each feature ID is distinct and fixture identities are source and dependency bundle, not names.
all_features=[(p['family'],p['feature']) for p in pairs]+[(p['family'],p['feature']) for p in amb]
assert len(all_features)==len(set(all_features))
fixtures=[p[k] for p in pairs for k in ('positive','negative')]+[p['case'] for p in amb]
def bundle(f): return hashlib.sha256(json.dumps([f['source'],f['dependencies']],sort_keys=True,ensure_ascii=False).encode()).hexdigest()
unique=len({bundle(f) for f in fixtures})
plan={'version':1,'description':'Source-first synthetic contrasts; positive source syntax proposed, not guaranteed API/runtime support. Negative only target configuration hypothesis; unrelated observations allowed.','pairs':pairs,'ambiguous':amb,'counts':{'pairs':len(pairs),'ambiguous':len(amb),'fixtures':len(fixtures),'uniqueBundles':unique,'uniqueFeatureAxes':len(set(all_features))}}
output=pathlib.Path(sys.argv[1]);output.write_bytes((json.dumps(plan,sort_keys=True,ensure_ascii=False,indent=1)+'\n').encode('utf8'))
print(json.dumps(plan['counts'],sort_keys=True));print(hashlib.sha256(output.read_bytes()).hexdigest())

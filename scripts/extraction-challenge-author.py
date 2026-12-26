"""Authored inert development challenge, source-first independent expectations.
No product import, prediction read, benchmark labels, or external sources.
"""
import json, pathlib, hashlib, collections
P=pathlib.Path
sha=lambda b:hashlib.sha256(b).hexdigest()
cases=[]
pairs=[]
def add(case_id, pair_id, lang, scenario, polarity, marked, expected, path=None, extra=None, variant='semantic'):
    assert marked.count('⟦')==marked.count('⟧')==1
    before, rest=marked.split('⟦'); target, after=rest.split('⟧')
    assert target
    source=before+target+after
    row=dict(id=case_id,pair=pair_id,language=lang,scenario=scenario,polarity=polarity,variant=variant,
             path=path or f'{case_id}'+{'python':'.py','javascript':'.js','typescript':'.ts'}[lang],source=source,
             sha256=sha(source.encode()),start=len(before),end=len(before)+len(target),expected=expected)
    if extra: row['extra']=extra
    cases.append(row)
def pair(lang,scenario,pos,neg,provider,family,operation,selector=None,role=None,variant='semantic',path=None,negative_path=None,extra=None,neg_extra=None,project_only=False):
    pair_id=f'EX-{len(pairs)+1:03d}'
    pairs.append(pair_id)
    exp=dict(provider=provider,family=family,operation=operation,evidenceTier='source-only')
    if selector:
        target=pos.split('⟦')[1].split('⟧')[0]
        # Selector may be repeated e.g. h in an argument; lexical first index by construction.
        i=target.index(selector);exp.update(selectorStart=len(pos.split('⟦')[0])+i,selectorEnd=len(pos.split('⟦')[0])+i+len(selector))
    if role: exp['role']=role
    if project_only: exp['projectOnly']=True
    add(pair_id+'P',pair_id,lang,scenario,'positive',pos,exp,path,extra,variant)
    add(pair_id+'N',pair_id,lang,scenario,'negative',neg,{},negative_path,neg_extra,variant)
def py(scenario,pos,neg,provider,family,operation,sel=None,role=None,**kw):
    pair('python',scenario,pos,neg,provider,family,operation,sel,role,**kw)
def js(scenario,pos,neg,provider,family,operation,sel=None,role=None,**kw):
    pair('javascript',scenario,pos,neg,provider,family,operation,sel,role,**kw)
def ts(scenario,pos,neg,provider,family,operation,sel=None,role=None,**kw):
    pair('typescript',scenario,pos,neg,provider,family,operation,sel,role,**kw)
# Each pair has one source-proven target, one different authority failure at the
# corresponding syntax. Existing APIs plus bounded data-flow expectations.
py('direct-from alias with default argument shadow', 'from secrets import token_hex as issue\ndef f(n=8):\n return ⟦issue(n)⟧\n', 'from secrets import token_hex as issue\ndef f(issue=local):\n return ⟦issue(8)⟧\n','secrets','CSPRNG','randomness','issue')
py('namespace alias versus local from-import', 'import secrets as generator\nx=⟦generator.randbits(31)⟧\n','import local.secrets as generator\nx=⟦generator.randbits(31)⟧\n','secrets','CSPRNG','randomness','generator.randbits')
py('qualified OS import versus comment decoy','import os as platform_api\nx=⟦platform_api.urandom(27)⟧\n','# import os as platform_api\nplatform_api=get_fake()\nx=⟦platform_api.urandom(27)⟧\n','os','CSPRNG','randomness','platform_api.urandom')
py('Django direct API alias versus comprehension binding','from django.utils.crypto import get_random_string as rng\nx=⟦rng(12)⟧\n','from django.utils.crypto import get_random_string as rng\nx=[⟦rng(12)⟧ for rng in local]\n','django.utils.crypto','CSPRNG','randomness','rng')
py('Django comparator versus unrelated class method','from django.utils import crypto as d\nx=⟦d.constant_time_compare(a,b)⟧\n','class Decoy:\n def constant_time_compare(self,a,b): return a==b\nd=Decoy()\nx=⟦d.constant_time_compare(a,b)⟧\n','django.utils.crypto','constant-time-comparison','comparison','d.constant_time_compare')
py('Django salt MAC versus import namesake','from django.utils.crypto import salted_hmac as mac\nx=⟦mac(salt,text,algorithm=algorithm)⟧\n','from project.crypto import salted_hmac as mac\nx=⟦mac(salt,text,algorithm=algorithm)⟧\n','django.utils.crypto','HMAC','mac','mac')
py('Django PBKDF2 versus assignment rebind','from django.utils.crypto import pbkdf2 as slow\nx=⟦slow(p,s,n)⟧\n','from django.utils.crypto import pbkdf2 as slow\nslow=local\nx=⟦slow(p,s,n)⟧\n','django.utils.crypto','PBKDF2','kdf','slow')
py('Django signing encode versus wrong module','from django.core import signing as sg\nx=⟦sg.dumps(value)⟧\n','from local.core import signing as sg\nx=⟦sg.dumps(value)⟧\n','django.core.signing','HMAC','signing','sg.dumps')
py('Django signing decode versus star-import override','from django.core.signing import loads as unpack\nx=⟦unpack(blob)⟧\n','from django.core.signing import loads as unpack\nfrom local import *\nx=⟦unpack(blob)⟧\n','django.core.signing','HMAC','verification','unpack')
py('password generation versus local named function','from django.contrib.auth.hashers import make_password as create\nx=⟦create(password)⟧\n','def create(password): return password\nx=⟦create(password)⟧\n','django.contrib.auth.hashers','password-hash','password-hashing','create')
py('password verification versus parameter','from django.contrib.auth.hashers import check_password as check\ndef f(p,encoded):\n return ⟦check(p,encoded)⟧\n','from django.contrib.auth.hashers import check_password as check\ndef f(p,encoded,check):\n return ⟦check(p,encoded)⟧\n','django.contrib.auth.hashers','password-hash','password-verification','check')
py('hashlib constructor via function return alias versus decorated substitution','import hashlib as digest\ndef factory():\n return digest.sha384\nx=⟦factory()(payload)⟧\n','import hashlib as digest\n@replace\ndef factory():\n return digest.sha384\nx=⟦factory()(payload)⟧\n','hashlib','SHA-384','digest','factory()')
py('two-step callable alias versus conflicting conditional binding','from hashlib import sha3_256 as orig\nmake=orig\nx=⟦make(msg)⟧\n','from hashlib import sha3_256 as orig\nmake=orig if flag else other\nx=⟦make(msg)⟧\n','hashlib','SHA3-256','digest','make')
py('short circuit explicit syntax versus parameter collision','import hashlib as h\nx=flag and ⟦h.sha3_384(msg)⟧\n','import hashlib as h\ndef f(h):\n return flag and ⟦h.sha3_384(msg)⟧\n','hashlib','SHA3-384','digest','h.sha3_384')
py('named digest selector versus owner mutation','from hashlib import new as create\nx=⟦create(name="sha224",data=payload)⟧\n','import hashlib as h\nh.new=custom\nx=⟦h.new(name="sha224",data=payload)⟧\n','hashlib','SHA-224','digest','create')
py('BLAKE2b finalizer on local receiver versus overwritten receiver','from hashlib import blake2b\nobj=blake2b(data)\nx=⟦obj.hexdigest()⟧\n','from hashlib import blake2b\nobj=blake2b(data)\nobj=custom()\nx=⟦obj.hexdigest()⟧\n','hashlib','BLAKE2b','digest','obj.hexdigest')
py('direct chained SHA1 finalization versus fake constructor','from hashlib import sha1 as build\nx=⟦build(data).digest()⟧\n','from local import sha1 as build\nx=⟦build(data).digest()⟧\n','hashlib','SHA-1','digest','build(data).digest')
py('digest update after unrelated opaque receiver escape versus same receiver escape','import hashlib as h\na=h.sha256()\nb=h.sha256()\nopaque(b)\n⟦a.update(chunk)⟧\n','import hashlib as h\na=h.sha256()\nb=a\nopaque(b)\n⟦a.update(chunk)⟧\n','hashlib','SHA-256','digest','a.update')
py('HMAC digest literal versus local wrong module','import hmac as hm\nx=⟦hm.digest(secret,msg,"sha512")⟧\n','import project.hmac as hm\nx=⟦hm.digest(secret,msg,"sha512")⟧\n','hmac','HMAC-SHA512','mac','hm.digest')
py('HMAC constructor digest callable versus spoofed owner','import hmac,hashlib\nx=⟦hmac.new(key,msg,hashlib.sha384)⟧\n','import hashlib\nfrom custom import hmac\nx=⟦hmac.new(key,msg,hashlib.sha384)⟧\n','hmac','HMAC-SHA384','mac','hmac.new')
py('HMAC comparison alias versus fake protocol method','from hmac import compare_digest as equal\nx=⟦equal(x1,x2)⟧\n','from utilities import compare_digest as equal\nx=⟦equal(x1,x2)⟧\n','hmac','constant-time-comparison','comparison','equal')
py('PBKDF2 known function alias versus conditional overwrite','from hashlib import pbkdf2_hmac as derive\nx=⟦derive("sha256",p,s,200000)⟧\n','from hashlib import pbkdf2_hmac as derive\nif flag: derive=local\nx=⟦derive("sha256",p,s,200000)⟧\n','hashlib','PBKDF2','kdf','derive')
py('scrypt keyword syntax versus wildcard unresolved local','import hashlib as h\nx=⟦h.scrypt(p,salt=s,n=16384,r=8,p=1)⟧\n','from . import hashlib as h\nx=⟦h.scrypt(p,salt=s,n=16384,r=8,p=1)⟧\n','hashlib','scrypt','kdf','h.scrypt')
py('X509 PEM bundle direct import versus alias overwrite','from cryptography.x509 import load_pem_x509_certificates as certs\nx=⟦certs(bundle)⟧\n','from cryptography.x509 import load_pem_x509_certificates as certs\ncerts=mock\nx=⟦certs(bundle)⟧\n','cryptography.x509','X.509','certificate','certs')
py('X509 DER certificate namespace versus nested parameter','from cryptography import x509 as cert\ndef f(payload):\n return ⟦cert.load_der_x509_certificate(payload)⟧\n','from cryptography import x509 as cert\ndef f(payload,cert):\n return ⟦cert.load_der_x509_certificate(payload)⟧\n','cryptography.x509','X.509','certificate','cert.load_der_x509_certificate')
py('X509 DNS identity reference, not certificate verification','from cryptography import x509\nx=⟦x509.DNSName(name)⟧\n','from different import x509\nx=⟦x509.DNSName(name)⟧\n','cryptography.x509','X.509','configuration','x509.DNSName')
py('X509 IP identity reference versus local relative module','from cryptography.x509 import IPAddress as addr\nx=⟦addr(ip)⟧\n','from .cryptography.x509 import IPAddress as addr\nx=⟦addr(ip)⟧\n','cryptography.x509','X.509','configuration','addr')
py('SSL context constructor versus with-binding','import ssl as security\nc=⟦security.create_default_context()⟧\n','import ssl as security\nwith local() as security:\n c=⟦security.create_default_context()⟧\n','ssl','TLS','tls-policy','security.create_default_context')
py('SSL context cipher setter versus receiver attribute overwrite','import ssl\nctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n⟦ctx.set_ciphers(cipherlist)⟧\n','import ssl\nctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nctx.set_ciphers=local\n⟦ctx.set_ciphers(cipherlist)⟧\n','ssl','TLS','tls-policy','ctx.set_ciphers')
py('SSL ALPN setter via local context alias versus opaque escape','import ssl\nc=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\na=c\n⟦a.set_alpn_protocols(protocols)⟧\n','import ssl\nc=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\na=c\nopaque(c)\n⟦a.set_alpn_protocols(protocols)⟧\n','ssl','TLS','tls-policy','a.set_alpn_protocols')
py('SSL trust configuration via helper context return versus conflicting returns','import ssl\ndef context():\n return ssl.create_default_context()\nc=context()\n⟦c.load_verify_locations(cafile=path)⟧\n','import ssl\ndef context():\n if flag: return foreign()\n return ssl.create_default_context()\nc=context()\n⟦c.load_verify_locations(cafile=path)⟧\n','ssl','TLS','tls-policy','c.load_verify_locations')
py('SSL cert-chain load with BOM CRLF versus foreign constructor','\ufeffimport ssl\r\nlabel="🪐"\r\nctx=ssl.SSLContext(0)\r\n⟦ctx.load_cert_chain(cert, key)⟧\r\n','\ufeffimport custom.ssl as ssl\r\nlabel="🪐"\r\nctx=ssl.SSLContext(0)\r\n⟦ctx.load_cert_chain(cert, key)⟧\r\n','ssl','TLS','tls-policy','ctx.load_cert_chain',variant='bom-crlf-astral')
py('SSL option property assignment versus unknown receiver','import ssl\nctx=ssl.SSLContext(0)\n⟦ctx.check_hostname⟧ = setting\n','ctx=other_context()\n⟦ctx.check_hostname⟧ = setting\n','ssl','TLS','tls-policy','ctx.check_hostname')
py('SSL version property in multiline if versus conflicting owner','import ssl\nctx=ssl.SSLContext(0)\nif flag:\n ⟦ctx.minimum_version⟧ = minimum\n','import ssl\nctx=ssl.SSLContext(0)\nif flag:ctx=unknown()\n⟦ctx.minimum_version⟧ = minimum\n','ssl','TLS','tls-policy','ctx.minimum_version')
py('pyOpenSSL explicit native call versus textual spoof','from OpenSSL import SSL as api\n⟦api._lib.SSL_CTX_set_tmp_dh(ctx, dh)⟧\n','from alternate import SSL as api\n⟦api._lib.SSL_CTX_set_tmp_dh(ctx, dh)⟧\n','OpenSSL.SSL','TLS','tls-policy','api._lib.SSL_CTX_set_tmp_dh')
py('pyOpenSSL connection server-name syntax versus fake receiver','from OpenSSL import SSL\nc=SSL.Connection(ctx,sock)\n⟦c.set_tlsext_host_name(host)⟧\n','from OpenSSL import SSL\nc=untrusted_connection(ctx,sock)\n⟦c.set_tlsext_host_name(host)⟧\n','OpenSSL.SSL','TLS','tls-policy','c.set_tlsext_host_name')
py('pyOpenSSL verification context versus shadowed context variable','from OpenSSL import SSL as t\nc=t.Context(0)\n⟦c.set_verify(mode,callback)⟧\n','from OpenSSL import SSL as t\nc=t.Context(0)\ndef f(c):\n ⟦c.set_verify(mode,callback)⟧\n','OpenSSL.SSL','TLS','tls-policy','c.set_verify')
py('pyOpenSSL keylog configuration versus opaque reassignment','from OpenSSL import SSL\nc=SSL.Context(0)\n⟦c.set_keylog_callback(cb)⟧\n','from OpenSSL import SSL\nc=SSL.Context(0)\nc=opaque(c)\n⟦c.set_keylog_callback(cb)⟧\n','OpenSSL.SSL','TLS','tls-policy','c.set_keylog_callback')
py('pyOpenSSL certificate-chain loading via named constructor alias versus unrelated constructor','from OpenSSL.SSL import Context as Make\nsslctx=Make(method)\n⟦sslctx.use_certificate_chain_file(path)⟧\n','from other.SSL import Context as Make\nsslctx=Make(method)\n⟦sslctx.use_certificate_chain_file(path)⟧\n','OpenSSL.SSL','TLS','tls-policy','sslctx.use_certificate_chain_file')
py('explicit mitigation context keyword versus unrelated package','from mitmproxy.net import tls as t\nt.create_proxy_server_context(⟦verify=setting⟧)\n','from unrelated.net import tls as t\nt.create_proxy_server_context(⟦verify=setting⟧)\n','mitmproxy.net.tls','TLS','tls-policy','verify=setting')
py('Requests verification keyword not runtime protection versus customer namespace','import requests as client\nclient.get(url, ⟦verify=policy⟧)\n','import local.requests as client\nclient.get(url, ⟦verify=policy⟧)\n','requests','TLS','tls-policy','verify=policy')
py('Requests certificate keyword on Session receiver versus rebound session','from requests import Session as Factory\nsess=Factory()\nsess.post(url,⟦cert=pair⟧)\n','from requests import Session as Factory\nsess=Factory()\nsess=custom\nsess.post(url,⟦cert=pair⟧)\n','requests','TLS','tls-policy','cert=pair')
py('urllib3 certificate requirement keyword versus class namesake','from urllib3 import PoolManager as manager\np=manager(⟦cert_reqs=mode⟧)\n','from package import PoolManager as manager\np=manager(⟦cert_reqs=mode⟧)\n','urllib3','TLS','tls-policy','cert_reqs=mode')
py('trust environment read via os.getenv versus arbitrary variable names','from os import getenv as lookup\nx=⟦lookup("REQUESTS_CA_BUNDLE")⟧\n','from local import getenv as lookup\nx=⟦lookup("REQUESTS_CA_BUNDLE")⟧\n','os','TLS','configuration','lookup')
py('trust environment read via namespace alias versus namespace escape','import os as platform\nx=⟦platform.environ.get("CURL_CA_BUNDLE")⟧\n','import os as platform\nopaque(platform)\nx=⟦platform.environ.get("CURL_CA_BUNDLE")⟧\n','os','TLS','configuration','platform.environ.get')
py('simple callable return through local helper without decorator versus recursive return','from hashlib import md5 as digest\ndef selected():\n return digest\nchosen=selected()\nx=⟦chosen(blob)⟧\n','from hashlib import md5 as digest\ndef selected():\n return selected()\nchosen=selected()\nx=⟦chosen(blob)⟧\n','hashlib','MD5','digest','chosen')
py('single-argument identity helper local callable return versus escaping helper','from secrets import token_urlsafe as generate\ndef identity(f): return f\ncall=identity(generate)\nx=⟦call(19)⟧\n','from secrets import token_urlsafe as generate\ndef identity(f):\n opaque(f)\n return other\ncall=identity(generate)\nx=⟦call(19)⟧\n','secrets','CSPRNG','randomness','call')
py('two pure call-return helpers versus ambiguous conditional result','from hashlib import sha512 as digest\ndef inner():return digest\ndef outer():return inner()\nx=⟦outer()(data)⟧\n','from hashlib import sha512 as digest\ndef inner():return digest\ndef outer():return inner() if flag else other\nx=⟦outer()(data)⟧\n','hashlib','SHA-512','digest','outer()')
py('nested lexical import with tab indentation and astral prefix versus late local assignment','label="🪐"\r\ndef routine(a):\r\n\tfrom hashlib import sha3_512 as make\r\n\treturn ⟦make(\r\n\t a\r\n\t)⟧\r\n','label="🪐"\r\nfrom hashlib import sha3_512 as make\r\ndef routine(a):\r\n\tx=⟦make(a)⟧\r\n\tmake=other\r\n\treturn x\r\n','hashlib','SHA3-512','digest','make',variant='multiline-tab-crlf')
py('separate adjacent calls preserve finalization interval versus locally inherited lookalike','import hashlib as hash_api\ntext="🧪"; hash_api.blake2s(a); x=⟦hash_api.sha224(b)⟧\n','class Fake:\n def sha224(self,b):return b\nclass Inherited(Fake):pass\nhash_api=Inherited()\ntext="🧪"; x=⟦hash_api.sha224(b)⟧\n','hashlib','SHA-224','digest','hash_api.sha224',variant='adjacent-astral')
# JavaScript and TypeScript. Keep literal internal module requests distinct
# from runtime internalBinding, and API configuration distinct from use.
js('ESM named hash alias versus wrong provider','import {hash as checksum} from "node:crypto";\nconst x=⟦checksum("sha384",data)⟧;','import {hash as checksum} from "./crypto.js";\nconst x=⟦checksum("sha384",data)⟧;','node:crypto','SHA-384','digest','checksum')
js('ESM namespace constructor versus lexical class shadow','import * as c from "node:crypto";\nconst x=⟦c.createHash("sha224")⟧;','import * as c from "node:crypto";\nfunction f(){const c=new Fake();return ⟦c.createHash("sha224")⟧;}','node:crypto','SHA-224','digest','createHash')
js('default CommonJS alias versus conditional require impersonation','const c=require("crypto");\nconst x=⟦c.hash("sha512",data)⟧;','function f(require){const c=require("crypto");return ⟦c.hash("sha512",data)⟧;}','node:crypto','SHA-512','digest','hash')
js('computed literal named access versus computed unresolved provider','import c from "node:crypto";\nconst x=⟦c["createHash"]("sha256")⟧;','import c from "node:crypto";\nconst x=⟦c[selector]("sha256")⟧;','node:crypto','SHA-256','digest','"createHash"')
js('destructured CommonJS key creation versus overwritten binding','const {createPrivateKey: parse}=require("node:crypto");\nconst x=⟦parse(input)⟧;','let {createPrivateKey: parse}=require("node:crypto");\nparse=unknown; const x=⟦parse(input)⟧;','node:crypto','Key API','key-import','parse')
js('public key import direct named binding versus shadowing parameter','import {createPublicKey as importKey} from "crypto";\nfunction f(data){return ⟦importKey(data)⟧;}','import {createPublicKey as importKey} from "crypto";\nfunction f(data,importKey){return ⟦importKey(data)⟧;}','node:crypto','Key API','key-import','importKey')
js('secret key import via namespace alias versus aliased namespace mutation','import * as c from "node:crypto";const alias=c; const k=⟦alias.createSecretKey(raw)⟧;','const c=require("node:crypto");const alias=c;alias.createSecretKey=other;const k=⟦c.createSecretKey(raw)⟧;','node:crypto','Key API','key-import','createSecretKey')
js('Node keypair generation selector versus wrong imported name','import {generateKeyPairSync as make} from "node:crypto";const x=⟦make("rsa",options)⟧;','import {make} from "node:crypto";const x=⟦make("rsa",options)⟧;','node:crypto','Key API','key-generation','make')
js('Node async key generation callback selector versus wrong namespace','const {generateKey}=require("crypto"); ⟦generateKey("hmac",params,callback)⟧;','const {generateKey}=require("fake-crypto"); ⟦generateKey("hmac",params,callback)⟧;','node:crypto','Key API','key-generation','generateKey')
js('PBKDF2 native KDF via destructuring alias versus late reassignment','const {pbkdf2: derive}=require("crypto"); ⟦derive(p,s,n,l,"sha256",cb)⟧;','let {pbkdf2: derive}=require("crypto");if(flag)derive=other;⟦derive(p,s,n,l,"sha256",cb)⟧;','node:crypto','PBKDF2','kdf','derive')
js('scrypt synchronous via immutable namespace versus eval mutation','import c from "crypto"; const alias=c; const k=⟦alias.scryptSync(p,s,32)⟧;','import c from "crypto";const alias=c;eval(code);const k=⟦alias.scryptSync(p,s,32)⟧;','node:crypto','scrypt','kdf','scryptSync')
js('HKDF callback API versus optional dynamic receiver','import {hkdf as derive} from "node:crypto";⟦derive("sha256",ikm,s,info,32,cb)⟧;','const derive=(flag ? notCrypto() : other);⟦derive("sha256",ikm,s,info,32,cb)⟧;','node:crypto','HKDF','kdf','derive')
js('native randomness callback versus same-name locally inherited method','import {randomFill as fill} from "node:crypto";⟦fill(buffer,cb)⟧;','class Parent {fill(b,cb){return b}} class Child extends Parent{} const f=new Child();⟦f.fill(buffer,cb)⟧;','node:crypto','CSPRNG','randomness','fill')
js('random integer direct alias versus comment-only provider','const {randomInt: next}=require("crypto");const n=⟦next(2,17)⟧;','// const {randomInt: next}=require("crypto");\nconst next=mock;const n=⟦next(2,17)⟧;','node:crypto','CSPRNG','randomness','next')
js('random UUID simple property snapshot before namespace escape versus direct after escape','const c=require("crypto");const id=c.randomUUID;opaque(c);const x=⟦id()⟧;','const c=require("crypto");opaque(c);const x=⟦c.randomUUID()⟧;','node:crypto','CSPRNG','randomness','id')
js('constant-time comparison direct require alias and optional access versus local lookalike','const c=require("node:crypto");const x=⟦c?.timingSafeEqual(a,b)⟧;','const c={timingSafeEqual(a,b){return a===b}};const x=⟦c?.timingSafeEqual(a,b)⟧;','node:crypto','constant-time comparison','comparison','timingSafeEqual')
js('digest finalization separate receiver versus overwritten receiver','import {createHash as make} from "node:crypto";let h=make("sha256");h.update(data);const x=⟦h.digest()⟧;','import {createHash as make} from "node:crypto";let h=make("sha256");h=other();const x=⟦h.digest()⟧;','node:crypto','SHA-256','digest','digest')
js('HMAC update and digest nested chain versus unrelated constructor','import * as c from "node:crypto";const x=⟦c.createHmac("sha384",s).update(d).digest()⟧;','import * as c from "./mock.js";const x=⟦c.createHmac("sha384",s).update(d).digest()⟧;','node:crypto','HMAC-SHA384','mac','digest')
# Selector for chain must be the trailing digest, not namespace spelling. First
# occurrence is unique inside the selected expression.
js('Hash receiver alias and escaped other object versus same escaped object','const {createHash: build}=require("crypto");const left=build("sha1"),right=build("sha1");opaque(right);⟦left.update(part)⟧;','const {createHash: build}=require("crypto");const left=build("sha1"),alias=left;opaque(alias);⟦left.update(part)⟧;','node:crypto','SHA-1','digest','update')
js('signature terminal API versus foreign receiver','const c=require("crypto");const s=c.createSign("SHA256");const x=⟦s.sign(key)⟧;','const c=require("crypto");const s=localSigner();const x=⟦s.sign(key)⟧;','node:crypto','Signature API','signing','sign')
js('verification terminal API versus branch conflicting receiver','const c=require("crypto");const v=c.createVerify("SHA256");const x=⟦v.verify(key,sig)⟧;','const c=require("crypto");let v=c.createVerify("SHA256");if(flag)v=other();const x=⟦v.verify(key,sig)⟧;','node:crypto','Signature API','verification','verify')
js('native promisify of explicit sign versus custom promisifier','import {sign} from "node:crypto";import {promisify as p} from "node:util";const f=p(sign); const x=⟦f(null,data,key)⟧;','import {sign} from "node:crypto";import {promisify as p} from "./mock.js";const f=p(sign); const x=⟦f(null,data,key)⟧;','node:crypto','Signature API','signing','f')
js('single-return helper local callable alias versus decorated/opaque transform','import {randomBytes} from "node:crypto";function pick(){return randomBytes;}const f=pick();const x=⟦f(19)⟧;','import {randomBytes} from "node:crypto";function pick(){return opaque(randomBytes);}const f=pick();const x=⟦f(19)⟧;','node:crypto','CSPRNG','randomness','f')
js('two-hop explicit function return chain versus recursion limit','import {createHash} from "node:crypto";function a(){return createHash}function b(){return a()}const f=b();const x=⟦f("sha256")⟧;','import {createHash} from "node:crypto";function a(){return b()}function b(){return a()}const f=b();const x=⟦f("sha256")⟧;','node:crypto','SHA-256','digest','f')
js('WebCrypto nested namespace digest versus prototype pollution','import {webcrypto as wc} from "crypto";const sub=wc.subtle;const x=⟦sub.digest("SHA-384",data)⟧;','const wc=Object.create({subtle:{digest(){return 1}}});const sub=wc.subtle;const x=⟦sub.digest("SHA-384",data)⟧;','webcrypto','SHA-384','digest','digest')
js('WebCrypto HMAC signing algorithm dictionary versus lookalike global','import {subtle} from "node:crypto";const x=⟦subtle.sign({name:"HMAC",hash:"SHA-512"},key,data)⟧;','const subtle=custom();const x=⟦subtle.sign({name:"HMAC",hash:"SHA-512"},key,data)⟧;','webcrypto','HMAC-SHA512','mac','sign')
js('WebCrypto RSA verification literal versus locally mutated callee','const {subtle}=require("crypto");const x=⟦subtle.verify({name:"RSA-PSS",saltLength:32},k,s,d)⟧;','const {subtle}=require("crypto");subtle.verify=mock;const x=⟦subtle.verify({name:"RSA-PSS",saltLength:32},k,s,d)⟧;','webcrypto','RSA-PSS','verification','verify')
js('WebCrypto encryption literal versus re-bound receiver','import {webcrypto as wc} from "node:crypto";const x=⟦wc.subtle.encrypt({name:"AES-GCM",iv},key,data)⟧;','let wc=custom();const x=⟦wc.subtle.encrypt({name:"AES-GCM",iv},key,data)⟧;','webcrypto','AES-GCM','encryption','encrypt')
# Use literal dictionary for the next controls (shorthand properties otherwise
# reflect an intentionally unsupported selector, not a fully closed literal).
cases[-2]['source']=cases[-2]['source'].replace(',iv}',',iv:iv}')
# Re-author the affected rows without manual coordinate mutation: reset and replay.
cases.pop();cases.pop();pairs.pop()
js('WebCrypto encryption literal versus re-bound receiver','import {webcrypto as wc} from "node:crypto";const x=⟦wc.subtle.encrypt({name:"AES-GCM",iv:iv},key,data)⟧;','let wc=custom();const x=⟦wc.subtle.encrypt({name:"AES-GCM",iv:iv},key,data)⟧;','webcrypto','AES-GCM','encryption','encrypt')
js('WebCrypto RSA OAEP decryption literal versus opaque alias','const c=require("node:crypto");const x=⟦c.webcrypto.subtle.decrypt("RSA-OAEP",k,d)⟧;','const c=require("node:crypto");opaque(c.webcrypto.subtle);const x=⟦c.webcrypto.subtle.decrypt("RSA-OAEP",k,d)⟧;','webcrypto','RSA-OAEP','decryption','decrypt')
js('WebCrypto deriveBits HKDF literal versus unresolved namespace parameter','import {subtle as s} from "crypto";const x=⟦s.deriveBits({name:"HKDF",hash:"SHA-384",salt:salt,info:info},k,256)⟧;','import {subtle as s} from "crypto";function f(s){return ⟦s.deriveBits({name:"HKDF",hash:"SHA-384",salt:salt,info:info},k,256)⟧;}','webcrypto','HKDF','kdf','deriveBits')
js('WebCrypto importKey selected algorithm position versus fake destructuring','import {subtle as s} from "node:crypto";const x=⟦s.importKey("raw",key,{name:"HMAC",hash:"SHA-256"},false,["sign"])⟧;','const {subtle:s}=local;const x=⟦s.importKey("raw",key,{name:"HMAC",hash:"SHA-256"},false,["sign"])⟧;','webcrypto','HMAC-SHA256','key-import','importKey')
js('WebCrypto exportKey unknown family, definite operation versus comment/string decoy','import c from "crypto";const x=⟦c.webcrypto.subtle.exportKey("raw",key)⟧;','const c=local;const x="⟦c.webcrypto.subtle.exportKey(\\\"raw\\\",key)⟧";','webcrypto','Key API','key-export','exportKey')
js('WebCrypto key generation ECDSA versus type namesakes','import {subtle as s} from "node:crypto";const x=⟦s.generateKey({name:"ECDSA",namedCurve:"P-256"},false,usages)⟧;','import {subtle as s} from "local";const x=⟦s.generateKey({name:"ECDSA",namedCurve:"P-256"},false,usages)⟧;','webcrypto','ECDSA','key-generation','generateKey')
js('WebCrypto wrapKey explicit AES-KW versus rebound callable','import {subtle as w} from "node:crypto";const x=⟦w.wrapKey("raw",key,wrapper,"AES-KW")⟧;','let w=other;const x=⟦w.wrapKey("raw",key,wrapper,"AES-KW")⟧;','webcrypto','AES-KW','key-wrap','wrapKey')
# unwrapKey(selector at position 4 according to standards) expected correct
# source operation, independently not changing labels to match implementation.
js('WebCrypto unwrapKey explicit wrapping algorithm versus fake subtle','import {subtle as s} from "node:crypto";const x=⟦s.unwrapKey("raw",wrapped,wrappingKey,"AES-KW",{name:"HMAC",hash:"SHA-256"},false,["sign"])⟧;','const s=Object.create(mock);const x=⟦s.unwrapKey("raw",wrapped,wrappingKey,"AES-KW",{name:"HMAC",hash:"SHA-256"},false,["sign"])⟧;','webcrypto','AES-KW','key-unwrap','unwrapKey')
js('literal internal crypto hkdf module, not privileged binding versus lookalike','const {hkdfDeriveBits: f}=require("internal/crypto/hkdf"); const x=⟦f(a,b,c)⟧;','const {hkdfDeriveBits:f}=internalBinding("crypto");const x=⟦f(a,b,c)⟧;','internal/crypto/hkdf','HKDF','kdf','f')
js('explicit literal internal PBKDF2 versus relative namesake','const m=require("internal/crypto/pbkdf2");const x=⟦m.pbkdf2DeriveBits(opts,k,len)⟧;','const m=require("./internal/crypto/pbkdf2");const x=⟦m.pbkdf2DeriveBits(opts,k,len)⟧;','internal/crypto/pbkdf2','PBKDF2','kdf','pbkdf2DeriveBits')
js('explicit internal randomness namespace versus mutated property','const r=require("internal/crypto/random");const x=⟦r.getRandomValues(out)⟧;','const r=require("internal/crypto/random");r.getRandomValues=mock;const x=⟦r.getRandomValues(out)⟧;','internal/crypto/random','CSPRNG','randomness','getRandomValues')
js('literal internal rsa generate API versus user function of same name','const {rsaKeyGenerate: make}=require("internal/crypto/rsa");const x=⟦make(alg,uses)⟧;','function make(alg,uses){return alg}const x=⟦make(alg,uses)⟧;','internal/crypto/rsa','RSA','key-generation','make')
js('literal internal HMAC verify helper versus spoofed import','const {hmacSignVerify:f}=require("internal/crypto/mac"); const x=⟦f(key,data,sig)⟧;','const {hmacSignVerify:f}=require("local/crypto/mac");const x=⟦f(key,data,sig)⟧;','internal/crypto/mac','HMAC','mac','f')
js('literal internal key preparation not import operation versus inherited property','const keys=require("internal/crypto/keys");const x=⟦keys.preparePrivateKey(k)⟧;','const keys=Object.create({preparePrivateKey(k){return k}});const x=⟦keys.preparePrivateKey(k)⟧;','internal/crypto/keys','Key API','key-management','preparePrivateKey')
js('literal internal usage validation not execution versus fake named property','const u=require("internal/crypto/webcrypto_util");⟦u.validateKeyUsages(k,expected,actual)⟧;','const u=require("webcrypto_util");⟦u.validateKeyUsages(k,expected,actual)⟧;','internal/crypto/webcrypto_util','Key API','configuration','validateKeyUsages')
js('JWS sign with closed algorithm header versus same method unrelated provider','import {sign} from "jws";const x=⟦sign({header:{alg:"ES384"},payload:body,privateKey:key})⟧;','import {sign} from "./jws.js";const x=⟦sign({header:{alg:"ES384"},payload:body,privateKey:key})⟧;','jws','ECDSA','signing','sign')
js('JWT verify allowlist configuration separate from runtime verify versus namespace shadow','const jwt=require("jsonwebtoken");jwt.verify(raw,key,{algorithms:⟦["HS384","RS384"]⟧});','const jwt=require("jsonwebtoken");function f(jwt){jwt.verify(raw,key,{algorithms:⟦["HS384","RS384"]⟧});}','jsonwebtoken','Signature API','configuration','["HS384","RS384"]')
js('JOSE named verify with explicit imported call versus local decoy','import {compactVerify as check} from "jose";const x=⟦check(token,key)⟧;','import {compactVerify as check} from "./signature.js";const x=⟦check(token,key)⟧;','jose','Signature API','verification','check')
js('explicit admitted one-hop re-export versus wildcard side-effect ambiguity','import {chosen} from "./relay.js";const x=⟦chosen("sha1",data)⟧;','import {chosen} from "./relay.js";const x=⟦chosen("sha1",data)⟧;','node:crypto','SHA-1','digest','chosen',project_only=True,path='moved/positive/module.js',negative_path='moved/negative/module.js',extra={'relay.js':'export {hash as chosen} from "node:crypto";'},neg_extra={'relay.js':'export * from "./foreign.js";\nexport {chosen} from "./foreign.js";','foreign.js':'export function chosen(){return 1;}'})
ts('TypeScript value import and typed alias versus type-only import','import {hash as digest} from "node:crypto"; let input:Uint8Array;const x=⟦digest("sha256",input)⟧;','import type {hash as digest} from "node:crypto";let input:Uint8Array;const x=⟦digest("sha256",input)⟧;','node:crypto','SHA-256','digest','digest')
ts('TypeScript cast transparent value expression versus opaque typed provider','import {subtle} from "node:crypto";const x=⟦(subtle as SubtleCrypto).digest("SHA-512",input)⟧;','declare const subtle:SubtleCrypto;const x=⟦(subtle as SubtleCrypto).digest("SHA-512",input)⟧;','webcrypto','SHA-512','digest','digest')
ts('TypeScript closed immutable algorithm variable versus conflicting object allocation','import {subtle as s} from "node:crypto";const alg={name:"SHA-384"} as const;const x=⟦s.digest(alg,data)⟧;','declare const s:SubtleCrypto;const alg={name:"SHA-384"} as const;const x=⟦s.digest(alg,data)⟧;','webcrypto','SHA-384','digest','digest')
ts('TypeScript non-null selected provider versus type-interface namesake','import {randomUUID as id} from "node:crypto";let x=⟦id!()⟧;','declare const id:()=>string;let x=⟦id!()⟧;','node:crypto','CSPRNG','randomness','id')
ts('TypeScript BOM astral CRLF multiline and tab offsets versus wrong import','\ufeffimport {hash as sum} from "node:crypto";\r\nconst tag="🪐";\r\n\tconst x=⟦sum(\r\n"sha512",data\r\n)⟧;\r\n','\ufeffimport {hash as sum} from "./fake.js";\r\nconst tag="🪐";\r\n\tconst x=⟦sum(\r\n"sha512",data\r\n)⟧;\r\n','node:crypto','SHA-512','digest','sum',variant='bom-crlf-astral')
# Additional controls (NOT credited as new pairs). Unknown selectors retain
# generic evidence where supported; the target must not acquire a concrete
# family based on decoys or conflicting alternatives.
def unknown(lang,scenario,source,generic):
    add(f'EX-U{1+sum(c["polarity"]=="unknown" for c in cases):02d}',None,lang,scenario,'unknown',source,{'allowedFamilies':generic})
unknown('python','dynamic hash algorithm','import hashlib\ntext="sha256"\nx=⟦hashlib.new(name,payload)⟧\n',['unknown','Digest API'])
unknown('python','conflicting HMAC digest selection','import hmac\nx=⟦hmac.new(key,data,choice)⟧\n',['HMAC','unknown'])
unknown('python','opaque hmac keyword expansion','from hmac import new\nx=⟦new(key,msg,digestmod="sha384",**options)⟧\n',['HMAC','unknown'])
unknown('javascript','WebCrypto conflicting name option','import {subtle} from "crypto";const x=⟦subtle.digest({name:"SHA-256",...other},data)⟧;',['Digest API','unknown'])
unknown('javascript','WebCrypto operation mismatch must not infer cipher','import {subtle} from "crypto";const x=⟦subtle.sign("AES-CBC",key,data)⟧;',['Signature API','unknown'])
unknown('javascript','JWT accepted allowlist not selected implementation','const jwt=require("jsonwebtoken");const x=⟦jwt.verify(t,k,{algorithms:["HS256","RS256"]})⟧;',['Signature API','unknown'])
unknown('typescript','typed algorithm unresolved union','import {subtle} from "crypto";declare const name:"SHA-256"|"SHA-512";const x=⟦subtle.digest(name,d)⟧;',['Digest API','unknown'])
unknown('javascript','Node hash invalid AES selector','import * as c from "node:crypto";const x=⟦c.createHash("AES-GCM")⟧;',['Digest API','unknown'])
# Status controls are distinct from absence of a fact.
add('EX-S01',None,'python','valid noncrypto syntax must be parsed','status','text=⟦"crypto"⟧\n',{'isolatedStatus':'parsed'})
add('EX-S02',None,'python','malformed syntax must be incomplete','status','text=⟦(⟧\n',{'isolatedStatus':'partial'})
add('EX-S03',None,'javascript','valid noncrypto source must be parsed','status','const text=⟦"crypto"⟧;',{'isolatedStatus':'parsed'})
add('EX-S04',None,'javascript','malformed JS must remain incomplete','status','const text=⟦(⟧;',{'isolatedStatus':'partial'})
add('EX-S05',None,'typescript','declaration must remain execution-negative','status','import c from "node:crypto";declare function ⟦hash(data:unknown):string⟧;',{'isolatedStatus':'parsed'},path='EX-S05.d.ts')
# Harmless formatting and move twins: same target but independent location
# coordinates; not counted as distinct pair mechanisms.
for j, idx in enumerate([0,12,31,48,50,61,66,78,95,99]):
    c=[x for x in cases if x['polarity']=='positive'][idx]
    if c['extra'] if 'extra' in c else False:continue
    tag=f'EX-T{j+1:02d}';src=c['source']
    prefix=('# benign 😀\n' if c['language']=='python' else '/* benign 😀 */\n')
    if src.startswith('\ufeff'):
        transformed='\ufeff'+prefix+src[1:]
        # offsets shifted by len(prefix) after BOM
    else:transformed=prefix+src
    start=c['start']+len(prefix);end=c['end']+len(prefix)
    assert transformed[start:end]==src[c['start']:c['end']]
    exp=dict(c['expected'])
    if 'selectorStart' in exp:
        exp['selectorStart']+=len(prefix);exp['selectorEnd']+=len(prefix)
    marked=transformed[:start]+'⟦'+transformed[start:end]+'⟧'+transformed[end:]
    add(tag,None,c['language'],'benign move/format transform of '+c['id'],'transform',marked,exp,path='moved/twins/'+tag+{'python':'.py','javascript':'.js','typescript':'.ts'}[c['language']],variant='move-format')
assert len(pairs)>=100
assert len({c['id'] for c in cases})==len(cases)
# Same primary bytes can occur only for a deliberate multi-file contrast;
# its auxiliary module contents differ and must be included in identity.
def bundle_sha(c):
    return sha(json.dumps([c['source'],c.get('extra',{})],sort_keys=True,ensure_ascii=False).encode())
assert len({bundle_sha(c) for c in cases if c['pair']})==2*len(pairs)
for c in cases:
    c['bundleSha256']=bundle_sha(c)
    assert sha(c['source'].encode())==c['sha256']
    assert c['start']<c['end']<=len(c['source'])
plan={'version':1,'scope':'authored development-only, non-executing synthetic source; targeted expectations not exhaustive facts','counts':dict(collections.Counter(c['polarity'] for c in cases)),'pairCount':len(pairs),'cases':cases}
if __name__=='__main__':
    import argparse
    a=argparse.ArgumentParser();a.add_argument('output',type=P);a=a.parse_args()
    raw=(json.dumps(plan,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode()
    a.output.open('xb').write(raw)
    print(json.dumps({'planSha256':sha(raw),'cases':len(cases),'pairs':len(pairs),'counts':plan['counts'],'distinctPairBundles':len({bundle_sha(c) for c in cases if c['pair']})}))

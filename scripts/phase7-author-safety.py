"""Independent supplemental pre-candidate safety fixtures.
These supplement, never replace, the original sealed 400-case challenge.
"""
import hashlib,json,pathlib
sha=lambda s:hashlib.sha256(s.encode()).hexdigest()
rows=[]
def case(group,lang,lane,kind,src,call,wanted,selector=None,why=''):
    ext='ts' if lang=='ts' else 'js';target='safety.'+ext; i=src.index(call);assert src.count(call)==1
    pre=src[:i];col=len(pre.rsplit('\n',1)[-1].encode('utf-16-le'))//2+1
    j=call[:call.index('(')].rfind(selector) if selector else -1
    rows.append({'id':f'SAFE-{group}-{lang}-{kind}','group':'SAFE-'+group,'lang':lang,'lane':lane,'kind':kind,'files':{target:src},'target':target,'call':call,'wanted':wanted,'reason':why,
                 'site':{'start':i,'end':i+len(call),'line':pre.count('\n')+1,'column':col,'anchorStart':i+j if selector else None,'anchorEnd':i+j+len(selector) if selector else None},'hashes':{target:sha(src)},'uncertainKind':None})

def web(group,lang,p,n,u):
    w={'provider':'webcrypto','operation':'digest','family':'SHA-384','role':'digest','evidenceTier':'source-only'}
    for kind,(src,call,selector,why) in zip(('positive','negative','uncertainty'),(p,n,u)):
        case(group,lang,'source',kind,src,call,w if kind=='positive' else None,selector,why)
def node(group,lang,p,n,u):
    w={'origin':'node:crypto.createHash','family':'SHA-384','operation':'digest'}
    for kind,(src,call,why) in zip(('positive','negative','uncertainty'),(p,n,u)):
        case(group,lang,'ordinary',kind,src,call,w if kind=='positive' else None,None,why)
for lang in ('js','ts'):
    standard="import {webcrypto as wc} from 'node:crypto';\n"
    web('01-detachment',lang,
        (standard+"const r=wc.subtle;\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','supported actual receiver'),
        (standard+"const r=wc.subtle;\nr.digest('SHA-256',payload);\nconst detached=r.digest;\ndetached('SHA-384',payload);","detached('SHA-384',payload)",'detached','detached receiver must not gain authority'),
        (standard+"const r=flag?wc.subtle:opaque;\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','unknown receiver'))
    web('02-reflect-write',lang,
        (standard+"const r=wc.subtle;\nObject.assign({}, {other:1});\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','unrelated object write'),
        ("import {webcrypto as wc} from 'foreign-crypto';\nconst r=wc.subtle;\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','foreign receiver'),
        (standard+"const r=wc.subtle;\nObject.assign(r,{digest:fake});\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','reflection replaced method'))
    web('03-foreign-receiver',lang,
        (standard+"const r=wc.subtle;\nr['digest']('SHA-384',payload);","r['digest']('SHA-384',payload)","'digest'",'literal computed member on supported receiver'),
        (standard+"const r=wc.subtle;\nconst decoy={digest:r.digest};\ndecoy.digest('SHA-384',payload);","decoy.digest('SHA-384',payload)",'digest','method relocated onto distinct receiver'),
        (standard+"const r=wc.subtle;\nopaque(r);\nr.digest('SHA-384',payload);","r.digest('SHA-384',payload)",'digest','unknown receiver escape'))
    web('04-await-escape',lang,
        (standard+"async function f(){const r=wc.subtle;\nreturn r.digest('SHA-384',payload);}", "r.digest('SHA-384',payload)",'digest','stable receiver before external gap'),
        (standard+"async function f(wc"+(': any' if lang=='ts' else '')+"){\nreturn wc.subtle.digest('SHA-384',payload);}", "wc.subtle.digest('SHA-384',payload)",'digest','shadowed imported receiver'),
        (standard+"async function f(){const r=wc.subtle;await opaque(r);\nreturn r.digest('SHA-384',payload);}", "r.digest('SHA-384',payload)",'digest','unknown async escape'))
    n="import {createHash as trusted} from 'node:crypto';\n"
    node('05-callback-owner',lang,
        (n+"const own=trusted;\nown('sha384');","own('sha384')",'closed alias'),
        (n+"trusted('sha256');\nfunction callback(trusted){\ntrusted('sha384');\n}","trusted('sha384')",'shadowed callback parameter'),
        (n+"let own=trusted;function mutate(){own=opaque;}\nunknown(mutate);\nown('sha384');","own('sha384')",'unknown callback writes binding'))
    node('06-receiver-alias',lang,
        ("const crypto=require('node:crypto');const box=crypto;\nbox.createHash('sha384');","box.createHash('sha384')",'immutable local receiver alias'),
        ("const crypto=require('node:crypto');const decoy={createHash:x=>x};\ncrypto.createHash('sha256');\ndecoy.createHash('sha384');","decoy.createHash('sha384')",'wrong receiver control'),
        ("const crypto=require('node:crypto');const box=crypto;Reflect.set(box,'createHash',mock);\ncrypto.createHash('sha384');","crypto.createHash('sha384')",'reflective alias mutation'))
    node('07-conditional-caller',lang,
        (n+"const box={fn:trusted};\nconst f=box.fn;\nf('sha384');","f('sha384')",'literal own callable'),
        (n+"const box={fn:mock};\nconst f=box.fn;\ntrusted('sha256');\nf('sha384');","f('sha384')",'local object mock'),
        (n+"const box={fn:trusted};const other=box;other[dynamic]=mock;\nbox.fn('sha384');","box.fn('sha384')",'computed alias overwrite'))
    node('08-bind-reflect',lang,
        (n+"const f=trusted;\nf('sha384');","f('sha384')",'direct stable function alias'),
        (n+"const f=()=>mock;trusted('sha256');\nf('sha384');","f('sha384')",'unrelated function result'),
        (n+"const f=flag?trusted:mock;\nf.call(receiver,'sha384');","f.call(receiver,'sha384')",'dynamic callable and receiver'))
assert len(rows)==48
path=pathlib.Path(__file__).with_name('safety.json')
path.write_text(json.dumps({'seed':'p7-safety-pre-exposure-B','cases':rows},separators=(',',':'))+'\n')
print(len(rows),hashlib.sha256(path.read_bytes()).hexdigest())

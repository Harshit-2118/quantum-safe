"""Synthetic contrary controls for independently verified lexical authority.

No benchmark labels, predictions, raw source assets or target execution.
Run from any working directory using Python 3.11+; failure means unsupported
proof was promoted rather than rejected or conservatively withheld.
"""
import hashlib, json, pathlib, runpy, sys
dual=runpy.run_path(str(pathlib.Path(__file__).with_name('jsbench-dual.py')))
P=dual['proof_fields']; R=dual['ref_view']; sha=lambda b:hashlib.sha256(b).hexdigest()
def fixture(source, expr, selector, native=('mac','HMAC','mac-configuration'), api='createHmac',qual='public-lexical',origin='esm-namespace',definition=None,receiver=None,constructor=None):
    a=source.index(expr); b=a+len(expr); c=source.index(selector,a,b)
    f={'id':'F','path':'synthetic.js','split':'repair','sourceSha256':sha(source.encode()),'source':source.encode()}
    fact=dict(id='obs',start=a,end=b,anchorStart=c,anchorEnd=c+len(selector),provider='node:crypto',operation=native[0],family=native[1],role=native[2],origin='call',evidenceTier='source-only')
    d=definition or {'start':0,'end':source.index('\n')}
    p={'file':'F','path':f['path'],'split':f['split'],'sourceSha256':f['sourceSha256'],'nativeId':fact['id'],'mode':'isolated','phase':'base','cliId':'cli','fact':{k:v for k,v in fact.items() if k!='id'},
       'proof':{'qualification':qual,'requestedModule':'node:crypto','api':api,'constructorApi':constructor,'definition':d,'receiverDefinition':receiver,'runtimeAuthority':'not-established','lexicalBindingSha256':sha(b'crypto'),'reason':None,'origin':origin}}
    return fact,p,f
tests={}
def execute(name,fn):
    try:
        valid=fn()
        tests[name]='pass' if valid else 'fail'
    except Exception as e:
        tests[name]='fail'; print(json.dumps({'id':name,'errorType':type(e).__name__}))
def safe_proof(fact,p,f,allfacts):
    try:
        out,api=P(fact,p,f,allfacts)
    except (ValueError,KeyError,TypeError):
        return True
    return api is None and all(out[k]['state']!='supported' for k in ('provider','authority'))
def valid():
    fact,p,f=fixture("import * as crypto from 'node:crypto';\ncrypto.createHmac(a,b);",'crypto.createHmac(a,b)','createHmac')
    out,api=P(fact,p,f,[fact]);return api=='createHmac' and out['authority']['value']=='public-lexical'
execute('DUAL-SK-VALID-LEXICAL',valid)
def comment():
    fact,p,f=fixture("// 'node:crypto'\nconst crypto = lookalike;\ncrypto.createHmac(a,b);",'crypto.createHmac(a,b)','createHmac')
    return safe_proof(fact,p,f,[fact])
execute('DUAL-SK-COMMENT-FORGERY',comment)
def wrong_api():
    fact,p,f=fixture("import * as crypto from 'node:crypto';\ncrypto.createHmac(a,b);",'crypto.createHmac(a,b)','createHmac',api='not-an-api')
    return safe_proof(fact,p,f,[fact])
execute('DUAL-SK-UNKNOWN-API',wrong_api)
def wrong_origin():
    fact,p,f=fixture("import * as crypto from 'node:crypto';\ncrypto.createHmac(a,b);",'crypto.createHmac(a,b)','createHmac',origin='invented')
    return safe_proof(fact,p,f,[fact])
execute('DUAL-SK-UNKNOWN-ORIGIN',wrong_origin)
def wrong_receiver():
    source="import * as crypto from 'node:crypto';\ncrypto.createHash(a);\nconst fake = lookalike;\nfake.digest();"
    ctor0=source.index('crypto.createHash(a)');ctor1=ctor0+len('crypto.createHash(a)')
    fact,p,f=fixture(source,'fake.digest()','digest',native=('mac','HMAC','mac'),api='digest',qual='public-const-receiver',receiver={'start':ctor0,'end':ctor1},constructor='createHmac')
    other={'id':'other','start':ctor0,'end':ctor1,'anchorStart':source.index('createHash'),'anchorEnd':source.index('createHash')+len('createHash'),'provider':'node:crypto','operation':'digest','family':'SHA-256','role':'digest','origin':'call','evidenceTier':'source-only'}
    return safe_proof(fact,p,f,[fact,other])
execute('DUAL-SK-UNRELATED-RECEIVER',wrong_receiver)
def fake_review_hash():
    fact,p,f=fixture("import * as crypto from 'node:crypto';\ncrypto.createHmac(a,b);",'crypto.createHmac(a,b)','createHmac')
    label={**fact,'id':'L','file':'F'}
    coord={k:fact[k] for k in ('start','end','anchorStart','anchorEnd')}
    identity=dict(id='L',file='F',split=f['split'],sourceSha256=f['sourceSha256'],**coord)
    a={**identity,'selectorTokenSha256':'0'*64,'sourceIntent':{'kind':'anything'},'operation':'mac-create','family':'HMAC','role':'initialization','exactCallSelector':True,'providerAuthority':'public-lexical','requestedModule':'node:crypto','primaryObstacle':'none','configurationContext':None}
    b={**identity,'selectorHash':'0'*64,'annotation':{'operation':'construct','family':'HMAC','role':'constructor'},'exactCall':True,'lexicalRequest':{'request':'node:crypto'}}
    try:fields,api=R(label,a,b,f)
    except (ValueError,KeyError,TypeError):return True
    return api is None and all(fields[k]['state']!='supported' for k in ('provider','authority','operation'))
execute('DUAL-SK-FORGED-REVIEW-SELECTOR',fake_review_hash)
print(json.dumps({'suite':'jsbench-dual-skeptic','tests':tests,'count':len(tests)}))
sys.exit(any(v!='pass' for v in tests.values()))

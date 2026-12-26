"""Independent post-implementation adversarial native worker review.
Synthetic controls authored after candidate inspection; not blind challenge.
No target source execution; Python/TypeScript AST worker entry points only.
"""
import argparse,hashlib,json,pathlib,runpy,subprocess
P=pathlib.Path
def sha(b):return hashlib.sha256(b).hexdigest()
def cases():
    py='from mitmproxy.proxy.layers import quic\ndef f(x:quic.QuicTlsData):\n'
    ctor=' x.settings=quic.QuicTlsSettings()\n'
    def pr(i,body,expected):
        return dict(id='XR-P'+i,lang='python',source=py+body,expected=expected)
    def jr(i,s,expected):
        return dict(id='XR-J'+i,lang='javascript',source=s,expected=expected)
    P0=['context-construction'];P1=P0+['verification']
    JS="const c=require('crypto'); "
    return [
        pr('01',ctor+' x.settings.verify_mode=mode\n',P1),
        pr('02',ctor+' opaque(x.settings)\n x.settings.verify_mode=mode\n',P0),
        pr('03',ctor+' y=x.settings\n opaque([y])\n x.settings.verify_mode=mode\n',P0),
        pr('04',ctor+' x.mutate()\n x.settings.verify_mode=mode\n',P0),
        pr('05',ctor+' p=[x.settings]\n opaque(p)\n x.settings.verify_mode=mode\n',P0),
        pr('06',ctor+' x.settings[key]=fake\n x.settings.verify_mode=mode\n',P0),
        pr('07',' if cond:\n  x.settings=quic.QuicTlsSettings()\n else:\n  x.settings=other\n x.settings.verify_mode=mode\n',P0),
        pr('08',' try:\n  x.settings=quic.QuicTlsSettings()\n except Exception:\n  pass\n x.settings.verify_mode=mode\n',P0),
        pr('09',ctor+' y=x.settings\n y.__class__=other\n x.settings.verify_mode=mode\n',P0),
        pr('10',ctor+' del x.settings\n x.settings.verify_mode=mode\n',P0),
        pr('11',ctor+' x.settings.verify_mode += other\n x.settings.verify_mode=mode\n',P0),
        pr('12',ctor+' opaque(x.context)\n x.settings.verify_mode=mode\n',P1),
        pr('13',ctor+' x.settings.__dict__[key]=other\n x.settings.verify_mode=mode\n',P0),
        pr('14',ctor+' if cond:\n  opaque(x.settings)\n x.settings.verify_mode=mode\n',P0),
        pr('15',ctor+' while cond:\n  opaque(x.settings)\n x.settings.verify_mode=mode\n',P0),
        jr('01',JS+"opaque(c); const h=c.createCipheriv('aes-128-gcm',k,iv); h.final();",[]),
        jr('02',JS+"opaque(c); const h=c.createPrivateKey(k); h.export();",[]),
        jr('03',JS+"opaque(c); const h=c.createHash('sha256'); h.digest();",[]),
        jr('04',JS+"const factory=c.createCipheriv; opaque(c); const h=factory('aes-128-gcm',k,iv); h.final();",['cipher-configuration','finalization']),
        jr('05',JS+"const f=x=>x.createCipheriv; opaque(c); const h=f(c)('aes-128-gcm',k,iv); h.final();",[]),
        jr('06',JS+"const h=c.createCipheriv('aes-128-gcm',k,iv); opaque(h); h.final();",['cipher-configuration']),
        jr('07',JS+"opaque(c); const r=new c.X509Certificate(k); r.verify(key);",[]),
        jr('08',JS+"const h=c.createCipheriv('aes-128-gcm',k,iv); opaque(c); h.final();",['cipher-configuration','finalization']),
        jr('09',JS+"const h=c.createPrivateKey(k); h.export();",['private-key-import','key-export']),
        jr('10',JS+"const r=new c.X509Certificate(k); r.verify(key);",['certificate-loading','verification']),
        jr('11',JS+"const f=x=>x.createHash; const factory=f(c); opaque(c); const h=factory('sha256'); h.digest();",['digest-configuration','digest']),
        jr('12',JS+"const f=x=>x.createHash; opaque(c); const h=f(c)('sha256'); h.digest();",[]),
        # Additional post-exposure safety review; never part of sealed challenge.
        dict(id='XR-POST-P01',lang='python',source='import hashlib\nhashlib.sha256=other\ndef f():\n from hashlib import sha256\n return sha256\ndef g(): return f()\ng()(data)\n',expected=[]),
        dict(id='XR-POST-P02',lang='python',source='import hashlib\nopaque(hashlib)\ndef f():\n from hashlib import sha256\n return sha256\ndef g(): return f()\ng()(data)\n',expected=[]),
        dict(id='XR-POST-P03',lang='python',source='def f():\n from hashlib import sha256\n return sha256\ndef g(): return f()\ng()(data)\n',expected=['digest-configuration']),
        dict(id='XR-POST-J01',lang='javascript',source=JS+"const f=x=>c.createHash; f(opaque(c))('sha256')",expected=[]),
        dict(id='XR-POST-J02',lang='javascript',source=JS+"const h=c.createHash; const f=x=>h; f(opaque(c))('sha256')",expected=['digest-configuration']),
        dict(id='XR-POST-J03',lang='javascript',source=JS+"const f=x=>c.createCipheriv; const h=f(opaque(c))('aes-128-gcm',k,iv); h.final();",expected=[]),
        dict(id='XR-POST-J04',lang='javascript',source=JS+"const h=c.createCipheriv; const f=x=>h; const x=f(opaque(c))('aes-128-gcm',k,iv); x.final();",expected=['cipher-configuration','finalization']),
    ]
def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('--python-tree',type=P,required=True);a.add_argument('--js-tree',type=P,required=True);a.add_argument('--phase',required=True);a.add_argument('--out',type=P,required=True)
    z=a.parse_args();py=z.python_tree.resolve()/'src/lib/recovery-python.py';js=z.js_tree.resolve()/'src/lib/recovery-javascript.mjs'
    cs=cases();sources={i['id']:i for i in cs};worker=runpy.run_path(str(py))['extract']
    jr=[x for x in cs if x['lang']=='javascript']
    program="""import fs from 'node:fs';import {pathToFileURL} from 'node:url'; const rows=JSON.parse(fs.readFileSync(0,'utf8')); const {scanRecoveryJavaScript}=await import(pathToFileURL(process.argv[1]).href); console.log(JSON.stringify(rows.map(r=>({id:r.id,...scanRecoveryJavaScript(r.source,'javascript')}))));"""
    r=subprocess.run(['node','--input-type=module','-e',program,str(js)],input=json.dumps(jr).encode(),capture_output=True,timeout=60,check=True)
    outputs={x['id']:x for x in json.loads(r.stdout)}
    for x in cs:
        if x['lang']=='python':outputs[x['id']]=worker(x['source'])
    results=[]
    for cid,x in sources.items():
        o=outputs[cid];actual=[f['role'] for f in o['facts']];passed=sorted(actual)==sorted(x['expected'])
        results.append(dict(id=cid,phase=z.phase,language=x['lang'],sourceSha256=sha(x['source'].encode()),
             workerSha256=sha((py if x['lang']=='python' else js).read_bytes()),parserStatus=o['status'],reasons=o['reasons'],
             expected=x['expected'],observed=actual,facts=[{k:f[k] for k in ('provider','family','operation','role','start','end')} for f in o['facts']],status='pass' if passed else 'fail'))
    z.out.write_text(''.join(json.dumps(r,sort_keys=True,separators=(',',':'))+'\n' for r in results),encoding='utf8')
    tests={r['id']:r['status'] for r in results};fails=[k for k,v in tests.items() if v=='fail'];print(json.dumps(dict(tests=tests,passCount=len(tests)-len(fails),failCount=len(fails),failingIds=fails)))
    return bool(fails)
if __name__=='__main__':raise SystemExit(main())

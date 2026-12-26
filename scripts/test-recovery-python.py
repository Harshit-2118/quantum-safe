"""Inert, source-only extractor controls (no scanned code executed)."""
import json,pathlib,subprocess,sys,hashlib,runpy
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=ROOT/'src/lib/recovery-python.py'
EXTRACT=runpy.run_path(str(WORKER))["extract"]

CASES={
 'PYREC-01':("from django.utils.crypto import get_random_string as gen, constant_time_compare as eq\ndef run(a,b):\n return gen(16),eq(a,b)\n",2),
 'PYREC-02':("from django.utils.crypto import get_random_string as gen\ndef run(gen):\n return gen(16)\n",0),
 'PYREC-03':("from django.utils.crypto import get_random_string as gen\ndef run():\n gen(16)\n gen=lambda x:x\n",0),
 'PYREC-04':("from django.utils.crypto import salted_hmac as mac, pbkdf2 as kdf\nmac(s,v,algorithm=algo)\nkdf(p,s,n)\n",2),
 'PYREC-05':("from other import salted_hmac, pbkdf2\nsalted_hmac(s,v)\npbkdf2(p,s,n)\n",0),
 'PYREC-06':("import secrets as sec\ndef run():\n return sec.choice(x),sec.compare_digest(a,b)\n",2),
 'PYREC-07':("import secrets as sec\nsec.choice = replacement\ndef run():return sec.choice(chars)\n",0),
 'PYREC-08':("from OpenSSL import SSL as tls\nctx=tls.Context(tls.TLS_CLIENT_METHOD)\nctx.set_verify(policy,None)\nctx.set_cipher_list(ciphers)\n",3),
 'PYREC-09':("from OpenSSL import SSL as tls\nctx=tls.Context(tls.TLS_CLIENT_METHOD)\nctx=foreign()\nctx.set_verify(policy,None)\n",1),
 'PYREC-10':("from OpenSSL import SSL\nctx=SSL.Context(0)\nif flag:ctx=foreign()\nctx.set_verify(mode,None)\n",1),
 'PYREC-11':("from OpenSSL import SSL\nctx=SSL.Context(0)\nalias=ctx\nalias.set_verify(m,None)\nopaque(alias)\nctx.set_cipher_list(c)\n",2),
 'PYREC-12':("import ssl\na=ssl.SSLContext(0)\nb=ssl.SSLContext(0)\nopaque(a)\na.check_hostname=False\nb.check_hostname=True\n",3),
 'PYREC-13':("import ssl\nctx=ssl.SSLContext(0)\nif flag:ctx.verify_mode=one\nelse:ctx.verify_mode=two\n",3),
 'PYREC-14':("import requests as req\nreq.get(url,verify=setting,cert=path)\nreq.post(url)\n",2),
 'PYREC-15':("import urllib3\np=urllib3.PoolManager(cert_reqs=mode,ca_certs=path)\np.request('GET',url)\n",2),
 'PYREC-16':("from other import PoolManager\np=PoolManager(cert_reqs=mode)\np.request('GET',url,cert_reqs=mode)\n",0),
 'PYREC-17':("from OpenSSL import SSL\ndef make():\n c=SSL.Context(0)\n c.set_options(opts)\n return c\ndef use():\n ctx=make()\n ctx.set_verify(mode,None)\n",3),
 'PYREC-18':("from OpenSSL import SSL\ndef make():\n c=SSL.Context(0)\n opaque(c)\n return c\ndef use():\n ctx=make()\n ctx.set_verify(mode,None)\n",1),
 'PYREC-19':("from OpenSSL import SSL\ndef make():\n c=SSL.Context(0)\n if flag:return foreign()\n return c\ndef use():\n ctx=make()\n ctx.set_verify(mode,None)\n",1),
 'PYREC-20':("import hashlib\nx='😀'; hashlib.sha256(a); hashlib.sha1(b)\r\n",2),
 'PYREC-21':("from django.utils.crypto import get_random_string\n# get_random_string(1)\ntext='get_random_string(2)'\n",0),
 'PYREC-22':("from OpenSSL import SSL\nSSL._lib.SSL_CTX_set_min_proto_version(ctx, v)\n",1),
 'PYREC-23':("from OpenSSL import SSL\nSSL=foreign()\nSSL._lib.SSL_CTX_set_min_proto_version(ctx,v)\n",0),
 'PYREC-24':("import hashlib as h\n[h.sha256(a) for h in lookalikes]\n",0),
 'PYREC-25':("from .crypto import get_random_string\nget_random_string(4)\n",0),
 'PYREC-26':("import ssl\nctx=ssl.SSLContext(0)\nctx.set_ciphers=foreign\nctx.set_ciphers(x)\n",1),
 'PYREC-27':("from django.core import signing as sig\nsig.dumps(obj);sig.loads(data)\n",2),
 'PYREC-36':("import os as system\nroot=system.environ.get('REQUESTS_CA_BUNDLE') or system.environ.get('CURL_CA_BUNDLE')\n",2),
 'PYREC-37':("import os\nroot=os.getenv('PASSWORD')\nroot=os.getenv(key)\n",0),
 'PYREC-38':("import os\ndef f(os):return os.environ.get('REQUESTS_CA_BUNDLE')\n",0),
 'PYREC-39':("from mitmproxy.net import tls as t\nt.create_proxy_server_context(min_version=v,verify=mode,ca_path=path)\n",3),
 'PYREC-40':("from another.net import tls as t\nt.create_proxy_server_context(min_version=v,verify=mode,ca_path=path)\n",0),
 'PYREC-42':("from mitmproxy.net import tls as t\nopaque(t.Version[key])\nt.create_proxy_server_context(verify=mode)\n",1),
 'PYREC-43':("from mitmproxy.net import tls as t\nopaque(t)\nt.create_proxy_server_context(verify=mode)\n",0),
 'PYREC-41':("from mitmproxy.net import tls as t\nt=foreign()\nt.create_proxy_server_context(min_version=v,verify=mode,ca_path=path)\n",0),
 'PYREC-34':("import ssl\nalias=ssl\nalias.SSLContext=foreign\ndef f():return ssl.SSLContext(0)\n",0),
 'PYREC-35':("import ssl\nalias=ssl\nsetattr(alias,'SSLContext',foreign)\ndef f():return ssl.SSLContext(0)\n",0),
 'PYREC-28':("import ssl\nwith opaque() as ssl:\n ssl.SSLContext(0)\n",0),
}

def cold(source):
 r=subprocess.run([sys.executable,'-I','-B',str(WORKER)],input=json.dumps({"source":source}),text=True,capture_output=True,timeout=10,check=True)
 return json.loads(r.stdout)

def run(source):
 return EXTRACT(source)

def main():
 results={}
 for ident,(source,count) in CASES.items():
  result=run(source);facts=result['facts']
  assert len(facts)==count,(ident,count,result)
  assert len({(f['start'],f['end'],f['provider'],f['role']) for f in facts})==count,ident
  for f in facts:
   assert 0<=f['start']<=f['anchorStart']<f['anchorEnd']<=f['end']<=len(source),ident
   assert f['evidenceTier']=='source-only' and f['uncertainty'] in ('runtime-unverified','effective-setting-unresolved','algorithm-unresolved'),ident
   for k in ('provider','family','operation','role','uncertainty','explanation'):
    assert len(f[k])<=120 and '😀' not in f[k] and 'CANARY' not in f[k],ident
  results[ident]='pass'
 u=run(CASES['PYREC-20'][0])['facts']
 assert [CASES['PYREC-20'][0][f['anchorStart']:f['anchorEnd']] for f in u]==['hashlib.sha256','hashlib.sha1']
 assert run("x = (")['status']=='partial'
 assert run("x='a'\rprint(x)")['status']=='partial'
 assert run("x='"+("a"*524288)+"'")['status']=='rejected'
 assert cold(CASES['PYREC-17'][0])==run(CASES['PYREC-17'][0])
 results.update({'PYREC-29':'pass','PYREC-30':'pass','PYREC-31':'pass','PYREC-32':'pass','PYREC-33':'pass'})
 print(json.dumps({'tests':results,'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest(),'exit':0,'assertionCases':len(results)}))
if __name__=='__main__':main()

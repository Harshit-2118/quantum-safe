"""Native bounded callable-transfer source controls. Never execute fixtures."""
import hashlib,json,pathlib,runpy,sys
ROOT=pathlib.Path(__file__).resolve().parents[1]
WORKER=pathlib.Path(sys.argv[1]) if len(sys.argv)>1 else ROOT/'src/lib/recovery-python.py'
extract=runpy.run_path(str(WORKER))['extract']
I="from hashlib import sha256 as digest\ndef relay(value):return value\n"
C="import hashlib as h\ndef choose():return h.sha256\ndef forward():return choose()\n"
cases=[
 ("EXT-H01-identity-direct",I+"relay(digest)(payload)",1,"relay(digest)"),
 ("EXT-H02-identity-alias",I+"chosen=relay(digest)\nchosen(payload)",1,"chosen"),
 ("EXT-H03-identity-deferred",I+"def run():return relay(digest)(payload)",1,"relay(digest)"),
 ("EXT-H04-identity-foreign","from other import sha256 as digest\ndef relay(value):return value\nrelay(digest)(payload)",0,None),
 ("EXT-H05-identity-decorated","from hashlib import sha256 as digest\n@decorator\ndef relay(value):return value\nrelay(digest)(payload)",0,None),
 ("EXT-H06-identity-mutating","from hashlib import sha256 as digest\ndef relay(value):\n opaque(value)\n return value\nrelay(digest)(payload)",0,None),
 ("EXT-H07-identity-rebound",I+"relay=other\nrelay(digest)(payload)",0,None),
 ("EXT-H08-identity-opaque-helper",I+"opaque(relay)\nrelay(digest)(payload)",0,None),
 ("EXT-H09-identity-provider-escape",I+"opaque(digest)\nrelay(digest)(payload)",0,None),
 ("EXT-H10-identity-alias-escape",I+"chosen=relay(digest)\nopaque(chosen)\nchosen(payload)",0,None),
 ("EXT-H11-identity-late-rebind",I+"def run():return relay(digest)(payload)\ndigest=other",0,None),
 ("EXT-H12-identity-shadow",I+"def run(relay):return relay(digest)(payload)",0,None),
 ("EXT-H13-identity-spread",I+"relay(*args)(payload)",0,None),
 ("EXT-H14-identity-keyword",I+"relay(value=digest)(payload)",0,None),
 ("EXT-H15-identity-other-transfer",I+"def f(relay):relay(digest)\nrelay(digest)(payload)",0,None),
 ("EXT-H16-chain-direct",C+"forward()(payload)",1,"forward()"),
 ("EXT-H17-chain-alias",C+"chosen=forward()\nchosen(payload)",1,"chosen"),
 ("EXT-H18-chain-three",C+"def another():return forward()\nanother()(payload)",1,"another()"),
 ("EXT-H19-chain-decorated","import hashlib as h\ndef choose():return h.sha256\n@opaque\ndef forward():return choose()\nforward()(payload)",0,None),
 ("EXT-H20-chain-escape",C+"opaque(forward())\nforward()(payload)",0,None),
 ("EXT-H21-chain-provider-escape",C+"opaque(h)\nforward()(payload)",0,None),
 ("EXT-H22-chain-late-rebind",C+"def run():return forward()(payload)\nchoose=other",0,None),
 ("EXT-H23-chain-side-effect","import hashlib as h\ndef choose():return h.sha256\ndef forward():\n opaque()\n return choose()\nforward()(payload)",0,None),
 ("EXT-H24-chain-cycle","def first():return second()\ndef second():return first()\nfirst()(payload)",0,None),
 ("EXT-H25-chain-mutated-module",C+"h.sha256=other\nforward()(payload)",0,None),
 ("EXT-H26-chain-argument","import hashlib as h\ndef choose():return h.sha256\ndef forward(x):return choose()\nforward(opaque)(payload)",0,None),
 ("EXT-H27-chain-long","import hashlib as h\ndef f0():return h.sha256\n"+''.join(f"def f{i}():return f{i-1}()\n" for i in range(1,15))+"f14()(payload)",0,None),
 ("EXT-H28-chain-shadow",C+"def run(forward):return forward()(payload)",0,None),
 ("EXT-H29-identity-dynamic",I+"globals()\nrelay(digest)(payload)",0,None),
 ("EXT-H30-chain-formatted","\ufeff"+(C+"# 😀\r\nforward()(\r\n payload\r\n)").replace("\n","\n"),1,"forward()"),
 ("EXT-H31-chain-namespace-dunder",C+"h.__dict__.update(sha256=foreign)\nforward()(payload)",0,None),
 ("EXT-H32-chain-dunder-setattr",C+"h.__setattr__('sha256',foreign)\nforward()(payload)",0,None),
 ("EXT-H33-identity-namespace-dunder","import hashlib as h\ndef relay(value):return value\nh.__dict__.update(sha256=foreign)\nchosen=relay(h.sha256)\nchosen(payload)",0,None),
 ("EXT-H34-chain-neighbor-direct",C+"h.sha256(other)\nforward()(payload)",2,None),
 ("EXT-H35-local-import-chain-after-provider-write","import hashlib as h\nh.sha256=foreign\ndef choose():\n from hashlib import sha256\n return sha256\ndef forward():return choose()\nforward()(payload)",0,None),
 ("EXT-H36-local-import-chain-after-provider-escape","import hashlib as h\nopaque(h)\ndef choose():\n from hashlib import sha256\n return sha256\ndef forward():return choose()\nforward()(payload)",0,None),
 ("EXT-H37-local-import-chain-positive","def choose():\n from hashlib import sha256\n return sha256\ndef forward():return choose()\nforward()(payload)",1,"forward()"),
 ("EXT-H38-local-import-chain-unrelated-provider","import secrets as sec\nopaque(sec)\ndef choose():\n from hashlib import sha256\n return sha256\ndef forward():return choose()\nforward()(payload)",1,"forward()"),
 ("EXT-H39-local-import-chain-provider-alias","import hashlib as h\na=h\na.sha256=foreign\ndef choose():\n from hashlib import sha256\n return sha256\ndef forward():return choose()\nforward()(payload)",0,None),
 ("EXT-H40-identity-reimport-after-write","import hashlib as h\nh.sha256=foreign\ndef relay(value):return value\ndef use():\n from hashlib import sha256\n return relay(sha256)(payload)",0,None),
]
result={}
for id,s,count,anchor in cases:
 out=extract(s);facts=out['facts']
 ok=len(facts)==count and all(f['provider']=='hashlib' and f['family']=='SHA-256' and f['operation']=='digest' and f['evidenceTier']=='source-only' for f in facts)
 if ok and anchor is not None:
  f=facts[0];ok=s[f['anchorStart']:f['anchorEnd']]==anchor and 0<=f['start']<=f['anchorStart']<f['anchorEnd']<=f['end']<=len(s)
 result[id]={'status':'pass' if ok else 'fail','facts':len(facts)}
print(json.dumps({'tests':result,'pass':sum(x['status']=='pass' for x in result.values()),'workerSha256':hashlib.sha256(WORKER.read_bytes()).hexdigest()}))
sys.exit(any(x['status']=='fail' for x in result.values()))

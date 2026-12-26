"""Offline AST controls for narrowly proven zero-argument callable helpers."""
import pathlib,runpy,sys,json,hashlib
worker=pathlib.Path(sys.argv[1]).resolve()
extract=runpy.run_path(str(worker))['extract']
cases={
  'direct-return':("from hashlib import sha256 as digest\ndef get():return digest\nget()(data)",1),
  'namespace-return':("import hashlib as h\ndef get():return h.sha256\nget()(data)",1),
  'local-import-return':("def get():\n from hashlib import sha256 as h\n return h\nget()(data)",1),
  'assignment-return':("from hashlib import sha256 as h\ndef get():return h\nf=get()\nf(data)",1),
  'deferred-caller':("from hashlib import sha256 as h\ndef get():return h\ndef use():return get()(data)",1),
  'late-provider-rebind':("import hashlib as h\ndef get():return h.sha256\nh=foreign\nget()(data)",0),
  'late-helper-rebind':("from hashlib import sha256 as h\ndef get():return h\nget=foreign\nget()(data)",0),
  'module-member-rebind':("import hashlib as h\ndef get():return h.sha256\nh.sha256=foreign\nget()(data)",0),
  'decorated-helper':("from hashlib import sha256 as h\n@decorator\ndef get():return h\nget()(data)",0),
  'multiple-return':("from hashlib import sha256 as h\ndef get():\n if flag:return h\n return foreign\nget()(data)",0),
  'opaque-helper':("from hashlib import sha256 as h\ndef get():return opaque(h)\nget()(data)",0),
  'helper-escape':("from hashlib import sha256 as h\ndef get():return h\nopaque(get)\nget()(data)",0),
  'provider-escape':("import hashlib as h\ndef get():return h.sha256\nopaque(h)\nget()(data)",0),
  'returned-alias-escape':("from hashlib import sha256 as h\ndef get():return h\nf=get()\nopaque(f)\nf(data)",0),
  'returned-alias-rebind':("from hashlib import sha256 as h\ndef get():return h\nf=get()\nf=foreign\nf(data)",0),
  'helper-arg':("from hashlib import sha256 as h\ndef get(x):return h\nget(1)(data)",0),
  'wrong-provider':("from foreign import sha256 as h\ndef get():return h\nget()(data)",0),
  'namespace-dynamic':("from hashlib import sha256 as h\ndef get():return h\nglobals()['get']=foreign\nget()(data)",0),
  'helper-name-shadow':("from hashlib import sha256 as h\ndef get():return h\ndef other(get):return get()(data)",0),
}
results={}
for id,(source,n) in cases.items():
 r=extract(source);f=r['facts'];ok=len(f)==n and all(x['family']=='SHA-256' and x['provider']=='hashlib' and x['evidenceTier']=='source-only' for x in f)
 results[id]={'status':'pass' if ok else 'fail','facts':len(f)}
print(json.dumps({'tests':results,'pass':sum(x['status']=='pass' for x in results.values()),'workerSha256':hashlib.sha256(worker.read_bytes()).hexdigest()}))
sys.exit(any(x['status']!='pass' for x in results.values()))

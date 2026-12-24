"""Native advanced CLI key wrap source-role and provenance controls."""
import argparse,hashlib,json,subprocess,sys,tempfile
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path(__file__).resolve().parents[2]);a=p.parse_args();R=a.root.resolve()
A=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')]
W='from cryptography.hazmat.primitives.keywrap import aes_key_wrap as wrap,aes_key_unwrap as unwrap\n';E='from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n'
cases=[]
def t(id,src,expected,fn):cases.append((id,src,expected,fn))
def rel(x,edges,op,kind=None):return [b for a,t,b in edges if a['operation']==op and (kind is None or t==kind)]
def has(o,operation,ev='bound-call'):return any(x['operation']==operation and x['family']=='AES API' and x['provider']=='python-cryptography' and x['evidence']==ev for x in o)
t('33-05',W+'blob=wrap(kek,key)\n','exact bound Python aes_key_wrap role; no GCM encryption or verification claim',lambda o,e:has(o,'wrap') and not any(x['operation'] in ('encryption','verification') and x['family']=='AES-GCM' for x in o))
t('65-07',E+W+'key=AESGCM.generate_key(bit_length=256)\nblob=wrap(kek,key)\n','wrap operation references exact prior generated key site on wraps edge',lambda o,e:(lambda z:len(z)==1 and z[0]['origin']=='generated' and z[0]['position']['line']==3)(rel(o,e,'wrap','wraps')))
t('65-08',W+'wrap=mock\nblob=wrap(kek,key)\n','shadowed wrap alias cannot invent provider evidence',lambda o,e:not has(o,'wrap'))
t('65-09',W+'bad=wrap(kek)\ngood=wrap(kek,key)\n','missing required argument unresolved and later valid wrap recovered',lambda o,e:has(o,'wrap','unknown') and has(o,'wrap'))
t('KWR-05',E+W+'key=AESGCM.generate_key(bit_length=128)\nblob=wrap(kek,key)\na=AESGCM(blob)\n','wrapped ciphertext is not usable generated AES key',lambda o,e:any(x['operation']=='constructor' and x['evidence']=='unknown' for x in o) and not rel(o,e,'constructor'))
t('KWR-06',E+W+'raw=unwrap(kek,ciphertext)\na=AESGCM(raw)\n','source unwrap role and later consumer origin preserved, no creation claim',lambda o,e:has(o,'unwrap') and any(x['origin']=='imported' for x in rel(o,e,'constructor')) and not rel(o,e,'unwrap','creates'))
t('KWR-07',W+'unwrap(kek)\n','malformed unwrap call explicitly unknown',lambda o,e:has(o,'unwrap','unknown'))
t('KWR-08','from cryptography.hazmat.primitives.keywrap import aes_key_wrap_with_padding as w\nw(kek,key)\n','documented padded key wrap role exact',lambda o,e:has(o,'wrap'))
t('KWR-09','from cryptography.hazmat.primitives.keywrap import aes_key_unwrap_with_padding as u\nu(kek,blob)\n','documented padded unwrap role exact',lambda o,e:has(o,'unwrap'))
t('KWR-10',W+'wrap(wrapping_key=kek,key_to_wrap=key)\n','explicit keyword signature binding accepted',lambda o,e:has(o,'wrap'))
t('KWR-11',W+'wrap(kek,key,wrapping_key=other)\n','duplicate positional and keyword binding remains unknown',lambda o,e:has(o,'wrap','unknown'))
t('KWR-12',E+W+'key=AESGCM.generate_key(bit_length=128)\nblob=wrap(kek,key)\nunwrap(kek,key)\n','known plaintext generated key not treated as wrapped ciphertext input',lambda o,e:has(o,'unwrap','unknown'))
t('KWR-13',W+'blob=wrap(b"PRIVATE_SYNTH_KEK",b"PRIVATE_SYNTH_KEY")\n','no raw key material or source names serialized',lambda o,e:has(o,'wrap') and 'PRIVATE_SYNTH' not in json.dumps([o,e]))
B='import boto3\nk=boto3.client("kms")\n'
t('KWR-14',B+W+'managed=k.create_key()["KeyMetadata"]["KeyId"]\nwrap(kek,managed)\n','managed KeyId string handle not plaintext target bytes; create retained',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap') and any(x['operation']=='create' and x['provider']=='python-boto3-kms' for x in o))
t('KWR-15',B+W+'managed=k.create_key()["KeyMetadata"]["KeyId"]\nwrap(managed,opaque_key)\n','managed KeyId cannot be wrapping plaintext authority',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap'))
t('KWR-16',W+'wrap(kek,"PRIVATE_SYNTH_KEYID")\n','known string target not bytes, no leaked literal',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap') and 'PRIVATE_SYNTH_KEYID' not in json.dumps([o,e]))
t('KWR-17',W+'wrap(kek,{"key":value})\n','known mapping is not wrapped key bytes',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap'))
t('KWR-18',W+'from pathlib import Path\nwrap(kek,Path("PRIVATE_SYNTH_PATH"))\n','file object itself is not key bytes',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap'))
t('KWR-19',W+'from pathlib import Path\nwrap(kek,Path("PRIVATE_SYNTH_PATH").read_bytes())\n','explicit read_bytes source reference can be wrapped, without file reading',lambda o,e:has(o,'wrap') and any(k['origin']=='file-reference' for k in rel(o,e,'wrap','wraps')) and 'PRIVATE_SYNTH_PATH' not in json.dumps([o,e]))
t('KWR-20',W+'data=opaque_factory()\nwrap(kek,data)\n','unknown source arg permits exact bound API call but unknown target origin',lambda o,e:has(o,'wrap') and any(k['origin']=='unknown' and k['role']=='unknown' for k in rel(o,e,'wrap','wraps')))
t('KWR-21',B+W+'data=k.generate_data_key(KeyId=alias,KeySpec="AES_256")\nwrap(kek,data["Plaintext"])\n','actual source plaintext data-key field retains generated provenance, not KeyId',lambda o,e:has(o,'wrap') and any(k['origin']=='generated' for k in rel(o,e,'wrap','wraps')))
t('KWR-22',W+'import os\nwrap(kek,os.getenv("PRIVATE_SYNTH_ENV"))\n','direct environment reference not asserted as decoded key bytes',lambda o,e:has(o,'wrap','unknown') and not rel(o,e,'wrap'))
t('KWR-23',B+W+'managed=k.create_key()["KeyMetadata"]["KeyId"]\nunwrap(kek,managed)\n','managed identifier is not wrapped ciphertext bytes',lambda o,e:has(o,'unwrap','unknown') and not rel(o,e,'unwrap'))
with tempfile.TemporaryDirectory(prefix='qs-wrap-') as d:
 z=Path(d);root=z/'sources';root.mkdir();files=[]
 for i,(_,src,_,_) in enumerate(cases,1):
  name=f'case_{i:03d}.py';data=src.encode();(root/name).write_bytes(data);files.append(dict(path=name,sha256=hashlib.sha256(data).hexdigest()))
 man=z/'manifest.json';man.write_text(json.dumps(dict(version=1,files=files)));out=z/'out.json'
 q=subprocess.run(A+['scan','--manifest',str(man),'--data-root',str(root),'--output',str(out),'--local'],capture_output=True,timeout=180)
 g=json.loads(out.read_bytes()) if out.is_file() else {}
 by={r['id']:r for r in g.get('components',[])}
 rows=[]
 for i,(id,src,expect,fn) in enumerate(cases,1):
  ops=[r for r in by.values() if r['kind']=='operation' and r['position']['ordinal']==i]
  ids={r['id'] for r in ops};edges=[(by[x['from']],x['type'],by[x['to']]) for x in g.get('relationships',[]) if x['from'] in ids and by[x['to']]['kind']=='key']
  try:ok=bool(fn(ops,edges)) and bool(g) and g['coverage'][i-1]['status'] in ('parsed','partial');obs='verified' if ok else 'contrary assertion'
  except Exception as e:ok=False;obs=type(e).__name__
  if not ok:obs+=' '+json.dumps([(r['family'],r['operation'],r['evidence']) for r in ops],separators=(',',':'))[:500]
  rows.append(dict(id=id,expected=expect,observed=obs,state='pass' if ok else 'fail',exit=q.returncode,sourceSha256=hashlib.sha256(src.encode()).hexdigest()))
print(json.dumps(dict(rows=rows,counts={s:sum(r['state']==s for r in rows) for s in ('pass','fail')})))
sys.exit(any(r['state']!='pass' for r in rows))

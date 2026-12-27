"""Private opt-in exploratory JSON receipt cache, never used for final verification.
No parser code or target content is imported. Each dependency group is a digest of
an explicitly enumerated byte set; callers with unknown dependencies MUST pass
None and bypass the cache. Receipts use a closed schema and bounded JSON read.
"""
from __future__ import annotations
from hashlib import sha256
import json, os, re, stat
from pathlib import Path

FIELDS=('source','code','runtime','platform','flags','dependencies','contract','mode','schema')
LIMIT=8*1024*1024
DIGEST=re.compile(r'[0-9a-f]{64}\Z')
def canonical(obj):return json.dumps(obj,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode('ascii')
def digest(data):return sha256(data).hexdigest()
def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('duplicate key')
        result[k]=v
    return result
def parse(data):return json.loads(data,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid constant')))
def key(parts, *, final=False):
    if final or parts is None:return None
    if set(parts)!=set(FIELDS):raise ValueError('incomplete cache dependency scope')
    if not all(isinstance(v,str) and DIGEST.fullmatch(v) for v in parts.values()):raise ValueError('cache fields require SHA256')
    return digest(canonical({'version':1,'parts':parts}))
def file_digest(root, members):
    """Require canonical relative names, regular files; never walk source roots."""
    root=Path(root).resolve(strict=True);out={}
    for k in sorted(members):
        p=Path(k)
        if p.is_absolute() or p.as_posix()!=k or any(x in ('..','.') for x in p.parts) or k in out:raise ValueError('invalid dependency member')
        path=root/p
        if any((root/parent).is_symlink() for parent in p.parents) or path.is_symlink() or not path.is_file():raise ValueError('unavailable dependency')
        out[k]=digest(path.read_bytes())
    return digest(canonical(out))
def read(root,k):
    if k is None:return None
    if not isinstance(k,str) or not DIGEST.fullmatch(k):raise ValueError('invalid key')
    p=Path(root)/f'{k}.json'
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size>LIMIT:return None
        with p.open('rb') as f:b=f.read(LIMIT+1)
        if len(b)>LIMIT:return None
        r=parse(b)
        if type(r) is not dict or set(r)!={'version','key','payloadSha256','payload'} or r['version']!=1 or r['key']!=k:return None
        if digest(canonical(r['payload']))!=r['payloadSha256']:return None
        return r['payload']
    except (OSError,ValueError,TypeError,RecursionError):return None
def write(root,k,payload):
    if k is None:return False
    if not isinstance(k,str) or not DIGEST.fullmatch(k):raise ValueError('invalid key')
    root=Path(root)
    if root.is_symlink():raise ValueError('linked cache directory')
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    record={'version':1,'key':k,'payloadSha256':digest(canonical(payload)),'payload':payload}
    b=canonical(record)
    if len(b)>LIMIT:raise ValueError('cache budget exceeded')
    path=root/f'{k}.json'
    # No overwrite or aliases. Collisions must be handled as cache misses.
    try:
        with path.open('xb') as f:f.write(b)
    except FileExistsError:return False
    return True

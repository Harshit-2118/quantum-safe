#!/usr/bin/env python3
"""Derive a deterministic capture manifest from a verified pre-output transfer seal."""
import argparse,json,hashlib
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('sealed',type=Path);p.add_argument('out',type=Path);args=p.parse_args()
r=args.sealed.resolve(); seal=json.loads((r/'SEALED.json').read_text()); result=[]
for f,h in sorted(seal['files'].items()):
 src=r/f
 if not src.is_file() or src.is_symlink() or hashlib.sha256(src.read_bytes()).hexdigest()!=h:raise SystemExit('seal file/hash mismatch')
 if not f.startswith('source/') or not f.endswith(('.cjs','.js','.ts')): continue
 _,project,rel=f.split('/',2);pid=project.split('-')[0]
 result.append(dict(id=pid+'-'+str(sum(x['group']==pid for x in result)+1),group=pid,localPath=str(src),relativePath=rel,sha256=h,stratum='transfer'))
assert len(result)==55 and len({x['group'] for x in result})==24
with args.out.open('x') as out: json.dump(result,out,sort_keys=True,indent=2);out.write('\n')

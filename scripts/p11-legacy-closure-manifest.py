"""Prepare private manifest for original source-only closure AST reader.
Only exact validated development-source files, no inference from opaque names.
"""
import json,sys
from pathlib import Path
root,ref,out=map(lambda x:Path(x).resolve(),sys.argv[1:]);assert not any(out.is_relative_to(x)for x in(root,ref)) and not out.exists();sys.path.insert(0,str(root/'scripts'))
import parity_provenance as p
files=p.validate_manifest(ref);assert len(files)==31
M=[{'id':r['id'],'group':r['repo'],'relativePath':'/'.join(r['path'].split('/')[2:]),'localPath':str(ref/r['path']),'sha256':r['sha256']}for r in files if r['language']in('javascript','typescript')];assert len(M)==19
with out.open('x')as f:json.dump(M,f,sort_keys=True,separators=(',',':'))
print('19 verified JS/TS development inputs, source-only closure manifest; keep private')

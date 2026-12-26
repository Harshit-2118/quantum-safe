"""Verify offline benchmark source identities, deduplication, and whole-repository split."""
import argparse, hashlib, json, pathlib

def sha(data): return hashlib.sha256(data).hexdigest()
def read_under(root, rel):
    p=pathlib.PurePosixPath(rel)
    if p.is_absolute() or any(x in ('..','.') for x in p.parts) or '\\' in rel or not p.parts:
        raise ValueError('invalid relative path')
    f=root.joinpath(*p.parts)
    if any(x.is_symlink() for x in [f,*f.parents] if x!=root and root in x.parents): raise ValueError('symlink')
    if not f.is_file() or not f.resolve().is_relative_to(root.resolve()): raise ValueError('outside or missing file')
    return f.read_bytes()

def audit(handoff, source, split):
    files=json.loads((handoff/'expansion.json').read_bytes())
    if len(files)!=31 or len({r['id'] for r in files})!=31: raise ValueError('wrong expansion population')
    old=json.loads((handoff/'reference/source-index.json').read_bytes())['files']
    original={p:sha(read_under(source,p)) for p in old}
    if original!=old: raise ValueError('V2 bytes changed')
    s=json.loads(split.read_bytes());by={r['id']:r for r in s}
    if len(s)!=31 or set(by)!={r['id'] for r in files}:raise ValueError('split population')
    groups={}; digests={};out=[]
    for r in files:
        b=read_under(handoff,r['path']); l=read_under(handoff,r['license']); digest=sha(b)
        blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
        if (digest,blob)!=(r['sha256'],r['blob']) or not l: raise ValueError('blob/license mismatch')
        v=by[r['id']]
        if v['sha256']!=digest or v['repo']!=r['repo'] or v['split'] not in ('repair','replication'):raise ValueError('stale split')
        if groups.setdefault(r['repo'],v['split'])!=v['split']:raise ValueError('group split')
        if digest in digests and digests[digest]!=v['split']:raise ValueError('duplicate across splits')
        digests[digest]=v['split'];out.append({'id':r['id'],'repo':r['repo'],'split':v['split'],'sha256':digest,'blob':blob,'licenseSha256':sha(l),'bytes':len(b),'duplicateOriginal':digest in original.values(),'role':r['role']})
    if len(groups)!=6 or set(groups.values())!={'repair','replication'}:raise ValueError('missing group')
    return {'tests':{'blob-and-license':'pass','original-digest-preservation':'pass','whole-repo-split':'pass'},'records':out,'groups':groups,'distinctExpansionBytes':len(digests),'originalIndexedFiles':len(original),'duplicateExpansionOriginalCount':sum(x['duplicateOriginal'] for x in out),'splitSha256':sha(split.read_bytes())}

def main():
    p=argparse.ArgumentParser();p.add_argument('--handoff',type=pathlib.Path,required=True);p.add_argument('--source',type=pathlib.Path,required=True);p.add_argument('--split',type=pathlib.Path,required=True);p.add_argument('--out',type=pathlib.Path,required=True);a=p.parse_args(); result=audit(a.handoff.resolve(),a.source.resolve(),a.split.resolve());a.out.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n'); print(json.dumps({k:v for k,v in result.items() if k!='records'},sort_keys=True))
if __name__=='__main__':main()

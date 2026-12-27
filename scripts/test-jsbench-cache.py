"""Real cache key invalidations and receipt corruption controls; local temp only."""
import hashlib,json,pathlib,runpy,tempfile,time,sys
M=runpy.run_path(str(pathlib.Path(__file__).with_name('jsbench-cache.py'))); results=[]
def case(cid,fn):
    try: fn(); state='pass'
    except AssertionError: state='fail'
    results.append({'id':cid,'state':state})
def need(x):assert x
def rejects(fn):
    try:fn()
    except ValueError:return True
    return False
with tempfile.TemporaryDirectory() as tmp:
    p=pathlib.Path(tmp); groups={x:M['digest'](x.encode()) for x in M['FIELDS']}; k=M['key'](groups);obj={'facts':[{'id':'synthetic-1','operation':'decode'}]}
    case('cache-miss',lambda:need(M['read'](p,k) is None))
    case('cache-roundtrip',lambda:need(M['write'](p,k,obj) and M['read'](p,k)==obj))
    case('cache-no-overwrite',lambda:need(not M['write'](p,k,{'different':True}) and M['read'](p,k)==obj))
    for field in M['FIELDS']:
        case('cache-change-'+field,lambda field=field:need(M['key']({**groups,field:M['digest'](b'changed')})!=k and M['read'](p,M['key']({**groups,field:M['digest'](b'changed')})) is None))
    case('cache-final-bypass',lambda:need(M['key'](groups,final=True) is None and M['read'](p,None) is None and not M['write'](p,None,obj)))
    case('cache-unknown-scope',lambda:need(M['key'](None) is None and rejects(lambda:M['key']({'source':groups['source']}))))
    p1=p/f'{k}.json'; orig=p1.read_bytes()
    p1.write_bytes(orig.replace(b'decode',b'verify'));case('cache-stale-payload',lambda:need(M['read'](p,k) is None))
    p1.write_bytes(b'{"version":1,"version":1}');case('cache-duplicate-json',lambda:need(M['read'](p,k) is None))
    p1.write_bytes(orig);case('cache-aba',lambda:need(M['read'](p,k)==obj))
    (p/'dep.txt').write_bytes(b'A');before=M['file_digest'](p,['dep.txt']);(p/'dep.txt').write_bytes(b'B');after=M['file_digest'](p,['dep.txt']);(p/'dep.txt').write_bytes(b'A');case('cache-byte-aba',lambda:need(before!=after and before==M['file_digest'](p,['dep.txt'])))
    case('cache-path-traversal',lambda:need(rejects(lambda:M['file_digest'](p,['../dep.txt']))))
    case('cache-duplicate-file',lambda:need(rejects(lambda:M['file_digest'](p,['dep.txt','dep.txt']))))
    case('cache-key-traversal',lambda:need(rejects(lambda:M['read'](p,'../fake'))))
print(json.dumps({'tests':results,'pass':sum(x['state']=='pass' for x in results),'fail':sum(x['state']=='fail' for x in results)},separators=(',',':')))
sys.exit(any(x['state']=='fail' for x in results))

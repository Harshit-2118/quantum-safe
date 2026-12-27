"""Measured exploratory cache savings on a small actual TS parse, not OS/billing claim."""
from pathlib import Path
import argparse,hashlib,json,platform,runpy,shutil,subprocess,sys,tempfile,time
HERE=Path(__file__).resolve().parent; M=runpy.run_path(str(HERE/'jsbench-cache.py'));H=M['digest']
def main():
    p=argparse.ArgumentParser();p.add_argument('--node',required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args();out=a.out.resolve();assert not out.exists() and not out.is_relative_to(HERE.parent);assert Path(a.node).is_absolute();out.mkdir()
    # Node's actual local module resolution; digest the loaded parser implementation.
    dep=subprocess.run([a.node,'-p','JSON.stringify({node:process.version,ts:require.resolve("typescript"),version:require("typescript/package.json").version})'],cwd=HERE.parent,check=True,capture_output=True);d=json.loads(dep.stdout);impl=Path(d['ts']);assert impl.is_file();source=b'import * as c from "node:crypto"; const a = c.createHash("sha256"); a.update(x); a.digest();'
    groups={'source':H(source),'code':H((HERE/'jsbench-cache-probe.mjs').read_bytes()),'runtime':H(d['node'].encode()),'platform':H(canonical_platform()),'flags':H(b'node AST only, stdin UTF8; no target execution'),'dependencies':H(impl.read_bytes()),'contract':H((HERE/'jsbench_contract.py').read_bytes()),'mode':H(b'isolated-synthetic'),'schema':H((HERE.parent/'schemas/jsbench-input-v1.schema.json').read_bytes())}
    key=M['key'](groups);records=[];invocations=0
    def actual():
        nonlocal invocations
        invocations+=1;st=time.perf_counter();r=subprocess.run([a.node,str(HERE/'jsbench-cache-probe.mjs')],cwd=HERE.parent,input=source,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10);assert r.returncode==0;return json.loads(r.stdout),round((time.perf_counter()-st)*1000,2)
    expected,ms=actual();assert expected['calls']==3 and expected['diagnostics']==0;assert M['write'](out,key,expected);records.append({'id':'cold-native-parser','ms':ms,'hit':False,'calls':invocations,'receipt':expected})
    st=time.perf_counter();warm=M['read'](out,key);assert warm==expected;records.append({'id':'selective-cache-hit','ms':round((time.perf_counter()-st)*1000,2),'hit':True,'calls':invocations,'sameReceipt':True})
    mutated=M['key']({**groups,'flags':H(b'changed flags')});assert M['read'](out,mutated) is None;again,ms=actual();assert again==expected;records.append({'id':'selective-invalidation','ms':ms,'hit':False,'calls':invocations,'sameReceipt':True})
    assert M['key'](groups,final=True) is None;uncached,ms=actual();assert uncached==expected;records.append({'id':'uncached-final-probe','ms':ms,'hit':False,'calls':invocations,'sameReceipt':True,'savedExploratoryInvocations':1})
    # Peak RSS unavailable portably for isolated process; Linux RUSAGE_CHILDREN
    # is a high-water sample across child processes, not memory of each stage.
    try:
        import resource;rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss; memory={'kind':'children-high-water','value':rss,'unit':'KiB' if sys.platform.startswith('linux') else 'platform-dependent'}
    except ImportError:memory={'kind':'unavailable','reason':'no-resource-module'}
    records.append({'id':'memory-sample','memory':memory,'semanticReceiptSha256':H(M['canonical'](expected)),'cacheKey':key,'dependencyDigest':groups['dependencies'],'scope':'synthetic parser probe only; time not guaranteed; no paid compute claim'})
    for r in records: print(json.dumps(r,sort_keys=True,separators=(',',':')))
def canonical_platform():return (platform.system()+'|'+platform.machine()+'|'+platform.python_version()).encode()
if __name__=='__main__':main()

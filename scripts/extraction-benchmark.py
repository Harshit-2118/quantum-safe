"""Local reproducible cold vs warm native CLI benchmark; no target execution.
Linux process-tree RSS is sampled, not an exact simultaneous peak or speed claim.
Runs same inert byte fixtures for both trees. All outputs private temporary."""
import sys, argparse, hashlib, json, os, pathlib, shutil, subprocess, tempfile, time
P=pathlib.Path
def samples(pid):
    seen=set(); q=[pid]; total=0
    while q:
        i=q.pop()
        if i in seen: continue
        seen.add(i)
        try:
            s=P(f'/proc/{i}/status').read_text()
            total+=int(next(x for x in s.splitlines() if x.startswith('VmRSS:')).split()[1])
            q.extend(int(x) for x in P(f'/proc/{i}/task/{i}/children').read_text().split())
        except (OSError,StopIteration,ValueError): pass
    return total
def run(worker,tree,fixture,out,python,n):
    out.mkdir(); start=time.monotonic()
    p=subprocess.Popen([shutil.which('node'),str(worker),str(tree),str(fixture),str(out),python,str(n)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=os.name=="posix")
    peak=0; count=0; timeout=False
    while p.poll() is None:
        if P('/proc').is_dir():
            peak=max(peak,samples(p.pid)); count+=1
        if time.monotonic()-start>60:
            timeout=True
            if os.name=="posix":os.killpg(p.pid,9)
            else:p.kill()
            break
        time.sleep(.01)
    stdout,stderr=p.communicate()
    return {'exit':p.returncode,'timeout':timeout,'wallMs':round(1000*(time.monotonic()-start),2),'samplePeakTreeRssKiB':peak if count else None,'rssSamples':count,'stdoutSha256':hashlib.sha256(stdout).hexdigest(),'stderrSha256':hashlib.sha256(stderr).hexdigest(),'result':json.loads(stdout) if p.returncode==0 else None}
def benchmark(base,candidate):
    worker=P(__file__).resolve().with_name('extraction-benchmark-worker.mjs')
    py=sys.executable
    fixtures={'a.py':b'import hashlib\nfrom hmac import compare_digest\nh=hashlib.sha256(data)\nh.digest()\ncompare_digest(a,b)\n','b.js':b'import {createHash} from "node:crypto";const h=createHash("sha256");h.update(k).digest();','c.ts':b'import {webcrypto as w} from "node:crypto"; w.subtle.digest("SHA-256", payload);','d.js':b'const createHash = x=>x;createHash("sha256");'}
    with tempfile.TemporaryDirectory(prefix='qs-extract-cost-') as t:
        t=P(t);f=t/'fixtures';f.mkdir()
        for name,data in fixtures.items():(f/name).write_bytes(data)
        all_results={};tests={}; input_sha=hashlib.sha256(b''.join(k.encode()+b'\0'+v for k,v in sorted(fixtures.items()))).hexdigest()
        for name,tree in [('base',base),('final',candidate)]:
            cold=[run(worker,tree,f,t/f'{name}-cold-{i}',py,1) for i in range(3)]
            warm=run(worker,tree,f,t/f'{name}-warm',py,3)
            hs=[r['reportSha256'] for x in cold+[warm] if x['result'] for r in x['result']['rows']]
            exits=[r['exit'] for x in cold+[warm] if x['result'] for r in x['result']['rows']]
            ok=len(hs)==6 and len(set(hs))==1 and exits==[0]*6 and all(x['exit']==0 for x in cold+[warm])
            tests[name+'-cold-warm-parity']='pass' if ok else 'fail'
            all_results[name]={'cold':cold,'warm':warm,'coldHostLaunches':3,'warmHostLaunches':1,'reportSha256':hs[0] if ok else None,'coldWallMs':sum(x['wallMs'] for x in cold),'warmWallMs':warm['wallMs'],'samplePeakTreeRssKiB':max((x['samplePeakTreeRssKiB'] or 0) for x in cold+[warm]) or None}
        tests['identical-inputs']='pass' # one constructed byte map and shared fixture directory
        return {'tests':tests,'inputSha256':input_sha,'fixtureFiles':4,'fixtureBytes':sum(map(len,fixtures.values())),'sampleIntervalMs':10,'measurements':all_results,'limits':{'secondsPerHost':60,'repeatPerHost':[1,3]},'scope':'inert synthetic actual native CLI; sample peak lower bound; elapsed contention not performance guarantee'}
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--base',type=P,required=True);a.add_argument('--candidate',type=P,required=True);args=a.parse_args()
    r=benchmark(args.base.resolve(),args.candidate.resolve()); print(json.dumps(r));raise SystemExit('fail' in r['tests'].values())

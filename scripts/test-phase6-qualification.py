#!/usr/bin/env python3
"""Run explicit scanner-owned regression suites, no target imports, network or holdout.
Compact output: fixed names, exits, hashes, counts only. Offline loader is an adapter,
never reported as installed tsx. All raw logs stay in disposable external output.
"""
import argparse,collections,hashlib,json,os,pathlib,shutil,signal,subprocess,sys,tempfile,time
ROOT=pathlib.Path(__file__).resolve().parents[1]
P=pathlib.Path
PY=str(P(sys.executable).resolve())
NODE=shutil.which('node')
LOADER=[NODE,'--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import','./scripts/test-phase1-writer-loader.mjs']
def sha(b):return hashlib.sha256(b).hexdigest()
def emit(h,x):h.write(json.dumps(x,separators=(',',':'),sort_keys=True)+'\n');h.flush()
def execute(root,cmd,out,id,env,stdin=None,timeout=900):
    start=time.monotonic();so=out/(id+'.stdout');se=out/(id+'.stderr')
    with so.open('xb') as o,se.open('xb') as e:
        p=subprocess.Popen(cmd,cwd=root,env=env,stdin=subprocess.PIPE if stdin is not None else subprocess.DEVNULL,stdout=o,stderr=e,start_new_session=True)
        try:p.communicate(input=stdin,timeout=timeout);code=p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);p.wait();code=124
    # Do not serialize source snippets, paths or raw errors from logs.
    stdout=so.read_bytes();stderr=se.read_bytes()
    return {'exit':code,'elapsedSeconds':round(time.monotonic()-start,4),'stdoutSha256':sha(stdout),'stderrSha256':sha(stderr),'stdoutBytes':len(stdout),'stderrBytes':len(stderr)},stdout,stderr
def main():
    a=argparse.ArgumentParser();a.add_argument('--source-root',type=P,required=True);a.add_argument('--baseline',type=P,required=True)
    a.add_argument('--output',required=True,type=P);a.add_argument('--case',action='append');a.add_argument('--receipt',required=True,type=P);args=a.parse_args()
    root=args.source_root.resolve();base=args.baseline.resolve();out=args.output.resolve();receipt=args.receipt.resolve()
    assert root not in out.parents and root not in receipt.parents and base not in out.parents
    out.mkdir(mode=0o700);env={k:os.environ[k] for k in ('PATH','SYSTEMROOT','WINDIR') if k in os.environ}
    env.update({'QS_PHASE1_RUNTIME':str(root),'QS_PHASE1_SOURCE_ROOT':str(root),'QS_PHASE1_PYTHON':PY,'QS_TEST_PYTHON':PY,'GOPROXY':'off','GOSUMDB':'off','GOTOOLCHAIN':'local','npm_config_offline':'true','NEXT_TELEMETRY_DISABLED':'1','TZ':'UTC','LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','TSX_DISABLE_CACHE':'1'})
    cases={}
    def direct(id,script,*extra,mode=None,expected=None):
        prefix=[PY,'-I','-B'] if script.endswith('.py') else LOADER if script.endswith('.ts') else [NODE]
        if mode=='adapter':prefix=LOADER
        m=mode or ('adapter' if script.endswith('.ts') else 'native')
        cases[id]=(prefix+['scripts/'+script,*extra],m,expected or ('Existing '+script+' exits zero on unchanged scoped scanner tests'))
    direct('42-01','test-recovery-javascript.mjs')
    direct('42-02','test-recovery-verification.mjs',PY)
    direct('42-03','test-extraction-js.mjs',str(root))
    direct('42-04','test-extraction-js-post.mjs',str(root))
    direct('42-05','test-jsproof-native.mjs',str(root))
    direct('42-06','test-jsproof-mutation.mjs',str(root))
    direct('42-07','test-configproof-analyzer.mjs')
    direct('42-08','test-configproof-challenge-geometry.mjs')
    direct('scrypt-original','test-scrypt-defaults.py')
    # Synthetic API direct guards are not actual TTY qualification.
    direct('42-11','test-private-site-lookup.ts',mode='adapter',expected='Pure lookup guard rejects synthetic disallowed inputs; no real TTY claim')
    direct('42-17','test-recovery-consumer.mjs',PY)
    direct('42-18','test-depth-inventory-adversarial.py',mode='synthetic')
    direct('42-19','test-report-comparison.ts')
    direct('42-20','test-report-comparison-cli.py','--runner',json.dumps(LOADER),mode='adapter')
    direct('42-21','test-private-review-identities.ts')
    direct('42-22','test-development-candidate-identity.ts')
    direct('42-23','test-fieldproof08-secret-review.mjs',str(root),PY,mode='adapter')
    # Security direct offline adapter suites, one actual suite receipt per call.
    for id,s in [('security-upload','test-phase1-upload.mjs'),('security-analyst','test-phase1-analyst.mjs'),('security-writer','test-phase1-writer-core.mjs'),('security-integration','test-phase1-integration.mjs'),('security-permissions','test-phase1-writer-permissions.mjs'),('security-web','test-web-scan-coverage.ts')]:
        direct(id,s,mode='adapter')
    direct('schema-api','test-api-coverage.ts',mode='adapter')
    direct('schema-cross','test-cross-report-schema.ts',mode='adapter')
    direct('schema-coordinate','test-precision-python-coordinates.mjs',PY,mode='adapter')
    direct('schema-coordinate-contract','test-precision-js-coordinates.py',mode='static')
    direct('schema-report','check-report-schemas.ts',mode='adapter')
    direct('schema-web','test-web-coverage-schema.ts',mode='adapter')
    direct('configproof-policy','test-configproof-policy-context.mjs')
    direct('configproof-lifetime','test-configproof-challenge-lifetime.mjs')
    direct('configproof-cache','test-configproof-cache.mjs')
    direct('transport-tls','test-tls-worker-transport.ts')
    direct('transport-depth','test-depth-transport-adversarial.py',mode='synthetic')
    # Distinct case selection from original Phase 4 CLI test runner. Each actual
    # child exits zero only if selected assertions pass, not an aggregate waiver.
    for id,old in [('42-13','11-01'),('42-14','11-10'),('42-24','10-02'),('phase4-mixed','09-02'),('phase4-partial','CONTROL-graph-partial'),('phase4-lines','09-06'),('phase4-line-reason','09-09'),('phase4-no-cross-root','10-09'),('phase4-privacy','10-06'),('phase4-stable-ids','11-09'),('phase4-roundtrip','11-12'),('schema-scale','09-01'),('schema-scale-mutation','09-11')]:
        dest=out/(id+'-cli.jsonl')
        direct(id,'test-scale-cli.py','--baseline',str(base),'--output',str(dest),'--case',old,mode='adapter',expected='Original phase4 CLI concrete assertion '+old)
    selected=args.case or list(cases)
    assert len(set(selected))==len(selected) and set(selected)<=set(cases)
    failed=0
    with receipt.open('x',encoding='utf8') as h:
      for id in selected:
        cmd,mode,expected=cases[id]
        result,stdout,stderr=execute(root,cmd,out,id,env,timeout=900)
        passed=result['exit']==0 and len(stdout)>0
        # Some unchanged suites are assertion-only and have an empty stdout;
        # normal zero-exit is still actual execution but require actual source.
        if result['exit']==0 and (root/next(arg for arg in cmd if arg.startswith('scripts/') and arg.endswith(('.mjs','.py','.ts')))).exists():passed=True
        failed+=not passed
        cmd_safe=[str(x).replace(str(root),'<scope>').replace(str(base),'<baseline>').replace(str(out),'<external-receipts>').replace(PY,'<python>').replace(NODE,'node') for x in cmd]
        emit(h,{'id':id,'state':'pass' if passed else 'fail','expected':expected,'mode':mode,'observed':result,'command':cmd_safe})
    return int(bool(failed))
if __name__=='__main__':sys.exit(main())

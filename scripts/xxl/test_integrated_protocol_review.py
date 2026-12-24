"""Independent integrated product controls, no credited task ID reuse."""
import hashlib,json,os,pathlib,subprocess,sys,tempfile

R=pathlib.Path(sys.argv[1]).resolve() if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[2]
CLI=[sys.executable,'-I','-S','-B',str(R/'scripts/advanced-inventory.py')]
rows=[]
def test(id,expect,actual,ok):
    rows.append({'id':id,'state':'pass' if ok else 'fail','expected':expect,'observed':actual})
def sha(b):return hashlib.sha256(b).hexdigest()
def policy(groups):
    return {'kind':'policy','role':'client','groupMode':'explicit','groups':groups,'disabledGroups':[],'minVersion':'TLS1.3','maxVersion':'TLS1.3','override':'none','scope':'service-default'}
def certificate():
    return {'kind':'certificate','role':'leaf','publicKeyFamily':'ML-DSA','signatureFamily':'RSA','usage':['digital-signature'],'extendedUsage':['server-auth'],'chainIndex':None,'issuerIndex':None,'validity':'declared-window','reference':'PRIVATE_REVIEW_CERT_PATH','hosts':['PRIVATE_REVIEW_HOST_A','PRIVATE_REVIEW_HOST_B'],'validation':{'hostname':'required','chain':'required','customTrust':'configured','callback':'default','pins':'configured','clientAuth':'disabled','revocation':'configured'}}
def decl(*records):return json.dumps({'version':1,'kind':'quantumsafe-protocol-declaration','records':records})
def inv(x):return (x or {}).get('inventory',x or {})
def parts(x,kind):return [c for c in inv(x).get('components',[]) if c.get('kind')==kind]
def policies(x):return [(c.get('policy') or {}) for c in parts(x,'operation') if c.get('policy')]
def privacy(raw):return not any(s in raw for s in ['PRIVATE_REVIEW','fixture.qs-protocol.json','policy.ts','client.py','edge.invalid'])
with tempfile.TemporaryDirectory(prefix='qs-integrated-protocol-review-') as td:
    t=pathlib.Path(td).resolve(); root=t/'source';root.mkdir(); manifest=t/'manifest.json'
    def source(files):
        for n,s in files.items():
            p=root/n;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(s)
        manifest.write_text(json.dumps({'version':1,'files':[{'path':n,'sha256':sha((root/n).read_bytes())} for n in files]}))
    def run(args,name):
        out=t/name
        proc=subprocess.run(CLI+args+['--output',str(out)],cwd=R,capture_output=True,timeout=120)
        if out.exists():
            raw=out.read_text();return proc.returncode,json.loads(raw),raw,proc.stderr.decode(errors='replace')
        return proc.returncode,None,'',proc.stderr.decode(errors='replace')
    def scan(name,local=True):return run(['scan','--manifest',str(manifest),'--data-root',str(root),'--cbom']+(['--local'] if local else []),name)
    def compare(a,b,name):return run(['compare',str(t/a),str(t/b)],name)
    source({
     'client.py':"import ssl\nctx=ssl.create_default_context()\nctx.wrap_socket(sock, server_hostname='PRIVATE_REVIEW_HOST')\n",
     'policy.ts':"import * as tls from 'node:tls';\ntls.connect({rejectUnauthorized:true,servername:'PRIVATE_REVIEW_SNI',minVersion:'TLSv1.3'});\n",
     'fixture.qs-protocol.json':decl(policy(['X25519MLKEM768','X25519']),certificate(),{'kind':'hop','from':'browser','to':'ingress','transport':'TLS'}),
    })
    rc,x,raw,err=scan('mixed-local.json');pol=policies(x);cert=parts(x,'certificate');operation=parts(x,'operation')
    actual={'exit':rc,'coverage':inv(x).get('coverage'),'policyCount':len(pol),'certificateCount':len(cert),'componentCount':len(inv(x).get('components',[])),'hybridFacts':sum(v.get('parameter')=='X25519MLKEM768' for v in operation)}
    test('PR01-mixed-native-local','mixed input retains Python+Node TLS policy and declared cert/hybrid without runtime credit',actual,
       rc in (0,2) and any(v.get('consumer')=='python.ssl.wrap-socket' and v.get('setting')=='hostname-check' and v.get('value')=='enabled' for v in pol)
       and any(v.get('consumer')=='node.tls.connect' and v.get('setting')=='trust-chain' and v.get('value')=='enabled' for v in pol)
       and len(cert)==1 and cert[0]['publicKeyFamily']=='ML-DSA' and cert[0]['signatureFamily']=='RSA'
       and any(v.get('parameter')=='X25519MLKEM768' and v.get('evidence')=='configured' for v in operation)
       and inv(x).get('deploymentEvidence')=='not-collected' and inv(x).get('score') is None and privacy(raw))
    rc,y,raw2,err=scan('mixed-restricted.json',False)
    ids={c['id'] for c in inv(y).get('components',[])}
    ed=inv(y).get('relationships',[])
    test('PR02-restricted-graph','local positions removed; all graph edges closed; no raw identifiers, paths, secrets or host',{'exit':rc,'ids':len(ids),'edges':len(ed),'privateAbsent':privacy(raw2),'restricted':inv(y).get('disclosure')},
         rc in (0,2) and inv(y).get('disclosure')=='restricted' and len(ids)>0 and privacy(raw2) and str(root) not in raw2 and
         all(c.get('position') is None for c in inv(y).get('components',[])) and all(e['from'] in ids and e['to'] in ids and e['from']!=e['to'] for e in ed))
    rc,validated,_,_=run(['validate',str(t/'mixed-restricted.json')],'validate.json')
    test('PR03-cli-import','actual restricted CBOM validation matches status and human review pending',{'exit':rc,'valid':(validated or {}).get('valid')},rc in (0,2) and validated and validated.get('valid') and validated.get('humanReview')=='pending')
    # Actual Ajv and typed contract separate, never credit existing task IDs.
    if x:
        q=subprocess.run(['node','--disable-warning=MODULE_TYPELESS_PACKAGE_JSON','--import',(R/'scripts/pq-test-register.mjs').resolve().as_uri(),str(R/'scripts/xxl/test_integrated_protocol_review_ajv.mjs')],input=json.dumps({'local':x,'restricted':y}).encode(),cwd=R,capture_output=True,timeout=30)
        try:a=json.loads(q.stdout)
        except Exception:a={'rows':[],'counts':{'fail':1}}
        test('PR04-native-ajv','actual Ajv local+restricted and typed semantic negative controls',{'exit':q.returncode,'counts':a.get('counts'),'ids':[v.get('id') for v in a.get('rows',[])]},q.returncode==0 and a.get('counts',{}).get('pass',0)>=4)
    else:test('PR04-native-ajv','actual product document required',{'blocked':True},False)
    source({'policy.ts':"import * as tls from 'node:tls';tls.connect({rejectUnauthorized:true});\n"})
    rc,b,_,_=scan('enabled.json')
    source({'policy.ts':"import * as tls from 'node:tls';tls.connect({rejectUnauthorized:false});\n"})
    rc2,c,_,_=scan('disabled.json')
    rc3,d,_,_=compare('enabled.json','disabled.json','policy-change.json')
    diff=[(v.get('policy'),v.get('before'),v.get('after'),v.get('delta')) for v in (d or {}).get('changes',[]) if (v.get('policy') or {}).get('setting')=='trust-chain']
    test('PR05-policy-same-count-change','unchanged operation count, exact enabled→disabled bins with direction if comparable',{'beforeExit':rc,'afterExit':rc2,'compareExit':rc3,'counts':[len(parts(b,'operation')),len(parts(c,'operation'))],'changes':diff,'coverageComparable':(d or {}).get('coverageComparable')},
         rc==rc2==rc3==0 and len(parts(b,'operation'))==len(parts(c,'operation')) and {(v[0]['value'],v[3]) for v in diff}=={('enabled',-1),('disabled',1)})
    # New manifest carries ordered group declarations. A policy change at same count must not disappear.
    source({'fixture.qs-protocol.json':decl(policy(['X25519MLKEM768','X25519']))})
    rc,b,_,_=scan('hybrid-first.json')
    source({'fixture.qs-protocol.json':decl(policy(['X25519','X25519MLKEM768']))})
    rc2,c,_,_=scan('hybrid-last.json')
    rc3,d,_,_=compare('hybrid-first.json','hybrid-last.json','group-order-change.json')
    test('PR06-group-preference-survives','ordered declared hybrid/classical preference retained and compare detects reorder at equal family count',{'beforeExit':rc,'afterExit':rc2,'compareExit':rc3,'equalOperationCount':len(parts(b,'operation'))==len(parts(c,'operation')),'changes':len((d or {}).get('changes',[]))},
         rc==rc2==rc3==0 and bool((d or {}).get('changes')))
    # malformed defined declaration must be rejected explicitly, not silent empty/unsupported.
    source({'fixture.qs-protocol.json':'{"version":1,"version":2,"kind":"quantumsafe-protocol-declaration","records":[]}'})
    rc,m,_,err=scan('bad-declaration.json')
    test('PR07-rejected-declaration-preserved','invalid duplicate-property declaration is rejected coverage, no invented facts',{'exit':rc,'coverage':inv(m).get('coverage'),'operationCount':len(parts(m,'operation'))},
       rc==2 and inv(m).get('coverage',[{}])[0].get('status')=='rejected' and not parts(m,'operation') and 'PRIVATE_REVIEW' not in err)
    # Unsupported importer must not erase retained unrelated facts or show green.
    source({'client.py':"import aiohttp\nclient=aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))\n",'policy.ts':"import * as tls from 'node:tls';tls.connect({rejectUnauthorized:true});"})
    rc,p,_,_=scan('partial.json')
    cov=inv(p).get('coverage',[])
    test('PR08-unsupported-retains-other-source','unsupported aiohttp partial plus unrelated supported Node trust config',{'exit':rc,'coverage':cov,'policies':policies(p)},
         rc==2 and any(v.get('language')=='python' and v.get('status')=='partial' for v in cov) and any(v.get('consumer')=='node.tls.connect' and v.get('value')=='enabled' for v in policies(p)))
    rc,d,_,_=compare('enabled.json','partial.json','incomparable.json')
    test('PR09-incomparable-withholds-direction','partial comparison retains changes but withholds direction',{'exit':rc,'coverageComparable':(d or {}).get('coverageComparable'),'nonNullDeltas':sum(v.get('delta') is not None for v in (d or {}).get('changes',[]))},
         rc==2 and not (d or {}).get('coverageComparable') and all(v.get('delta') is None for v in (d or {}).get('changes',[])))
    # Tampered product wire must reject invalid graph independently of source analysis.
    if x:
        bad=json.loads(json.dumps(x));bad['inventory']['relationships'][0]['to']='c99999';(t/'tampered.json').write_text(json.dumps(bad))
        rc,z,_,_=run(['validate',str(t/'tampered.json')],'tamper-output.json')
        test('PR10-graph-tamper-rejected','dangling edge rejected, no output',{'exit':rc,'output':z is not None},rc==1 and z is None)
    else:test('PR10-graph-tamper-rejected','product document required',{'blocked':True},False)
print(json.dumps({'version':1,'mode':'actual offline CLI + native TS/Python parser, synthetic inert source; separate Ajv/typed proof; no credited task IDs','counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)},'rows':rows},sort_keys=True))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)

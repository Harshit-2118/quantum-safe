"""Native synthetic depth report cache/recovery tests. No target execution."""
import argparse,hashlib,json,os,pathlib,platform,runpy,subprocess,sys,tempfile,time
P=pathlib.Path
p=argparse.ArgumentParser();p.add_argument('--checkout',required=True,type=P);a=p.parse_args()
root=a.checkout.resolve()
cachemod=runpy.run_path(str(P(__file__).resolve().with_name('depth-systems-cache.py')),run_name='trusted_systems_cache')
Cache=cachemod['SyntheticReceiptCache'];key=cachemod['build_key'];digest=cachemod['digest'];canonical=cachemod['canonical']
ns=runpy.run_path(str(root/'scripts/depth-inventory.py'),run_name='trusted_depth_inventory')
validate=ns['validate_report'];rows=[]
def add(id,ok,actual,mode='actual-native-or-cache-invariant'):
 rows.append({'id':id,'state':'pass' if ok else 'fail','mode':mode,'actual':actual})
def sha(b):return hashlib.sha256(b).hexdigest()
def fixture(root,files):
 root.mkdir()
 for path,text in files.items():
  p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(text,encoding='utf8')
def members(tree):
 return [{'path':str(p.relative_to(tree)).replace(os.sep,'/'),'sha256':sha(p.read_bytes())} for p in sorted(tree.rglob('*.py'))]
def scan(tree,mem,td,name,settings=False):
 manifest=td/(name+'.manifest.json');out=td/(name+'.report.json')
 manifest.write_text(json.dumps({'version':1,'files':mem}))
 args=[sys.executable,'-I','-S','-B',str(root/'scripts/depth-inventory.py'),'--manifest',str(manifest),'--data-root',str(tree),'--output',str(out),'--enable-python-source','--python',sys.executable,'--redact']
 if settings:args+=['--enable-python-settings']
 q=subprocess.run(args,capture_output=True,timeout=30)
 r=json.loads(out.read_bytes());validate(r);return r,q.returncode
with tempfile.TemporaryDirectory(prefix='qs-systems-cache-') as tmp:
 td=P(tmp).resolve();tree=td/'synthetic-project';cache_root=td/'cache';cache_root.mkdir()
 fixture(tree,{'provider.py':'from hashlib import sha256 as digest\n','consumer.py':'from provider import digest\ndigest(payload)\n'})
 scanner_digest=digest([(f,sha((root/f).read_bytes())) for f in ('scripts/depth-inventory.py','scripts/depth-source-driver.mjs','src/lib/python-source-context.ts','src/lib/python-flow.py','src/lib/scanner.ts','src/lib/crypto-rules.ts','src/lib/rule-content.ts','src/lib/rule-identifiers.json','scripts/depth-report-vocab.json','scripts/pq-test-register.mjs','scripts/review-desk-register.mjs')])
 parser_digest=sha(P(sys.executable).resolve().read_bytes())
 tools={'python':sys.version.split()[0],'node':subprocess.run(['node','--version'],capture_output=True,text=True,timeout=5).stdout.strip(),'platform':platform.system(),'machine':platform.machine(),'locale':'process-context-fixed-for-synthetic-run'}
 config=digest({'profile':'synthetic-default'})
 def k(mem=None,tree1=tree,nonce='synthetic-01',options=None,config1=config,parser1=parser_digest):
  return key(project_root=tree1,project_nonce=nonce,files=mem if mem is not None else members(tree1),options=options or {'python':True,'redact':True},config_digest=config1,scanner_digest=scanner_digest,parser_digest=parser1,toolchain=tools)
 c=Cache(cache_root,validate,max_entries=4,max_total=64*1024,max_entry=32*1024)
 m=members(tree);key0=k(m);report,exit0=scan(tree,m,td,'first')
 add('09-18-fresh-store',exit0==0 and c.put(key0,report),{'exit':exit0,'status':report['status'],'observations':report['observations']})
 cached=c.get(key0);fresh,exit1=scan(tree,m,td,'repeat')
 add('09-18-exact-equivalence',cached==report==fresh and exit1==0,{'cachedSha256':digest(cached),'freshSha256':digest(fresh),'freshExit':exit1})
 # Source edit invalidates key; actual report families change, no stale reuse.
 provider=tree/'provider.py';provider.write_text('from hashlib import sha512 as digest\n')
 m1=members(tree);key1=k(m1);miss=c.get(key1) is None;r1,e1=scan(tree,m1,td,'edit')
 add('09-10',miss and key1!=key0 and r1['distribution']!=report['distribution'] and e1==0,{'keyChanged':key1!=key0,'cacheMiss':miss,'distributionChanged':r1['distribution']!=report['distribution'],'exit':e1})
 c.put(key1,r1)
 # Delete provider; no stale import authority or stale cache key.
 provider.unlink();m2=members(tree);key2=k(m2);r2,e2=scan(tree,m2,td,'delete')
 add('09-11',key2!=key1 and c.get(key2)is None and r2['observations']==0 and (r2['status']!='complete' or e2==0),{'keyChanged':key2!=key1,'observations':r2['observations'],'status':r2['status'],'exit':e2})
 if r2['status']!='complete':add('09-11-no-partial-cache',not c.put(key2,r2),{'status':r2['status']})
 # Case-only rename on the actual host; do not claim Windows behavior.
 old=tree/'consumer.py';new=tree/'Consumer.py';old.rename(new)
 m3=members(tree);key3=k(m3)
 add('09-12',key3!=key2 and c.get(key3)is None,{'keyChanged':key3!=key2,'hostCaseSensitive':not old.exists(),'platform':platform.system()})
 # Explicit options/config changes are included; one actual changed scanner option.
 key4=k(m,options={'python':True,'redact':True,'settings':True});key5=k(m,config1=digest({'profile':'synthetic-changed'}))
 fixture(td/'synthetic-options',{'a.py':'import hashlib\nhashlib.sha256(payload)\n'})
 t2=td/'synthetic-options';r3,e3=scan(t2,members(t2),td,'options-default');r4,e4=scan(t2,members(t2),td,'options-settings',settings=True)
 add('09-13',key4!=key0 and key5!=key0 and c.get(key4)is None and c.get(key5)is None and r3['optionsSha256']!=r4['optionsSha256'],{'optionChanged':key4!=key0,'configChanged':key5!=key0,'actualOptionsChanged':r3['optionsSha256']!=r4['optionsSha256'],'exits':[e3,e4]})
 key6=k(m,parser1=digest({'syntheticParserVersion':'different'}))
 add('09-14',key6!=key0 and c.get(key6)is None,{'keyChanged':key6!=key0,'cacheMiss':c.get(key6)is None,'note':'simulated toolchain identity mismatch; no second interpreter version'},'deterministic-key-control')
 # Test bounds with actual validated report reused under distinct synthetic keys.
 stores=[]
 for i in range(12):
  kk=k(m,options={'python':True,'redact':True,'syntheticTrial':i})
  stores.append(c.put(kk,report))
 stats=c.stats()
 add('09-15',all(stores) and stats['entries']<=stats['maxEntries'] and stats['bytes']<=stats['maxBytes'],{'stores':sum(stores),**stats},'actual-cache-byte-and-entry-bounds')
 # Interrupted temporary write and malformed final receipt are never a hit.
 k7=k(m,options={'python':True,'redact':True,'interrupted':1});pending=cache_root/'.pending-synthetic'
 pending.write_bytes(b'{"version":1')
 ignored=c.get(k7)is None;refused=not c.put(k7,report);pending.unlink()
 recovered=c.put(k7,report) and c.get(k7)==report
 corrupt=cache_root/(k7+'.json');corrupt.write_bytes(b'{"version":1')
 miss_corrupt=c.get(k7)is None
 repaired=c.put(k7,report) and c.get(k7)==report
 add('09-16',ignored and refused and recovered and miss_corrupt and repaired,{'interruptedMiss':ignored,'unexpectedTempRefused':refused,'recoveredAfterOwnedTempCleanup':recovered,'corruptMiss':miss_corrupt,'rewrittenValid':repaired})
 # Same bytes in a different synthetic root do not share cache entries.
 treeB=td/'synthetic-project-B';fixture(treeB,{'provider.py':'from hashlib import sha256 as digest\n','consumer.py':'from provider import digest\ndigest(payload)\n'})
 k8=k(m,tree1=treeB)
 add('09-17',k8!=key0 and c.get(k8)is None and all(str(tree).encode() not in f.read_bytes() and b'provider.py' not in f.read_bytes() for f in cache_root.iterdir()),{'differentScopeKey':k8!=key0,'cacheMiss':c.get(k8)is None,'noPathOrSourceNameInRestrictedCache':True})
 # Bounded reader actual malformed and oversize cache entries miss (not reuse).
 large=cache_root/(k8+'.json');large.write_bytes(b'x'*(c.max_entry+1))
 add('09-19-cache-entry',c.get(k8)is None,{'bytes':large.stat().st_size,'maxEntryBytes':c.max_entry})
 large.unlink()
print(json.dumps({'version':1,'fidelity':'actual native depth inventory redacted reports plus synthetic-only bounded cache; no production cache use','results':rows,'counts':{'pass':sum(r['state']=='pass' for r in rows),'fail':sum(r['state']=='fail' for r in rows)}},indent=2))
sys.exit(1 if any(r['state']=='fail' for r in rows) else 0)

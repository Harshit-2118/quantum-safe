"""Closed, source-only graph model. No target paths, text, secret-derived handles or runtime assertions."""
import collections,hashlib,json,re,runpy
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
VERSION=1
DETAIL_PATH=ROOT/'scripts/xxl/classical_detail.py'
DETAIL_MODULE=runpy.run_path(str(DETAIL_PATH)) if DETAIL_PATH.is_file() else {}
def detail_ok(v,family=None,operation=None):return v is None or bool(DETAIL_MODULE) and DETAIL_MODULE['valid_detail'](v) and (family is None or DETAIL_MODULE['detail_family_ok'](family,operation,v))
PROTOCOL_DETAIL_PATH=ROOT/'scripts/xxl/protocol_detail.py'
PROTOCOL_DETAIL_VALIDATOR=runpy.run_path(str(PROTOCOL_DETAIL_PATH))['valid_protocol_detail'] if PROTOCOL_DETAIL_PATH.is_file() else lambda _:False
def protocol_detail_ok(v,family,parameter,operation,provider,evidence):
 if v is None:return True
 if not PROTOCOL_DETAIL_VALIDATOR(v) or provider!='source-analyzer' or evidence not in ('configured','unknown'):return False
 k=v['kind']
 if k=='policy-declaration':
  allowed={p for p in (v['minVersion'],v['maxVersion'],'X25519MLKEM768' if 'X25519MLKEM768' in v['configuredGroups'] else None) if p in ('TLS1.2','TLS1.3','X25519MLKEM768')}
  return family=='TLS' and operation=='configuration' and parameter in (allowed or {None}) and (evidence=='configured')==(v['state']=='declared')
 if k=='hop-declaration':return family=={'TLS':'TLS','HTTP':'HTTP (no TLS)','redirect':'unknown','unknown':'unknown'}[v['transport']] and parameter is None and operation=='configuration' and (evidence=='configured')==(v['state']=='declared')
 if k=='certificate-declaration':
  incomplete=v['role']=='unknown' or v['publicKeyFamily']=='unknown' or v['signatureFamily']=='unknown' or 'unknown' in v['usage'] or 'unknown' in v['extendedUsage'] or v['validity']=='unknown' or 'unknown' in v['validation'].values() or v['issuerIndex'] is None and v['chainIndex'] is not None and v['role'] not in ('root','request')
  return family=='certificate' and parameter is None and operation==('certificate-request' if v['role']=='request' else 'configuration') and (evidence=='configured')==(not incomplete)
 return False
MAX_FACTS=4096; MAX_COMPONENTS=20000; MAX_EDGES=40000; MAX_FILES=128
LANG=('python','javascript','typescript','java','go','config','other')
EVIDENCE=('bound-call','conditional-call','declaration','configured','mention','unknown')
REASONS=('unsupported-provider','unknown-algorithm','ambiguous-binding','unsupported-form','limit','unverified-text','missing-parser','partial-source','runtime-unverified','unresolved-owner','unknown-direction','unavailable','version-unverified','conflicting-evidence','unknown','not-applicable')
PROVIDERS=('unknown','node-crypto','python-cryptography','experimental','python-stdlib','java-jca','python-boto3-kms','azure-keyvault','google-cloud-kms','python-ssl','node-tls','java-jsse','python-pyjwt','node-jose','python-passlib','python-bcrypt','python-argon2','python-requests','python-httpx','python-pynacl','python-pycryptodome','webcrypto','go-stdlib','source-analyzer','pqc-provider','java-spring','python-x509','python-django','python-flask','python-fastapi','node-express','node-next','node-nest')
FAMILIES=tuple(sorted(set(json.loads((ROOT/'scripts/depth-report-vocab.json').read_text())['sourceFamilies'])|set(json.loads((ROOT/'scripts/depth-report-vocab.json').read_text())['javaFamilies'])|{'ML-KEM','ML-DSA','SLH-DSA','hybrid','legacy','generic','unknown','AES','CHACHA20','KMS','certificate','key','RSA','EC','TLS','JWT','HMAC','SHA-224','SHA3-256','KDF'}))
PARAMETERS=('ML-KEM-512','ML-KEM-768','ML-KEM-1024','ML-DSA-44','ML-DSA-65','ML-DSA-87',*[f'SLH-DSA-{h}-{n}{s}' for h in ('SHA2','SHAKE') for n in (128,192,256) for s in ('s','f')], 'AES-128','AES-192','AES-256','RSA-2048','RSA-3072','RSA-4096','TLS1.2','TLS1.3','X25519MLKEM768')
OPERATIONS=tuple(sorted(set(json.loads((ROOT/'scripts/depth-report-vocab.json').read_text())['sourceRoles'])|set(json.loads((ROOT/'scripts/depth-report-vocab.json').read_text())['javaRoles'])|{'reference','configuration','key-import','key-export','encapsulation','decapsulation','sign','verify','public-key-import','private-key-import','create','encrypt','decrypt','wrap','unwrap','rotate','activate','deactivate','revoke','archive','restore','delete-request','destroy','key-alias-selection','multi-region-key-reference','rotation-policy','rotation-policy-disable','cancel-delete-request','keystore-setup','keystore-pkcs12','keystore-jks','keystore-pkcs11','keystore-android','keystore-format-unknown','truststore-reference','certificate-load','certificate-parse','certificate-request','certificate-sign','validate','client-construction','key-selection','key-handle','key-read','key-write','public-key','dependency','protocol-selection','key-agreement','unknown'}))
KEY_ROLES=('public','private','symmetric','unknown')
ORIGINS=('generated','provider-managed','environment-reference','file-reference','literal-marker','user-supplied','derived','imported','unknown')
PROTOCOLS=('TLS','HTTPS','JWT','JOSE','SSH','unknown')
ENDPOINT_ROLES=('client','server','peer','unknown')
TLS_CONSUMERS=('python.ssl.context','python.ssl.wrap-socket','python.requests.request','python.requests.session','python.httpx.request','python.httpx.client','python.urllib.urlopen','python.urllib.opener','node.tls.connect','node.tls.context','node.https.request','node.https.get','node.https.agent','node.tls.environment','node.https.global-agent')
TLS_VERSIONS=('tls1','tls1.1','tls1.2','tls1.3','default','unknown')
TLS_SETTINGS={'trust-chain':('enabled','disabled','default','custom-ca','optional','unknown'),'hostname-check':('enabled','disabled','default','custom','unknown'),'server-hostname':('present','omitted','unknown'),'min-version':TLS_VERSIONS,'max-version':TLS_VERSIONS,'ca-source':('custom','default','unknown'),'context':('supplied','default','unknown'),'agent':('supplied','default','unknown'),'environment-policy':('explicit-disable','explicit-enable','unknown'),'configuration-conflict':('present','unknown')}
def policy_ok(v):return v is None or exact(v,('consumer','setting','value')) and enum(v['consumer'],TLS_CONSUMERS) and v['setting'] in TLS_SETTINGS and enum(v['value'],TLS_SETTINGS[v['setting']])
CERT_ROLES=('leaf','issuer','intermediate','root','request','unknown')
USAGES=('digital-signature','key-encipherment','key-agreement','certificate-sign','crl-sign','server-auth','client-auth','unknown')
LIBRARIES=PROVIDERS
STATUSES=('parsed','partial','unavailable','unsupported','rejected')
RELATIONS={'implements':(('provider',),('algorithm',)),'invokes':(('source',),('operation',)),'records':(('source',),('operation',)),'uses-algorithm':(('operation',),('algorithm',)),'references-algorithm':(('operation',),('algorithm',)),'uses-provider':(('operation',),('provider',)),'references-provider':(('operation',),('provider',)),'uses-library':(('operation',),('library',)),'references-library':(('operation',),('library',)),'creates':(('operation',),('key','certificate')),'produces-handle':(('operation',),('key',)),'references-key':(('operation',),('key',)),'references-certificate':(('operation',),('certificate',)),'consumes':(('operation',),('key','certificate')),'wraps':(('operation',),('key',)),'configured-by':(('operation','protocol','key'),('configuration',)),'uses-protocol':(('service','operation'),('protocol',)),'certificate-for':(('certificate',),('protocol','service')),'supersedes':(('key','certificate','configuration'),('key','certificate','configuration')),'subject-key':(('certificate',),('key',)),'issued-by':(('certificate',),('certificate',))}
KEY_CREATORS=('key-generation','symmetric-key-generation','mac-key-generation','create')
HANDLE_PRODUCERS=('key-import','public-key-import','private-key-import','public-key','key-derivation','key-handle')
KEY_CONSUMERS=('encryption','decryption','encrypt','decrypt','sign','verify','signing','verification','encapsulation','decapsulation','key-agreement','key-agreement-phase','mac','mac-signing','mac-verification','key-export','certificate-sign','certificate-request','rotate','activate','deactivate','revoke','archive','restore','delete-request','destroy','rotation-policy','rotation-policy-disable','cancel-delete-request','key-write','unwrap','initialize','password-hashing','password-verification','validate')
CERT_CONSUMERS=('certificate-parse','certificate-load','certificate-request','validate','verification','verify','certificate-sign')
def usage_relation(rel,op,target):
 if rel=='creates':return op in KEY_CREATORS if target=='key' else target=='certificate' and op=='certificate-sign'
 if rel=='produces-handle':return target=='key' and op in HANDLE_PRODUCERS
 if rel=='wraps':return target=='key' and op=='wrap'
 if rel=='consumes':return op in KEY_CONSUMERS if target=='key' else target=='certificate' and op in CERT_CONSUMERS
 return True
KINDS=('algorithm','provider','library','operation','key','certificate','protocol','service','configuration','source')
ID=re.compile(r'c[0-9]{5}\Z')
def canonical(x):return json.dumps(x,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False)
def digest(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def enum(x,values):return type(x) is str and x in values
def positive(x,maximum=1_000_000):return type(x) is int and 0<x<=maximum
def require(v,message):
 if not v:raise ValueError(message)
def exact(x,required,optional=()):
 return type(x) is dict and set(required)<=set(x)<=set(required)|set(optional)
def position(v):return exact(v,('ordinal','line','column')) and positive(v['ordinal'],MAX_FILES) and positive(v['line']) and positive(v['column'])
def evidence(v):return enum(v['evidence'],EVIDENCE) and (v['reason'] is None or enum(v['reason'],REASONS)) and (v['evidence']!='unknown' or v['reason'] is not None)
def family_param(f,p):return p is None or enum(p,PARAMETERS) and ((p.startswith(f+'-') if f in ('ML-KEM','ML-DSA','SLH-DSA','AES','RSA') else f=='TLS' and p in ('TLS1.2','TLS1.3','X25519MLKEM768')))
def check_fact(f):
 req=('ordinal','line','column','language','family','parameter','provider','operation','evidence','reason')
 require(exact(f,req,('key','certificate','protocol','service','configuration','library','context','policy','detail','protocolDetail')),'fact fields')
 require(position({k:f[k] for k in ('ordinal','line','column')}) and enum(f['language'],LANG) and enum(f['family'],FAMILIES) and family_param(f['family'],f['parameter']) and enum(f['provider'],PROVIDERS) and enum(f['operation'],OPERATIONS) and evidence(f),'invalid fact')
 # Unknown evidence is never promoted to a source claim. A reference/mention is not an operation.
 require(not (f['evidence'] in ('bound-call','conditional-call') and (f['provider']=='unknown' or f['family']=='unknown' or f['operation'] in ('reference','unknown','configuration','dependency'))),'unbound definite call')
 if 'key' in f:
  k=f['key'];require(exact(k,('ordinal','line','column','role','origin')) and position({x:k[x] for x in ('ordinal','line','column')}) and enum(k['role'],KEY_ROLES) and enum(k['origin'],ORIGINS),'invalid key')
 if 'certificate' in f:
  c=f['certificate'];require(exact(c,('ordinal','line','column','role','publicKeyFamily','signatureFamily','usage')) and position({x:c[x] for x in ('ordinal','line','column')}) and enum(c['role'],CERT_ROLES) and enum(c['publicKeyFamily'],FAMILIES) and enum(c['signatureFamily'],FAMILIES) and type(c['usage']) is list and len(c['usage'])<=len(USAGES) and len(set(c['usage']))==len(c['usage']) and all(enum(x,USAGES) for x in c['usage']),'invalid certificate')
 if 'protocol' in f:
  p=f['protocol'];require(exact(p,('name','endpointRole')) and enum(p['name'],PROTOCOLS) and enum(p['endpointRole'],ENDPOINT_ROLES),'invalid protocol')
 if 'service' in f:require(positive(f['service'],MAX_FILES),'service ordinal')
 if 'configuration' in f:require(enum(f['configuration'],('source','manifest','framework','unknown')),'configuration')
 if 'library' in f:require(enum(f['library'],LIBRARIES),'library')
 if 'protocolDetail' in f:require(protocol_detail_ok(f['protocolDetail'],f['family'],f['parameter'],f['operation'],f['provider'],f['evidence']),'protocol detail fact')
 if 'detail' in f:
  require(detail_ok(f['detail'],f['family'],f['operation']) and f['evidence'] in ('bound-call','conditional-call','configured','unknown'),'classical detail fact')
  if f['detail'] and f['detail']['kind']=='key-lifecycle-request':require(f['provider']=='python-boto3-kms','lifecycle provider contradiction')
 if 'policy' in f:require(policy_ok(f['policy']) and f['family']=='TLS' and f['evidence'] in ('configured','conditional-call','unknown'),'TLS policy fact')
 if 'context' in f:require(enum(f['context'],('test','conditional','declaration','application-or-unknown','unknown')),'context')
 return f
def component_key(kind,attrs):return (kind,canonical(attrs))
def build(facts,coverage,restricted=False,source_identity=None):
 require(type(facts)is list and len(facts)<=MAX_FACTS,'fact budget')
 require(type(coverage)is list and len(coverage)<=MAX_FILES,'file budget')
 for c in coverage:require(exact(c,('ordinal','language','status','reason')) and positive(c['ordinal'],MAX_FILES) and enum(c['language'],LANG) and enum(c['status'],STATUSES) and (c['reason'] is None if c['status']=='parsed' else enum(c['reason'],REASONS)),'coverage row')
 require([c['ordinal'] for c in coverage]==list(range(1,len(coverage)+1)),'coverage order')
 by={c['ordinal']:c for c in coverage}
 components={};edges=set()
 def add(kind,attrs):
  k=component_key(kind,attrs);components[k]={'kind':kind,**attrs};return k
 def edge(a,rel,b):edges.add((a,rel,b))
 for f in sorted({canonical(check_fact(x)):x for x in facts}.values(),key=canonical):
  c=by.get(f['ordinal']);require(c and c['language']==f['language'] and c['status'] in ('parsed','partial'),'fact coverage contradiction')
  if 'service' in f:require(f['service'] in by and by[f['service']]['status'] in ('parsed','partial'),'service not admitted')
  ref={k:f[k] for k in ('ordinal','line','column')};source=add('source',{'language':f['language'],'position':ref})
  alg=add('algorithm',{'family':f['family'],'parameter':f['parameter']})
  operation=add('operation',{'operation':f['operation'],'family':f['family'],'parameter':f['parameter'],'provider':f['provider'],'evidence':f['evidence'],'reason':f['reason'],'context':f.get('context','unknown'),'policy':f.get('policy'),'detail':f.get('detail'),'protocolDetail':f.get('protocolDetail'),'position':ref,'language':f['language']})
  bound=f['evidence'] in ('bound-call','conditional-call')
  edge(source,'invokes' if bound else 'records',operation);edge(operation,'uses-algorithm' if bound else 'references-algorithm',alg)
  provider=add('provider',{'provider':f['provider']});edge(operation,'uses-provider' if bound else 'references-provider',provider)
  # Provider-to-algorithm claim is source-bound, not availability or conformance.
  if f['evidence'] in ('bound-call','conditional-call') and f['family']!='unknown' and f['provider']!='unknown':edge(provider,'implements',alg)
  if 'library' in f:edge(operation,'uses-library' if bound else 'references-library',add('library',{'library':f['library'],'version':None}))
  if 'key' in f:
   k=f['key'];require(k['ordinal'] in by and by[k['ordinal']]['status'] in ('parsed','partial'),'key position not admitted')
   key=add('key',{'position':{x:k[x] for x in ('ordinal','line','column')},'role':k['role'],'origin':k['origin']})
   op=f['operation'];rel=('creates' if op in KEY_CREATORS else 'produces-handle' if op in HANDLE_PRODUCERS else 'wraps' if op=='wrap' else 'consumes' if op in KEY_CONSUMERS else 'references-key')
   # A mere mention cannot claim key usage.
   if rel in ('creates','produces-handle') and ({x:k[x] for x in ('ordinal','line','column')}!=ref or rel=='creates' and k['origin'] not in ('generated','provider-managed')):rel='references-key'
   edge(operation,rel if bound else 'references-key',key)
  if 'certificate' in f:
   cert=f['certificate'];require(cert['ordinal'] in by and by[cert['ordinal']]['status'] in ('parsed','partial'),'certificate position not admitted')
   certkey=add('certificate',{'position':{x:cert[x] for x in ('ordinal','line','column')},'role':cert['role'],'publicKeyFamily':cert['publicKeyFamily'],'signatureFamily':cert['signatureFamily'],'usage':sorted(cert['usage'])})
   edge(operation,('creates' if f['operation']=='certificate-sign' and {x:cert[x] for x in ('ordinal','line','column')}==ref else 'consumes' if f['operation'] in CERT_CONSUMERS else 'references-certificate') if bound else 'references-certificate',certkey)
  if 'configuration' in f:
   edge(operation,'configured-by',add('configuration',{'source':f['configuration'],'position':ref}))
  if 'protocol' in f:
   protocol=add('protocol',f['protocol']);edge(operation,'uses-protocol',protocol)
   if 'service' in f:edge(add('service',{'ordinal':f['service']}),'uses-protocol',protocol)
   if 'certificate' in f:edge(certkey,'certificate-for',protocol)
  elif 'service' in f:add('service',{'ordinal':f['service']})
 require(len(components)<=MAX_COMPONENTS and len(edges)<=MAX_EDGES,'graph budget')
 ids={k:'c'+str(i).zfill(5) for i,k in enumerate(sorted(components),1)}
 rows=[{'id':ids[k],**components[k]} for k in sorted(components)]
 rels=sorted(({'from':ids[a],'type':r,'to':ids[b]} for a,r,b in edges),key=lambda v:(v['from'],v['type'],v['to']))
 report={'version':VERSION,'kind':'quantumsafe-advanced-inventory','disclosure':'local','sourceIdentity':source_identity,'status':'complete' if coverage and all(x['status']=='parsed' for x in coverage) else 'partial','coverage':coverage,'components':rows,'relationships':rels,'deploymentEvidence':'not-collected','humanReview':'pending','score':None}
 validate(report)
 return restrict(report) if restricted else report
ATTRS={'algorithm':('family','parameter'),'provider':('provider',),'library':('library','version'),'operation':('operation','family','parameter','provider','evidence','reason','context','policy','detail','protocolDetail','position','language'),'key':('position','role','origin'),'certificate':('position','role','publicKeyFamily','signatureFamily','usage'),'protocol':('name','endpointRole'),'service':('ordinal',),'configuration':('source','position'),'source':('language','position')}
def validate(x):
 require(exact(x,('version','kind','disclosure','sourceIdentity','status','coverage','components','relationships','deploymentEvidence','humanReview','score')) and type(x['version']) is int and x['version']==VERSION and x['kind']=='quantumsafe-advanced-inventory' and x['disclosure'] in ('local','restricted') and x['deploymentEvidence']=='not-collected' and x['humanReview']=='pending' and x['score'] is None,'bad header')
 local=x['disclosure']=='local';require(x['sourceIdentity'] is None or local and type(x['sourceIdentity']) is str and re.fullmatch('[0-9a-f]{64}',x['sourceIdentity']),'source identity disclosure');cov=x['coverage'];rows=x['components'];edges=x['relationships']
 require(type(cov)is list and len(cov)<=MAX_FILES and type(rows)is list and len(rows)<=MAX_COMPONENTS and type(edges)is list and len(edges)<=MAX_EDGES,'report budget')
 for c in cov:require(exact(c,('ordinal','language','status','reason')) and positive(c['ordinal'],MAX_FILES) and enum(c['language'],LANG) and enum(c['status'],STATUSES) and (c['reason'] is None if c['status']=='parsed' else enum(c['reason'],REASONS)),'coverage row')
 require([a['ordinal'] for a in cov]==list(range(1,len(cov)+1)) and x['status']==('complete' if cov and all(x['status']=='parsed' for x in cov) else 'partial'),'coverage status contradiction')
 by={};positions=set();covmap={r['ordinal']:r for r in cov}
 for i,r in enumerate(rows,1):
  require(type(r)is dict and r.get('kind') in KINDS and r.get('id')=='c'+str(i).zfill(5),'component identity/order')
  k=r['kind'];require(exact(r,('id','kind',*ATTRS[k])),'component fields')
  if 'position' in r:
   p=r['position'];require(position(p) if local else p is None,'position disclosure')
   if local:require(p['ordinal'] in covmap and covmap[p['ordinal']]['status'] in ('parsed','partial') and ('language' not in r or covmap[p['ordinal']]['language']==r['language']),'position admission')
  if k in ('algorithm','operation'):require(enum(r['family'],FAMILIES) and family_param(r['family'],r['parameter']),'algorithm family/parameter')
  if k in ('provider','operation'):require(enum(r['provider'],PROVIDERS),'provider')
  if k=='operation':require(enum(r['operation'],OPERATIONS) and enum(r['language'],LANG) and evidence(r) and r['context'] in ('test','conditional','declaration','application-or-unknown','unknown') and protocol_detail_ok(r['protocolDetail'],r['family'],r['parameter'],r['operation'],r['provider'],r['evidence']) and detail_ok(r['detail'],r['family'],r['operation']) and (r['detail'] is None or r['evidence'] in ('bound-call','conditional-call','configured','unknown')) and policy_ok(r['policy']) and (r['policy'] is None or r['family']=='TLS' and r['evidence'] in ('configured','conditional-call','unknown')) and not (r['evidence'] in ('bound-call','conditional-call') and (r['provider']=='unknown' or r['family']=='unknown' or r['operation'] in ('reference','unknown','configuration','dependency'))),'operation fields')
  if k=='operation' and r['detail'] and r['detail']['kind']=='key-lifecycle-request':require(r['provider']=='python-boto3-kms','lifecycle provider contradiction')
  if k in ('source','operation'):require(enum(r['language'],LANG) and any(v['language']==r['language'] and v['status'] in ('parsed','partial') for v in cov),'source language coverage')
  if k=='key':require(enum(r['role'],KEY_ROLES) and enum(r['origin'],ORIGINS),'key metadata')
  if k=='certificate':require(enum(r['role'],CERT_ROLES) and enum(r['publicKeyFamily'],FAMILIES) and enum(r['signatureFamily'],FAMILIES) and type(r['usage']) is list and r['usage']==sorted(set(r['usage'])) and all(enum(v,USAGES) for v in r['usage']),'certificate metadata')
  if k=='protocol':require(enum(r['name'],PROTOCOLS) and enum(r['endpointRole'],ENDPOINT_ROLES),'protocol')
  if k=='library':require(enum(r['library'],LIBRARIES) and r['version'] is None,'library version unverified')
  if k=='service':require(positive(r['ordinal'],MAX_FILES) and r['ordinal'] in covmap and covmap[r['ordinal']]['status'] in ('parsed','partial') if local else r['ordinal'] is None,'service identity')
  if k=='configuration':require(enum(r['source'],('source','manifest','framework','unknown')),'configuration')
  by[r['id']]=r
  # Restriction removes only positional/site identity fields. Global
  # metadata components cannot become equivalent as a result, so these
  # remain unique even in restricted reports.
  v=canonical({a:b for a,b in r.items() if a!='id'})
  if local or k in ('algorithm','provider','library','protocol'):require(v not in positions,'duplicate component value');positions.add(v)
 require(all(exact(v,('from','type','to')) and all(type(v[k]) is str for k in ('from','type','to')) for v in edges),'relationship fields')
 require(edges==sorted(edges,key=lambda v:(v.get('from',''),v.get('type',''),v.get('to',''))),'relationship order')
 seen=set();lineage=collections.defaultdict(list);adjacent=collections.defaultdict(list);invoked=collections.Counter();algorithms=collections.Counter();providers=collections.Counter();libraries=collections.Counter();configurations=collections.Counter();implementations={(r['provider'],r['family'],r['parameter']) for r in rows if r['kind']=='operation' and r['evidence'] in ('bound-call','conditional-call') and r['provider']!='unknown' and r['family']!='unknown'}
 if local:require(rows==sorted(rows,key=lambda r:component_key(r['kind'],{k:v for k,v in r.items() if k not in ('id','kind')})),'component sorting')
 for e in edges:
  require(exact(e,('from','type','to')) and e['from'] in by and e['to'] in by and e['from']!=e['to'] and e['type'] in RELATIONS,'edge integrity')
  a,b=by[e['from']],by[e['to']];types=RELATIONS[e['type']];require(a['kind'] in types[0] and b['kind'] in types[1],'edge role')
  k=(e['from'],e['type'],e['to']);require(k not in seen,'duplicate edge');seen.add(k);adjacent[e['from']].append(e['to']);adjacent[e['to']].append(e['from'])
  if e['type']=='supersedes':require(a['kind']==b['kind'],'lineage kind mismatch')
  if e['type'] in ('supersedes','issued-by'):lineage[e['from']].append(e['to'])
  if e['type'] in ('invokes','records'):
   require(a['language']==b['language'] and (not local or a['position']==b['position']) and (e['type']=='invokes')==(b['evidence'] in ('bound-call','conditional-call')),'source mismatch or evidence');invoked[e['to']]+=1
  if e['type'] in ('uses-algorithm','references-algorithm'):require((a['family'],a['parameter'])==(b['family'],b['parameter']) and (e['type']=='uses-algorithm')==(a['evidence'] in ('bound-call','conditional-call')),'algorithm mismatch');algorithms[e['from']]+=1
  if e['type'] in ('uses-provider','references-provider'):require(a['provider']==b['provider'] and (e['type']=='uses-provider')==(a['evidence'] in ('bound-call','conditional-call')),'provider mismatch');providers[e['from']]+=1
  if e['type'] in ('uses-library','references-library'):
   require((e['type']=='uses-library')==(a['evidence'] in ('bound-call','conditional-call')),'edge evidence contradiction')
   require(e['type']!='uses-library' or b['library']==a['provider'],'library authority contradiction')
   libraries[e['from']]+=1
  if e['type']=='configured-by' and a['kind']=='operation':
   # v1 facts have a single site-local configuration reference. There is
   # no provenance field that could prove a cross-site config association.
   require(not local or a['position']==b['position'],'configuration site mismatch')
   configurations[e['from']]+=1
  if e['type'] in ('creates','produces-handle','consumes','wraps'):require(a['evidence'] in ('bound-call','conditional-call') and usage_relation(e['type'],a['operation'],b['kind']),'key/certificate role contradiction')
  if e['type'] in ('creates','produces-handle'):
   require(not local or a['position']==b['position'],'output handle site mismatch')
   if e['type']=='creates' and b['kind']=='key':require(b['origin'] in ('generated','provider-managed'),'key creation origin contradiction')
  if e['type']=='implements':require((a['provider'],b['family'],b['parameter']) in implementations,'implementation relationship without source proof')
 # Kahn topological walk avoids recursion and refuses lineage cycles.
 indeg={u:0 for u in by}
 for u,vs in lineage.items():
  for v in vs:indeg[v]+=1
 q=collections.deque(u for u,d in indeg.items() if not d);count=0
 while q:
  u=q.popleft();count+=1
  for v in lineage[u]:
   indeg[v]-=1
   if indeg[v]==0:q.append(v)
 require(count==len(by),'lineage cycle')
 for r in rows:
  if r['kind']=='operation':
   require(invoked[r['id']]==algorithms[r['id']]==providers[r['id']]==1,'operation relationship closure')
   require(libraries[r['id']]<=1 and configurations[r['id']]<=1,'operation supplemental edge cardinality')
 # Each evidence component must be connected to a source operation.
 # An explicitly admitted service-only component is a valid exception;
 # it may have no identified protocol/operation association yet.
 reachable={r['id'] for r in rows if r['kind']=='operation'};q=collections.deque(reachable)
 while q:
  for v in adjacent[q.popleft()]:
   if v not in reachable:reachable.add(v);q.append(v)
 require(all(r['kind']=='service' or r['id'] in reachable for r in rows),'orphan evidence component')
 return x
def restrict(x):
 validate(x)
 if x['disclosure']=='restricted':return json.loads(canonical(x))
 out=json.loads(canonical(x));out['disclosure']='restricted';out['sourceIdentity']=None
 for r in out['components']:
  if 'position' in r:r['position']=None
  if r['kind']=='service':r['ordinal']=None
 return validate(out)
def compare(a,b):
 validate(a);validate(b)
 def bins(x):
  return collections.Counter((r['language'],r['family'],r['parameter'],r['provider'],r['operation'],r['evidence'],r['context'],canonical(r['policy']),canonical(r['detail']),canonical(r['protocolDetail'])) for r in x['components'] if r['kind']=='operation')
 same_coverage=(a['status']==b['status']=='complete' and [(r['language'],r['status']) for r in a['coverage']]==[(r['language'],r['status']) for r in b['coverage']])
 x,y=bins(a),bins(b);rows=[]
 for k in sorted(x.keys()|y.keys(),key=canonical):
  if x[k]!=y[k]:rows.append(dict(zip(('language','family','parameter','provider','operation','evidence','context','policy','detail','protocolDetail'),(*k[:-3],json.loads(k[-3]),json.loads(k[-2]),json.loads(k[-1]))))|{'before':x[k],'after':y[k],'delta':y[k]-x[k] if same_coverage else None})
 def graph_bins(x):
  kinds={'key','certificate','protocol','library','configuration','service'}
  by={r['id']:r for r in x['components']};d=collections.Counter()
  # Closed aggregate metadata, never cross-document matching by opaque ID.
  for r in x['components']:
   if r['kind'] not in kinds:continue
   m={k:v for k,v in r.items() if k not in ('id','kind','position','ordinal')}
   d[(r['kind'],canonical(m))]+=1
  for e in x['relationships']:
   if by[e['from']]['kind'] in kinds or by[e['to']]['kind'] in kinds:
    m={'type':e['type'],'fromKind':by[e['from']]['kind'],'toKind':by[e['to']]['kind']}
    d[('relationship',canonical(m))]+=1
  return d
 before,after=graph_bins(a),graph_bins(b);graph=[]
 for k in sorted(before.keys()|after.keys(),key=canonical):
  if before[k]!=after[k]:graph.append({'kind':k[0],'metadata':json.loads(k[1]),'before':before[k],'after':after[k],'delta':after[k]-before[k] if same_coverage else None})
 return {'version':1,'kind':'quantumsafe-advanced-comparison','coverageComparable':same_coverage,'scopeIdentity':'unverified-operator-must-confirm','changes':rows,'graphChanges':graph,'graphComparison':'aggregate-metadata-only','direction':'inventory-count-only' if same_coverage else 'withheld-incomparable-coverage','deploymentEvidence':'not-collected','humanReview':'pending','review':'review-required' if rows or graph or not same_coverage else 'no-measured-bin-change','score':None}
def cbom(x):
 validate(x)
 return {'version':1,'kind':'quantumsafe-native-cbom','inventory':x,'interop':{'cycloneDX':'not-claimed','unmapped':['external-standard-schema','runtime-provider-version','deployed-protection']}}
def read_cbom(x):
 require(exact(x,('version','kind','inventory','interop')) and type(x['version']) is int and x['version']==1 and x['kind']=='quantumsafe-native-cbom' and x['interop']=={'cycloneDX':'not-claimed','unmapped':['external-standard-schema','runtime-provider-version','deployed-protection']},'CBOM contract')
 validate(x['inventory']);return x

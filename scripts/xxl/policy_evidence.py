"""Source-only declarations and inventory-bound review planning; no runtime or PII inference."""
import collections,hashlib,json,re,runpy,xml.etree.ElementTree as ET
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
CAP=64*1024; MAX_ROWS=4096
VERSION=1
PYTHON={'cryptography','pycryptodome','pynacl','bcrypt','argon2-cffi','passlib','pyjwt','requests','httpx','django','flask','fastapi','boto3','azure-keyvault-keys','google-cloud-kms'}
NODE={'jose','jsonwebtoken','crypto-js','@noble/post-quantum','@aws-sdk/client-kms','@azure/keyvault-keys','@google-cloud/kms','express','next','@nestjs/core'}
JVM={'org.bouncycastle:bcprov-jdk18on','org.bouncycastle:bcpkix-jdk18on','org.springframework.security:spring-security-crypto','org.springframework.security:spring-security-bom','software.amazon.awssdk:kms','com.google.cloud:google-cloud-kms'}
GO={'golang.org/x/crypto','cloud.google.com/go/kms','github.com/aws/aws-sdk-go-v2/service/kms'}
NAMES=PYTHON|NODE|JVM|GO|{'python-stdlib','node-runtime','java-runtime','go-runtime','openssl','unknown'}
KINDS=('requirements','constraints','python-lock','node-package','node-lock','maven','gradle','go-mod','go-sum','runtime-snapshot','provider-order')
STATES=('declared','resolved-declaration','snapshot-declared','unknown','unsupported')
ROLES=('requirement','constraint','lock','dependency','dev-dependency','optional-dependency','peer-dependency','transitive','workspace','editable','marker','extras','bom','replace','sum','runtime','runtime-openssl','provider-order','build-profile','unknown')
SELECTION=('constant','list','registry','factory-injection','environment','server-policy','negotiated','version-gated','consumer-default','unknown')
CONSTRAINTS=('key-format','ciphertext-envelope','signature-encoding','wire-protocol','certificate-profile','database-width','key-service','legacy-client','vendor-managed')
PURPOSES=('identifier','authentication','password-processing','cache-key','integrity-checksum','signature-setup','test-only','legacy-read','production-unverified','unknown')
OWNERS=('application-owner','security-owner','platform-owner','key-service-owner','data-owner','vendor-owner','unknown')
CATEGORIES=('public-artifact','transient-request','precise-location','account-identifier','authentication-material','payment-category','health-category','business-secret','unknown')
RETENTION=('duration','no-store','application-storage','browser-cache','provider-logs','backup','key-retention','deletion-reported','unknown')
EXPOSURES=('in-transit','at-rest','backup-path','third-party-recipient','unknown')
UNCERTAINTY=('literal-bound','inferred-provider','conditional-caller','multiple-values','unknown-algorithm','unsupported-overload','parser-timeout','excluded-file','runtime-only','partial-coverage','unknown')
def need(ok,reason):
 if not ok:raise ValueError(reason)
def exact(o,req,opt=()):return type(o)is dict and set(req)<=set(o)<=set(req)|set(opt)
def one(v,values):return type(v)is str and v in values
def integer(v,lo,hi):return type(v)is int and lo<=v<=hi
def strict(text):
 need(type(text)is str and len(text.encode('utf-8','strict'))<=CAP,'input-budget')
 def obj(pairs):
  out={}
  for k,v in pairs:need(k not in out,'duplicate-json-key');out[k]=v
  return out
 return json.loads(text,object_pairs_hook=obj,parse_constant=lambda x:(_ for _ in ()).throw(ValueError('nonfinite')))
def canonical(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)
def sha(x):return hashlib.sha256(canonical(x).encode()).hexdigest()
def version(v):
 # Closed numeric release/version forms. No arbitrary URLs, commit IDs,
 # private build metadata or raw user strings.
 return v if type(v)is str and len(v)<=40 and re.fullmatch(r'v?[0-9]{1,6}(?:\.[0-9]{1,6}){0,3}(?:(?:a|b|rc|dev|post)[0-9]{1,5}|-(?:alpha|beta|rc)\.[0-9]{1,5})?',v) else None
def package_name(name,ecosystem):
 if ecosystem=='python' and type(name)is str:name=re.sub('[-_.]+','-',name).lower()
 allowed={'python':PYTHON,'node':NODE,'java':JVM,'go':GO}.get(ecosystem,set())
 return name if type(name)is str and name in allowed else 'unknown'
def dependency_evidence(kind,text,scopeOrdinal=1):
 need(one(kind,KINDS) and type(text)is str and len(text.encode('utf-8','strict'))<=CAP and integer(scopeOrdinal,1,128),'dependency-input')
 rows=[]
 def emit(ecosystem,name,role,state='declared',v=None,condition=False,reason='source-declaration'):
  n=package_name(name,ecosystem) if ecosystem not in ('runtime','provider') else name if one(name,NAMES) else 'unknown'
  ver=version(v)
  if n=='unknown' and state not in ('unsupported','unknown'):state='unknown';reason='unrecognized-library'
  if (v is not None and ver is None or v is None and state=='resolved-declaration') and state not in ('unsupported','unknown'):state='unknown';reason='version-unresolved'
  need(len(rows)<MAX_ROWS,'dependency-row-budget')
  rows.append({'scopeOrdinal':scopeOrdinal,'ecosystem':ecosystem,'name':n,'role':role,'version':ver,'state':state,'conditional':condition,'reason':reason,'runtimeUse':'not-verified'})
 def req_line(line,role):
  line=line.strip()
  if not line or line.startswith('#'):return
  line=line.split(' #',1)[0].strip()
  if line.startswith(('-e ','--editable ')):emit('python','unknown','editable','unsupported',reason='editable-target-not-inspected');return
  if line.startswith(('-r ','--requirement ','-c ','--constraint ')):emit('python','unknown','constraint','unknown',reason='nested-file-not-admitted');return
  # Direct VCS/path/URL references never copied or followed.
  if '@' in line or '://' in line:emit('python','unknown','editable','unsupported',reason='external-reference-withheld');return
  base,sep,marker=line.partition(';');base=base.split(' #',1)[0].strip()
  m=re.fullmatch(r'([A-Za-z0-9_.-]{1,80})(\[[A-Za-z0-9_, .-]{1,80}\])?\s*(?:(==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9.*-]{1,45}))?',base)
  if not m:emit('python','unknown',role,'unsupported',reason='unsupported-requirement-form');return
  name,extra,op,v=m.groups()
  selected='extras' if extra else 'marker' if sep else role
  # Ranges, wildcards and unpinned versions do not prove a resolved version.
  emit('python',name,selected,'declared' if op=='==' and version(v) else 'unknown',v if op=='==' else None,bool(sep or extra),reason='marker-not-evaluated' if sep else 'extras-not-resolved' if extra else 'source-declaration' if op=='==' else 'version-unresolved')
 if kind in ('requirements','constraints'):
  for line in text.splitlines():req_line(line,'constraint' if kind=='constraints' else 'requirement')
 elif kind=='python-lock':
  x=strict(text);need(exact(x,('version','packages')) and type(x['version'])is int and x['version']==1 and type(x['packages'])is list and len(x['packages'])<=MAX_ROWS,'python-lock-shape')
  for p in x['packages']:
   need(exact(p,('name','version'),('conditional',)) and type(p['name'])is str and type(p['version'])is str and type(p.get('conditional',False))is bool,'python-lock-row')
   emit('python',p['name'],'lock','resolved-declaration',p['version'],p.get('conditional',False),'declared-lock-snapshot')
 elif kind=='node-package':
  x=strict(text);need(type(x)is dict,'node-manifest')
  for field,role in [('dependencies','dependency'),('devDependencies','dev-dependency'),('optionalDependencies','optional-dependency'),('peerDependencies','peer-dependency')]:
   v=x.get(field,{})
   need(type(v)is dict and len(v)<=MAX_ROWS,'node-dependencies')
   for n,ver in v.items():
    need(type(ver)is str,'node-version')
    emit('node',n,role,'declared' if version(ver) else 'unknown',ver,role in ('optional-dependency','peer-dependency'),'source-declaration' if version(ver) else 'version-unresolved')
  if 'workspaces'in x:
   need(type(x['workspaces'])in (list,dict),'node-workspaces');emit('node','unknown','workspace','unknown',reason='workspace-resolution-not-executed')
 elif kind=='node-lock':
  x=strict(text);need(type(x)is dict and type(x.get('lockfileVersion'))is int and x.get('lockfileVersion')in (2,3) and type(x.get('packages'))is dict and len(x['packages'])<=MAX_ROWS,'node-lock-shape')
  for path,p in sorted(x['packages'].items()):
   need(type(path)is str and type(p)is dict,'node-lock-row')
   if not path:continue
   # Identity from the lock record and exact final node_modules path only.
   parts=path.replace('\\','/').split('/');need(all(p not in ('','.','..') for p in parts) and not path.startswith('/') and ':' not in path and '\\' not in path,'invalid-lock-path')
   if 'node_modules' not in parts:emit('node','unknown','workspace','unknown',reason='workspace-resolution-not-executed');continue
   ix=len(parts)-1-parts[::-1].index('node_modules');tail=parts[ix+1:];n='/'.join(tail) if len(tail)in (1,2) else 'unknown'
   if 'name' in p and p['name']!=n:emit('node','unknown','transitive','unknown',reason='lock-name-conflict');continue
   emit('node',n,'transitive','resolved-declaration',p.get('version'),False,'declared-lock-snapshot')
 elif kind=='maven':
  need(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)',text,re.I),'xml-declaration-forbidden')
  try:doc=ET.fromstring(text)
  except ET.ParseError:raise ValueError('xml-parse-error') from None
  tag=lambda e:e.tag.rsplit('}',1)[-1]
  need(tag(doc)=='project','maven-project')
  def children(e,n):return [c for c in e if tag(c)==n]
  def get(e,n):return next((c.text or '' for c in e if tag(c)==n),'').strip()
  for parent,role in [(doc,'dependency'),*[(c,'bom') for c in children(doc,'dependencyManagement')]]:
   for section in children(parent,'dependencies'):
    for d in children(section,'dependency'):
     # Multiple scalar children or unsupported nested expressions are
     # contradictory, not first-wins identity or version evidence.
     if any(len(children(d,n))>1 or any(list(e) for e in children(d,n)) for n in ('groupId','artifactId','version','type','optional')):
      emit('java','unknown',role,'unknown',reason='version-unresolved');continue
     name=get(d,'groupId')+':'+get(d,'artifactId');v=get(d,'version') or None
     emit('java',name,'bom' if role=='bom' and get(d,'type')=='pom' else role,'declared',v,get(d,'optional')=='true','source-declaration')
  if children(doc,'profiles'):emit('java','unknown','build-profile','unknown',reason='profile-activation-not-evaluated')
 elif kind=='gradle':
  # Deliberately bounded literal, top-level dependencies subset. Do not
  # interpret comments, conditional blocks, plugin-built expressions, or
  # declarations outside the dependency block. Unknown nested structure
  # never grants authority to a matching invocation.
  stack=[]
  if '/*' in text or '*/' in text:
   emit('java','unknown','build-profile','unsupported',reason='gradle-expression-not-resolved')
  else:
   for line in text.splitlines():
    line=line.strip()
    if not line or line.startswith('//'):continue
    if line=='dependencies {' and not stack:stack.append('dependencies');continue
    if line=='}':
     need(bool(stack),'gradle-unbalanced-block');stack.pop();continue
    if line.endswith('{'):
     stack.append('unknown');emit('java','unknown','build-profile','unsupported',reason='gradle-expression-not-resolved');continue
    m=re.fullmatch(r'(implementation|api|testImplementation|compileOnly|runtimeOnly)\s*\(?\s*["\']([A-Za-z0-9_.:-]{1,180})["\']\s*\)?;?',line)
    if not m or stack!=['dependencies']:
     emit('java','unknown','build-profile','unsupported',reason='gradle-expression-not-resolved');continue
    pieces=m[2].split(':');need(len(pieces)==3,'gradle-coordinate');emit('java',':'.join(pieces[:2]),'dev-dependency' if m[1]=='testImplementation' else 'dependency','declared',pieces[2])
   need(not stack,'gradle-unbalanced-block')
 elif kind=='go-mod':
  active=False
  for line in text.splitlines():
   line=line.split('//',1)[0].strip()
   if not line:continue
   if line=='require (':need(not active,'go-unbalanced-block');active=True;continue
   if line==')':need(active,'go-unbalanced-block');active=False;continue
   if line.startswith('replace '):emit('go','unknown','replace','unknown',reason='replacement-target-not-inspected');continue
   if line.startswith(('module ','go ','toolchain ')):continue
   token=line.split()
   if token[0]=='require':token=token[1:]
   elif not active:emit('go','unknown','build-profile','unsupported',reason='go-directive-unsupported');continue
   if len(token)==2:emit('go',token[0],'dependency','declared',token[1])
   else:emit('go','unknown','dependency','unknown',reason='go-requirement-unresolved')
  need(not active,'go-unbalanced-block')
 elif kind=='go-sum':
  for line in text.splitlines():
   if not line:continue
   m=re.fullmatch(r'([^\s]{1,180})\s+(v[^\s]{1,60})(?:/go\.mod)?\s+h1:[A-Za-z0-9+/=]{20,100}',line.strip())
   if not m:emit('go','unknown','sum','unsupported',reason='go-sum-unrecognized');continue
   # Hash is checksum presence only; no raw checksum/private module retained.
   emit('go',m[1],'sum','resolved-declaration',m[2].removesuffix('/go.mod'),False,'checksum-declared-not-verified')
 elif kind=='runtime-snapshot':
  x=strict(text);need(exact(x,('version','runtime','runtimeVersion','environmentOrdinal'),('opensslVersion','webcrypto')) and type(x['version'])is int and x['version']==1 and one(x['runtime'],('python','node','java','go')) and integer(x['environmentOrdinal'],1,128),'runtime-snapshot')
  name={'python':'python-stdlib','node':'node-runtime','java':'java-runtime','go':'go-runtime'}[x['runtime']]
  emit('runtime',name,'runtime','snapshot-declared' if version(x['runtimeVersion']) else 'unknown',x['runtimeVersion'],False,'supplied-snapshot-not-observed' if version(x['runtimeVersion']) else 'version-unresolved')
  if 'opensslVersion'in x:emit('runtime','openssl','runtime-openssl','snapshot-declared',x['opensslVersion'],False,'co-declared-runtime-relationship-unverified')
  if 'webcrypto'in x:
   need(type(x['webcrypto'])is bool and x['runtime']=='node','runtime-webcrypto');emit('runtime','node-runtime','runtime','snapshot-declared' if x['webcrypto'] else 'unknown',None,False,'webcrypto-provider-unverified')
  # Explicit environment ordinal only; never read real environment values.
  for r in rows:r['environmentOrdinal']=x['environmentOrdinal']
 elif kind=='provider-order':
  x=strict(text);need(exact(x,('version','providers')) and type(x['version'])is int and x['version']==1 and type(x['providers'])is list and len(x['providers'])<=16 and all(type(v)is str for v in x['providers']) and len(set(x['providers']))==len(x['providers']),'provider-order')
  for i,p in enumerate(x['providers'],1):
   need(one(p,('SUN','SunJCE','SunEC','BC','BCFIPS','unknown')),'provider-name-boundary')
   emit('provider','java-runtime','provider-order','declared' if p!='unknown' else 'unknown',None,False,'provider-order-declaration-not-runtime');rows[-1]['provider']=p;rows[-1]['order']=i
 return sorted(rows,key=canonical)
def model():return runpy.run_path(str(ROOT/'scripts/xxl/inventory_model.py'))
def policy_declarations(document,d,restricted=False,model_api=None):
 m=model_api or model();m['validate'](document)
 # A caller cannot declassify an already restricted inventory by asking
 # for local output. Synthetic local reports without source identity
 # remain local declarations, not verified source identities.
 restricted=restricted or document['disclosure']=='restricted'
 need(exact(d,('version','inventoryDigest','operations','data','dependencies')) and type(d['version'])is int and d['version']==1 and d['inventoryDigest']==sha(document),'declaration-scope-mismatch')
 for k in ('operations','data','dependencies'):need(type(d[k])is list and len(d[k])<=MAX_ROWS,'declaration-budget')
 by={v['id']:v for v in document['components']};ops={k:v for k,v in by.items() if v['kind']=='operation'};services={k for k,v in by.items() if v['kind']=='service'};decl={}
 for r in d['operations']:
  need(exact(r,('operationId','purpose','selection','owner','constraints'),('observationAgeDays','maxObservationAgeDays','uncertainty','approvalRequired')),'operation-declaration-fields')
  k=r['operationId'];need(k in ops and k not in decl,'operation-declaration-identity')
  need(one(r['purpose'],PURPOSES) and one(r['selection'],SELECTION) and one(r['owner'],OWNERS) and type(r['constraints'])is list and len(r['constraints'])<=len(CONSTRAINTS) and len(set(r['constraints']))==len(r['constraints']) and all(one(v,CONSTRAINTS) for v in r['constraints']),'operation-declaration-vocabulary')
  for k2 in ('observationAgeDays','maxObservationAgeDays'):
   if k2 in r:need(integer(r[k2],0,36500),'observation-age')
  if 'uncertainty'in r:need(one(r['uncertainty'],UNCERTAINTY),'unknown-uncertainty')
  if 'approvalRequired'in r:need(type(r['approvalRequired'])is bool,'approval-field')
  decl[k]=r
 advice=[]
 for id,o in sorted(ops.items()):
  r=decl.get(id,{});purpose=r.get('purpose','unknown');owner=r.get('owner','unknown');selection=r.get('selection','unknown');constraints=sorted(r.get('constraints',[]))
  supported=o['evidence']in ('bound-call','conditional-call') and o['family']!='unknown' and o['provider']!='unknown' and o['operation']!='unknown'
  observed_uncertainty='conditional-caller' if supported and o['evidence']=='conditional-call' else 'literal-bound' if supported else 'unknown-algorithm' if o['family']=='unknown' else 'inferred-provider' if o['provider']=='unknown' else 'unknown'
  # A bound syntax/API request is not necessarily a fully resolved
  # operation. Preserve source-provided uncertainty rather than calling
  # every bound request literal-bound.
  if supported and o['reason'] is not None and observed_uncertainty=='literal-bound':
   observed_uncertainty={'unsupported-form':'unsupported-overload','unknown-algorithm':'unknown-algorithm','ambiguous-binding':'multiple-values','conflicting-evidence':'multiple-values','version-unverified':'inferred-provider','runtime-unverified':'runtime-only','limit':'partial-coverage','partial-source':'partial-coverage','unresolved-owner':'inferred-provider'}.get(o['reason'],'unknown')
  declared_uncertainty=r.get('uncertainty')
  # A declaration may increase caution, never erase a source uncertainty.
  uncertainty=observed_uncertainty
  if supported and observed_uncertainty=='literal-bound' and declared_uncertainty and declared_uncertainty!='literal-bound':uncertainty=declared_uncertainty
  if document['status']!='complete':uncertainty='partial-coverage'
  age=r.get('observationAgeDays');maxage=r.get('maxObservationAgeDays');stale=age is not None and maxage is not None and age>maxage
  # Explicit purpose alone cannot turn an algorithm family into a recommendation
  # unless the source operation matches its intended role.
  role=o['operation'];aligned=(purpose in ('identifier','cache-key','integrity-checksum') and role=='digest' or purpose=='authentication' and role in ('mac','mac-signing','mac-verification','mac-key-generation','verification') or purpose=='password-processing' and role in ('password-hashing','password-verification','key-derivation') or purpose=='signature-setup' and role in ('signature-configuration','sign','signing','verification','verify') or purpose in ('test-only','legacy-read','production-unverified'))
  test_context_verified=purpose=='test-only' and o['context']=='test'
  reason='unsupported-source-operation' if not supported else 'expired-observation' if stale else 'incomplete-coverage' if document['status']!='complete' else 'purpose-role-unresolved' if not aligned else 'test-context-unverified' if purpose=='test-only' and not test_context_verified else 'owner-unassigned' if owner=='unknown' else 'uncertainty-review-required' if uncertainty!='literal-bound' else 'review-declared-purpose'
  action='unsupported' if not supported else 'inventory-only' if test_context_verified and document['status']=='complete' and not stale and uncertainty=='literal-bound' else 'review-required'
  priority='review-evidence-first' if reason!='review-declared-purpose' else 'review-compatibility-first' if constraints else 'review-consumer-first'
  advice.append({'operationId':id,'family':o['family'],'provider':o['provider'],'operation':role,'sourceEvidence':o['evidence'],'purpose':purpose,'purposeBasis':'user-declared' if id in decl else 'unknown','selection':selection,'owner':owner,'constraints':constraints,'uncertainty':uncertainty,'decision':action,'reason':reason,'priority':priority,'approvalRequired':True,'stale':stale,'beforeEvidence':'inventory-bound','afterEvidence':'not-collected','completion':'unverified','validation':['replay-same-scope-source-inventory','verify-consumer-and-compatibility','obtain-owner-approval'],'rollback':['retain-prior-configuration-and-compatibility-path','replay-source-evidence-after-revert']})
 groups=collections.defaultdict(list)
 for r in d['data']:
  need(exact(r,('serviceId','category','retention','days','exposure','horizonDays')) and (r['serviceId'] is None or type(r['serviceId'])is str and re.fullmatch(r'c[0-9]{5}',r['serviceId'])) and one(r['category'],CATEGORIES) and one(r['retention'],RETENTION) and one(r['exposure'],EXPOSURES),'exposure-declaration')
  for key in ('days','horizonDays'):need(r[key] is None or integer(r[key],0,36500),'duration')
  need(r['retention']!='duration' or r['days'] is not None,'duration-required')
  need(r['retention']!='no-store' or r['days'] in (None,0),'no-store-duration-conflict')
  service=r['serviceId'] if r['serviceId'] in services else None
  groups[(service,r['category'],r['exposure'])].append(r)
 data=[]
 for (service,cat,expo),rs in sorted(groups.items(),key=lambda v:canonical(v[0])):
  periods={r['days'] for r in rs if r['days'] is not None};policies={r['retention'] for r in rs}
  conflict=len(periods)>1 or 'no-store'in policies and bool(policies&{'application-storage','backup','browser-cache','provider-logs','key-retention'})
  duration=None # effective retention always unverified, even when declaration agrees
  reasons=['effective-period-not-observed']
  if conflict:reasons.append('conflicting-declarations')
  if service is None:reasons.append('unmapped-service')
  if cat=='unknown':reasons.append('unknown-classification')
  data.append({'serviceId':service,'category':cat,'classificationBasis':'user-declared' if cat!='unknown' else 'unknown','exposure':expo,'retentionDeclarations':sorted(policies),'declaredPeriodsDays':sorted(periods),'declaredHorizonsDays':sorted({r['horizonDays'] for r in rs if r['horizonDays'] is not None}),'effectiveRetentionDays':duration,'state':'conflicting' if conflict else 'unknown' if service is None or cat=='unknown' else 'declared','reasons':reasons,'priority':'review-confidentiality-horizon' if any(r['horizonDays'] is not None and r['horizonDays']>=365 for r in rs) else 'review-declarations','deploymentEvidence':'not-collected'})
 dependencies=[]
 for r in d['dependencies']:
  need(exact(r,('kind','source','scopeOrdinal')),'dependency-declaration-fields')
  dependencies.extend(dependency_evidence(r['kind'],r['source'],r['scopeOrdinal']))
  need(len(dependencies)<=MAX_ROWS,'dependency-record-budget')
 # Explicit dependencies are not joined to source call ownership by matching names.
 result={'version':1,'kind':'quantumsafe-policy-evidence','disclosure':'restricted' if restricted else 'local','inventoryDigest':None if restricted else sha(document),'coverage':document['status'],'advice':advice,'dataDeclarations':data,'dependencies':sorted(dependencies,key=canonical),'deliveryEvidence':'source-only','humanReview':'pending','deploymentEvidence':'not-collected','score':None}
 if restricted:
  for r in advice:r['operationId']=None
  for r in data:r['serviceId']=None
  for r in result['dependencies']:r['scopeOrdinal']=None;r.pop('environmentOrdinal',None)
 return result
def calibration(expected,predicted):
 # Independent synthetic review labels keyed by document-local evidence IDs.
 need(type(expected)is list and type(predicted)is list,'calibration-shape')
 def index(rows):
  out={}
  for r in rows:
   need(exact(r,('id','certainty','role','advice')) and type(r['id'])is str and r['id'] not in out and one(r['certainty'],('bound','possible','unknown','unavailable')) and type(r['role'])is str and one(r['advice'],('review-required','inventory-only','unsupported')),'calibration-row');out[r['id']]=r
  return out
 e=index(expected);p=index(predicted);need(set(p)<=set(e),'unlabeled-prediction')
 counts=collections.Counter();buckets=collections.Counter()
 for id,a in e.items():
  b=p.get(id)
  if not b:counts['missing']+=1;continue
  buckets[b['certainty']]+=1
  if b['certainty']=='bound' and a['certainty']!='bound':counts['falseCertainty']+=1
  if b['role']!=a['role']:counts['wrongRole']+=1
  if b['advice']!=a['advice']:counts['wrongAdvice']+=1
  if b['certainty'] in ('unknown','unavailable'):counts['abstained']+=1
 return {'eligible':len(e),'predicted':len(p),'counts':dict(counts),'buckets':dict(buckets),'humanReview':'pending','notPopulationEstimate':True}

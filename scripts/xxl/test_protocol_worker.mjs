// Actual parser-backed TLS policy + explicitly declared metadata controls.
// Only trusted scanner modules execute; all target source and transcripts inert.
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {existsSync} from 'node:fs';
import {analyzeProtocolSources,syntheticHandshakeProjection} from './protocol_worker.mjs';
const python=process.argv[2],java=process.argv[3],legacy=process.argv[4]==='--legacy-root'?process.argv[5]:null;
if(!python)throw Error('explicit trusted Python required');
const mode=legacy?'baseline':'candidate';
const SHA=s=>createHash('sha256').update(s).digest('hex');
const C=[];
const add=(id,language,source,expected,opts={})=>C.push({id,kind:'source',language,source,expected,...opts});
const P=(id,source,expected,opts)=>add(id,'python',source,expected,opts);
const N=(id,source,expected,opts)=>add(id,'typescript',source,expected,opts);
const M=(id,records,expected,opts)=>add(id,'config',JSON.stringify({version:1,kind:'quantumsafe-protocol-declaration',records}),expected,opts);
const J=(id,source,expected,opts={})=>C.push({id,kind:'java',source,expected,...opts});
const H=(id,x,expected,opts={})=>C.push({id,kind:'synthetic',input:x,expected,...opts});
const policy=(over={})=>({kind:'policy',role:'client',groupMode:'explicit',groups:['X25519MLKEM768','X25519'],disabledGroups:[],minVersion:'TLS1.3',maxVersion:'TLS1.3',override:'none',scope:'service-default',...over});
const hop=(from,to,transport)=>({kind:'hop',from,to,transport});
const validation={hostname:'required',chain:'required',customTrust:'default',callback:'default',pins:'disabled',clientAuth:'disabled',revocation:'disabled'};
const cert=(over={})=>({kind:'certificate',role:'leaf',publicKeyFamily:'EC',signatureFamily:'RSA',usage:['digital-signature'],extendedUsage:['server-auth'],chainIndex:null,issuerIndex:null,validity:'declared-window',validation:{...validation},...over});
const setting=(consumer,setting,value)=>({policy:{consumer,setting,value}});
const detail=(x)=>({detail:x});
const facts=(x)=>({fact:x});
const qpolicy=(x)=>detail({kind:'policy-declaration',...x});
const qcert=(x)=>detail({kind:'certificate-declaration',...x});
const qhop=(x)=>detail({kind:'hop-declaration',...x});
const none={none:true};
const synthetic=(over={})=>({synthetic:true,output:'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\nNegotiated TLS1.3 group: X25519MLKEM768\nPeer certificate: PRIVATE_CERT_CANARY\nVerification: OK\n',exitCode:0,errorCode:null,ageSeconds:1,maximumAgeSeconds:60,verificationHost:'example.invalid',...over});
const Hout=(s)=>({synthetic:s});
M('26-01',[policy({groups:['X25519','X25519MLKEM768']})],qpolicy({configuredGroups:['X25519','X25519MLKEM768'],negotiatedGroup:null,observed:false}));
M('26-02',[policy({groupMode:'provider-default',groups:[],minVersion:'default',maxVersion:'default'})],qpolicy({groupMode:'provider-default',configuredGroups:[],negotiatedGroup:null}));
M('26-03',[policy()],qpolicy({configuredGroups:['X25519MLKEM768','X25519']}));
M('26-04',[policy({groups:['X25519MLKEM768','secp256r1']})],qpolicy({configuredGroups:['X25519MLKEM768','secp256r1'],negotiatedGroup:null}));
M('26-05',[policy({override:'environment-reference'})],qpolicy({override:'environment-reference',state:'partial'}));
M('26-06',[policy({maxVersion:'TLS1.2'})],qpolicy({minVersion:'TLS1.3',maxVersion:'TLS1.2',state:'conflicting'}));
M('26-07',[policy({groups:['X25519'],disabledGroups:['X25519MLKEM768']})],qpolicy({configuredGroups:['X25519'],disabledGroups:['X25519MLKEM768']}));
M('26-08',[policy({groups:['PRIVATE_CERT_CANARY_ALIAS']})],qpolicy({configuredGroups:['unknown'],state:'partial'}));
M('26-09',[policy({scope:'client-specific',groups:['X25519']})],qpolicy({scope:'client-specific',role:'client'}));
H('26-10',synthetic({output:'Offered groups: X25519MLKEM768:X25519\n'}),Hout({offeredGroups:['X25519MLKEM768','X25519'],negotiatedGroup:null,verifiedHybridKeyExchange:false}));
H('26-11',synthetic(),Hout({negotiatedGroup:'X25519MLKEM768',protocol:'TLS1.3',outcome:'validated',observed:false,verifiedHybridKeyExchange:false}));
H('26-12',synthetic({output:synthetic().output.replace('X25519MLKEM768','X25519')}),Hout({negotiatedGroup:'X25519',verifiedHybridKeyExchange:false}));
H('26-13',synthetic({output:synthetic().output.replace('X25519MLKEM768','opaque-group')}),Hout({negotiatedGroup:'unknown'}));
H('26-14',synthetic({output:synthetic().output.replace('Verification: OK','Verification error: certificate verify failed')}),Hout({certificateValidation:'failed',reason:'chain-validation-failed',verifiedHybridKeyExchange:false}));
H('26-15',synthetic({output:synthetic().output.replace('Verification: OK','Verification error: hostname mismatch')}),Hout({hostnameValidation:'failed',reason:'hostname-mismatch',verifiedHybridKeyExchange:false}));
H('26-16',synthetic({exitCode:null,errorCode:'TIMEOUT'}),Hout({outcome:'timeout',verifiedHybridKeyExchange:false}));
H('26-17',synthetic({ageSeconds:61}),Hout({stale:true,validationUsable:false,verifiedHybridKeyExchange:false}));
H('26-18',synthetic({output:'',ageSeconds:null}),Hout({negotiatedGroup:null,stale:null,validationUsable:false}));
M('26-19',[hop('browser','ingress','TLS')],qhop({from:'browser',to:'ingress',transport:'TLS',observed:false}));
M('26-20',[hop('ingress','origin','TLS')],qhop({from:'ingress',to:'origin',transport:'TLS'}));
M('26-21',[hop('application','database','TLS')],qhop({from:'application',to:'database',transport:'TLS'}));
M('26-22',[hop('application','mesh','TLS')],qhop({from:'application',to:'mesh',transport:'TLS'}));
M('26-23',[hop('cdn','origin','TLS')],qhop({from:'cdn',to:'origin',transport:'TLS'}));
M('26-24',[hop('ingress','origin','HTTP')],{...qhop({transport:'HTTP'}),noTls:true,fact:{family:'HTTP (no TLS)',protocolDetail:{kind:'hop-declaration',transport:'HTTP'}}});
M('26-25',[hop('application','third-party','TLS')],qhop({to:'third-party',transport:'TLS'}));
M('26-26',[hop('application','origin','redirect')],{...qhop({transport:'redirect',state:'partial'}),noTls:true,fact:{family:'unknown',protocolDetail:{transport:'redirect'}}});
M('26-27',[hop('application','unknown','unknown')],{...qhop({to:'unknown',state:'partial'}),noTls:true,fact:{family:'unknown',protocolDetail:{to:'unknown'}}});
const SSL='import ssl\n';const REQ='import requests\n';const HTTPX='import httpx\n';
const TLS="import * as tls from 'node:tls';\n";const HTTPS="import https from 'node:https';\n";
P('27-01',SSL+"ctx=ssl.create_default_context()\nctx.wrap_socket(sock,server_hostname='PRIVATE_CERT_CANARY')",setting('python.ssl.wrap-socket','hostname-check','enabled'));
P('27-02',REQ+"s=requests.Session()\ns.verify=False\ns.get(url)",setting('python.requests.request','trust-chain','disabled'));
P('27-03',SSL+"import urllib.request as u\nctx=ssl.create_default_context()\nu.urlopen(url,context=ctx)",setting('python.urllib.urlopen','context','supplied'));
P('27-04',HTTPX+"client=httpx.Client(verify=False)\nclient.get(url)",setting('python.httpx.request','trust-chain','disabled'));
P('27-05',"import aiohttp\nclient=aiohttp.ClientSession(connector=aiohttp.TCPConnector(ssl=False))",{none:true,status:'partial'},{partial:'aiohttp connector not in pinned TLS analyzer consumer set; no provider policy inferred.'});
P('27-06',HTTPX+"client=httpx.AsyncClient(verify=True)\nasync def f():\n await client.get(url)",setting('python.httpx.request','trust-chain','enabled'),{partial:'Client construction recognized but dormant async client request/override body not measured. Original expectation of request site remains unmet.'});
P('27-07',SSL+"def make():\n return ssl.create_default_context()\nctx=make()\nctx.wrap_socket(sock,server_hostname=host)",setting('python.ssl.wrap-socket','trust-chain','enabled'));
P('27-08',REQ+"s=requests.Session()\ns.verify=True\ns.get(url,verify=False)",setting('python.requests.request','trust-chain','disabled'));
P('27-09',REQ+"s=requests.Session()\ns.get(url)",setting('python.requests.request','trust-chain','default'));
N('27-10',TLS+"tls.connect({rejectUnauthorized:false})",setting('node.tls.connect','trust-chain','disabled'));
N('27-11',TLS+"tls.createSecureContext({minVersion:'TLSv1.3'})",setting('node.tls.context','min-version','tls1.3'));
N('27-12',HTTPS+"const agent=new https.Agent({rejectUnauthorized:false}); https.request({agent})",setting('node.https.request','agent','supplied'));
N('27-13',"fetch(url,{dispatcher:opaque})",{none:true,status:'partial'},{partial:'Undici/fetch dispatcher ownership unavailable; no trust claim from fetch.'});
N('27-14',TLS+"tls.createServer({rejectUnauthorized:false})",{none:true,status:'partial'},{partial:'Node client TLS binder intentionally excludes server-side trust options. No client misattribution.'});
N('27-15',TLS+"tls.createSecureContext({ca:['PRIVATE_CERT_CANARY']})",setting('node.tls.context','ca-source','custom'));
N('27-16',TLS+"tls.connect({servername:'PRIVATE_CERT_CANARY'})",setting('node.tls.connect','server-hostname','present'));
N('27-17',TLS+"import proc from 'node:process';if(flag)proc.env.NODE_TLS_REJECT_UNAUTHORIZED='0';tls.connect({});",setting('node.tls.environment','environment-policy','explicit-disable'),{partial:'Conditional environment source declaration, no worker process attribution or applied override.'});
N('27-18',HTTPS+"https.get({agent:proxyAgent})",setting('node.https.get','agent','unknown'),{partial:'Opaque proxy delegation cannot establish actual trust owner.'});
J('27-19','import javax.net.ssl.SSLContext; class T1 { void run() throws Exception { SSLContext x=SSLContext.getInstance("TLSv1.3"); }}',{api:'javax.net.ssl.SSLContext.getInstance',family:'TLS',configuration:{protocol:'TLSv1.3'}});
J('27-20','import javax.net.ssl.SSLParameters; class T2 { void run(){ SSLParameters p=new SSLParameters();p.setProtocols(new String[]{"TLSv1.2"});p.setEndpointIdentificationAlgorithm("HTTPS"); }}',{api:'javax.net.ssl.SSLParameters.setEndpointIdentificationAlgorithm',family:'TLS',configuration:{endpointIdentification:'HTTPS'}});
M('27-21',[cert({validation:{...validation,customTrust:'configured'}})],qcert({validation:{customTrust:'configured'}}),{partial:'Declared synthetic bundle only; actual Spring configuration ownership not measured by this lane.'});
C.push({id:'27-22',kind:'unavailable',expected:{unavailable:'native-go-compiler'},partial:'No local supported Go toolchain. No native Go source policy measurement.'});
M('27-23',[hop('ingress','origin','TLS'),policy({role:'server',groups:['X25519']})],qhop({from:'ingress',to:'origin'}),{partial:'Source declaration format only; no reverse proxy config source parser/runtime verification.'});
M('27-24',[hop('application','ingress','TLS')],qhop({to:'ingress',observed:false}),{partial:'Source declaration format only; no container ingress provider parsing or deployed topology claim.'});
M('27-25',[hop('third-party','application','redirect')],{...qhop({transport:'redirect',state:'partial'}),noTls:true,fact:{family:'unknown',protocolDetail:{transport:'redirect'}}});
N('27-26',HTTPS+"https.request({agent:unknownAgent,rejectUnauthorized:true})",setting('node.https.request','trust-chain','unknown'));
N('27-27',"const tls={connect(){}}; tls.connect({rejectUnauthorized:false})",none,{partial:'Local test double is not native TLS; test context classification remains unmeasured.'});
M('28-01',[cert({role:'leaf'})],qcert({role:'leaf'}));
M('28-02',[cert({role:'issuer',publicKeyFamily:'RSA',signatureFamily:'RSA'})],qcert({role:'issuer',publicKeyFamily:'RSA'}));
M('28-03',[cert({chainIndex:1,issuerIndex:2}),cert({role:'root',chainIndex:2,issuerIndex:2,publicKeyFamily:'RSA'})],qcert({chainIndex:1,issuerIndex:2}));
M('28-04',[cert({publicKeyFamily:'ML-DSA'})],qcert({publicKeyFamily:'ML-DSA'}));
M('28-05',[cert({signatureFamily:'ECDSA'})],qcert({signatureFamily:'ECDSA'}));
M('28-06',[cert({usage:['key-agreement','key-encipherment']})],qcert({usage:['key-agreement','key-encipherment']}));
M('28-07',[cert({extendedUsage:['client-auth','server-auth']})],qcert({extendedUsage:['client-auth','server-auth']}));
M('28-08',[cert({validity:'expired'})],qcert({validity:'expired',chainValidation:'not-observed'}),{partial:'Declared validity status only, no raw certificate or trusted current time validation.'});
M('28-09',[cert({reference:'PRIVATE_CERT_CANARY'}),cert({reference:'PRIVATE_CERT_CANARY'})],{distinctCertificates:2});
M('28-10',[cert({validation:{...validation,hostname:'disabled'}})],qcert({validation:{hostname:'disabled'},hostnameValidation:'not-observed'}));
M('28-11',[cert({validation:{...validation,chain:'required'}})],qcert({validation:{chain:'required'},chainValidation:'not-observed'}));
M('28-12',[cert({validation:{...validation,customTrust:'configured'},reference:'PRIVATE_CERT_CANARY'} )],qcert({validation:{customTrust:'configured'},referencePresent:true}));
M('28-13',[cert({validation:{...validation,callback:'custom'}})],qcert({validation:{callback:'custom'},hostnameValidation:'not-observed'}));
M('28-14',[cert({validation:{...validation,pins:'configured'}})],qcert({validation:{pins:'configured'},chainValidation:'not-observed'}));
M('28-15',[cert({validation:{...validation,clientAuth:'required'},extendedUsage:['client-auth']})],qcert({validation:{clientAuth:'required'},extendedUsage:['client-auth']}));
M('28-16',[cert({validation:{...validation,revocation:'configured'}})],qcert({validation:{revocation:'configured'},chainValidation:'not-observed'}));
M('28-17',[cert({validation:{...validation,customTrust:'unknown'}})],{...qcert({validation:{customTrust:'unknown'}}),status:'partial'});
H('28-18',synthetic({ageSeconds:121,maximumAgeSeconds:120}),Hout({stale:true,validationUsable:false}));
M('28-19',[cert({publicKeyFamily:'ML-DSA',signatureFamily:'RSA',chainIndex:1,issuerIndex:2}),cert({role:'issuer',publicKeyFamily:'RSA',signatureFamily:'ECDSA',chainIndex:2,issuerIndex:null})],qcert({publicKeyFamily:'ML-DSA',signatureFamily:'RSA',issuerIndex:2}));
H('28-20',synthetic({output:synthetic().output+'Signature type: RSA\n',certificateEvidence:{source:'same-connection-x509',leafPublicKeyType:'EC',leafIssuerSignatureAlgorithm:'ecdsa-with-SHA256',presentedChainLength:2}}),Hout({certificateKeyFamily:'EC',certificateSignatureFamily:'ECDSA',handshakeSignatureFamily:'unknown',chainLength:2}));
M('28-21',[cert({reference:'PRIVATE_CERT_CANARY_OLD'}),cert({reference:'PRIVATE_CERT_CANARY_NEW'})],{distinctCertificates:2},{partial:'Separate declared sites retained; no observed rotation or supersedes relationship inferred from different private refs.'});
M('28-22',[cert({role:'intermediate',publicKeyFamily:'EC'}),cert({role:'intermediate',publicKeyFamily:'RSA'})],{distinctCertificates:2},{partial:'Separate intermediate metadata; no observed replacement/lineage inference.'});
M('28-23',[cert({role:'request',signatureFamily:'unknown'})],facts({operation:'certificate-request',certificate:{role:'request'}}),{partial:'Declared CSR metadata only; no signed request/provider API or actual issuance.'});
M('28-24',[cert({reference:'PRIVATE_CERT_CANARY_KEY_PATH',hosts:['PRIVATE_CERT_CANARY_HOST']})],qcert({referencePresent:true,hostReferenceCount:1}));
M('28-25',[cert({reference:'same-private-ref'}),cert({reference:'same-private-ref',role:'intermediate'})],{distinctCertificates:2});
M('28-26',[cert({chainIndex:1,issuerIndex:3})],{...qcert({issuerIndex:null}),status:'partial'});
M('28-27',[cert({hosts:['PRIVATE_CERT_CANARY_HOST_A','PRIVATE_CERT_CANARY_HOST_B']})],qcert({hostReferenceCount:2,hostnameValidation:'not-observed'}));
// Independent deception and uncertainty controls, not credited again.
M('PT-E01',[policy({groups:['X25519MLKEM768'],disabledGroups:['X25519MLKEM768']})],qpolicy({state:'conflicting'}));
M('PT-E02',[cert({chainIndex:1,issuerIndex:2}),cert({role:'intermediate',chainIndex:2,issuerIndex:1})],{status:'rejected',none:true});
M('PT-E03',[cert({chainIndex:1}),cert({chainIndex:1})],{status:'rejected',none:true});
add('PT-E04','config','{"version":1,"version":2,"kind":"quantumsafe-protocol-declaration","records":[]}',{status:'rejected',none:true});
M('PT-E05',[cert({reference:'PRIVATE_CERT_CANARY',publicKeyFamily:'PRIVATE_CERT_CANARY'})],{status:'rejected',none:true});
H('PT-E06',synthetic({output:synthetic().output+'Negotiated TLS1.3 group: X25519\n'}),Hout({reason:'contradictory-evidence',negotiatedGroup:null,verifiedHybridKeyExchange:false}));
H('PT-E07',synthetic({certificateEvidence:{source:'bogus',leafPublicKeyType:'RSA',leafIssuerSignatureAlgorithm:'sha256WithRSAEncryption'}}),Hout({certificateKeyFamily:'unknown',certificateSignatureFamily:'unknown'}));
N('PT-E08',TLS+"const opts={minVersion:'TLSv1.3',...opaque}; tls.connect(opts);",setting('node.tls.connect','min-version','unknown'));
P('PT-E09',REQ+"def f(requests): requests.get(url,verify=False)\nf(stub)",none);
N('PT-E10',HTTPS+"const a=new https.Agent({rejectUnauthorized:false}); https.get({rejectUnauthorized:true});",setting('node.https.get','trust-chain','enabled'));
P('PT-E11',HTTPX+"client=httpx.AsyncClient(verify=False)\nasync def f():\n await client.get(url)",setting('python.httpx.client','trust-chain','disabled'));
J('PT-E12','import javax.net.ssl.SSLParameters; class T3 { void run(){ SSLParameters p=new SSLParameters();p.setEndpointIdentificationAlgorithm(opaque); }}',{api:'javax.net.ssl.SSLParameters.setEndpointIdentificationAlgorithm',family:'TLS',configuration:{endpointIdentification:'unknown'}});
M('PT-E13',[policy({groups:[],disabledGroups:[]})],qpolicy({state:'partial'}));
P('PT-E14','# import aiohttp\ntext="aiohttp"\n',{none:true,status:'parsed'});
N('PT-E15',"// import undici; createServer\nconst x='dispatcher';",{none:true,status:'parsed'});
const match=(got,expected)=>typeof expected==='object'&&expected!==null?
 Array.isArray(expected)?Array.isArray(got)&&got.length===expected.length&&expected.every((v,i)=>match(got[i],v)):
 got!==null&&typeof got==='object'&&Object.entries(expected).every(([k,v])=>match(got[k],v)):got===expected;
const sources=C.filter(c=>c.kind==='source').map((c,i)=>{const path='p'+(i+1)+(c.language==='python'?'.py':c.language==='config'?'.qs-protocol.json':'.ts');return {ordinal:i+1,path,language:c.language,source:c.source,sha256:SHA(c.source)};});
const sourceById=new Map(C.filter(c=>c.kind==='source').map((c,i)=>[c.id,sources[i]]));
let r={rows:[]};const legacyRows=new Map();let legacyHandshake;
if(legacy){
 await import(pathToFileURL(legacy+'/scripts/review-desk-register.mjs').href);
 // Exact immutable baseline native parsers and absence of the new manifest
 // adapter; preserve raw classifier roles/settings without raw target data.
 const py=sources.filter(f=>f.language==='python'),node=sources.filter(f=>f.language==='typescript');
 if(py.length){const q=spawnSync(python,['-I','-S','-B',legacy+'/src/lib/python-tls-flow.py','--batch-v1'],{input:JSON.stringify({version:1,project:false,inputs:py.map(({path,source})=>({path,source})),localModules:[]}),encoding:'utf8',timeout:30000,maxBuffer:4*1024*1024});
  if(q.status!==0)throw Error('baseline worker unavailable');const x=JSON.parse(q.stdout);for(const [i,f] of py.entries())legacyRows.set(f.ordinal,{mode:'legacy-python-worker',limited:x.results[i].limited,observations:x.results[i].result.observations});}
 if(node.length){const {analyzeJavaScriptTls:analyze}=await import(pathToFileURL(legacy+'/src/lib/javascript-tls.ts').href);const result=analyze(node.map(({path,source})=>({path,source})));for(const f of node)legacyRows.set(f.ordinal,{mode:'legacy-node-binder',limited:result.limited,observations:result.observations.filter(o=>o.file===f.path).map(({file,callerFile,...o})=>o)});}
 for(const f of sources.filter(f=>f.language==='config'))legacyRows.set(f.ordinal,{mode:'legacy-config',adapterPresent:existsSync(legacy+'/scripts/xxl/protocol_worker.mjs'),facts:[]});
 ({parseHandshake:legacyHandshake}=await import(pathToFileURL(legacy+'/src/lib/tls-inventory.ts').href));
}else r=await analyzeProtocolSources(sources,python);
const rowMap=new Map(r.rows.map(row=>[row.ordinal,row]));
const jc=C.filter(c=>c.kind==='java');let jr=[];
if(java&&jc.length){
 const p=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./protocol_java_batch.py',import.meta.url)),java],{input:JSON.stringify(jc.map(c=>c.source)),encoding:'utf8',timeout:40000,maxBuffer:4*1024*1024});
 if(p.status===0)jr=JSON.parse(p.stdout).files??[];
}
const rows=[];
for(const [i,c] of C.entries()){
 let got,ok;
 if(legacy){
  if(c.kind==='source')got=legacyRows.get(sourceById.get(c.id).ordinal);
  else if(c.kind==='synthetic'){
   const x=c.input,ctx=x.verificationHost?{identityVerification:{host:x.verificationHost,mode:'required'}}:{};
   if(x.certificateEvidence)ctx.certificateEvidence=x.certificateEvidence;
   const raw=legacyHandshake({output:x.output,exitCode:x.exitCode,errorCode:x.errorCode},ctx);
   got={mode:'legacy-brief-parser',outcome:raw.outcome,reason:raw.reason,negotiatedGroup:raw.negotiatedGroup,protocol:raw.protocol,certificateValidation:raw.certificateValidation,hostnameValidation:raw.hostnameValidation,rawLegacyVerifiedFlag:raw.verifiedHybridKeyExchange,advancedSyntheticProjection:false};
  }else if(c.kind==='java')got=jr[jc.indexOf(c)]??{status:'parser-unavailable',observations:[]};
  else got={unavailable:'native-go-compiler'};
  rows.push({id:c.id,kind:c.kind,state:'baseline',expected:JSON.stringify(c.expected),observed:JSON.stringify(got),partial:c.partial??null,fixtureSha256:SHA(c.source??JSON.stringify(c.input??c.expected))});
  continue;
 }
 if(c.kind==='source'){
  got=rowMap.get(sourceById.get(c.id).ordinal);const x=c.expected;
  ok=!!got&&(!x.none||got.facts.length===0)&&(!x.noTls||!got.facts.some(f=>f.family==='TLS'))&&(!x.status||got.status===x.status)&&
   (!x.policy||got.facts.some(f=>match(f.policy,x.policy)))&&(!x.fact||got.facts.some(f=>match(f,x.fact)))&&(!x.detail||got.details.some(d=>match(d,x.detail)))&&
   (!x.distinctCertificates||new Set(got.facts.filter(f=>f.certificate).map(f=>[f.line,f.column].join(':'))).size===x.distinctCertificates)&&
   !JSON.stringify(got).includes('PRIVATE_CERT_CANARY')&&!JSON.stringify(got).includes('same-private-ref')&&!got.facts.some(f=>f.deploymentEvidence||f.verifiedHybridKeyExchange);
 }else if(c.kind==='synthetic'){
  got=await syntheticHandshakeProjection(c.input);ok=match(got,c.expected.synthetic)&&!JSON.stringify(got).includes('PRIVATE_CERT_CANARY')&&got.verifiedHybridKeyExchange===false;
 }else if(c.kind==='java'){
  got=jr[jc.indexOf(c)]??{status:'parser-unavailable',observations:[]};ok=got.observations.some(o=>match(o,c.expected));
 }else{got={unavailable:'native-go-compiler'};ok=true;}
 const compact=c.kind==='source'?{status:got?.status??'missing',reason:got?.reason??null,facts:got?.facts.map(f=>({family:f.family,parameter:f.parameter,evidence:f.evidence,reason:f.reason,policy:f.policy,protocolDetail:f.protocolDetail,operation:f.operation,certificate:f.certificate,line:f.line,column:f.column})),details:got?.details}:c.kind==='java'?{status:got.status,observations:got.observations.map(o=>({api:o.api,family:o.family,configuration:o.configuration}))}:got;
 rows.push({id:c.id,kind:c.kind,state:c.kind==='unavailable'?'skip':ok?'pass':got?.status==='parser-unavailable'?'skip':'fail',expected:JSON.stringify(c.expected),observed:JSON.stringify(compact),partial:c.partial??null,fixtureSha256:SHA(c.source??JSON.stringify(c.input??c.expected))});
}
if(!legacy){
 for(const [id,f] of [
  ['PT-E16',()=>analyzeProtocolSources([{ordinal:1,path:'../outside.py',language:'python',source:'',sha256:SHA('')}],python)],
  ['PT-E17',()=>syntheticHandshakeProjection({...synthetic(),synthetic:false})],
  ['PT-E18',()=>analyzeProtocolSources([{ordinal:1,path:'case.py',language:'python',source:'x=1',sha256:SHA('x=2')}],python)]
 ]){let rejected=false;try{await f();}catch{rejected=true;}
  rows.push({id,kind:'negative-contract',state:rejected?'pass':'fail',expected:'reject malformed/non-synthetic/identity-mismatched input',observed:JSON.stringify({rejected}),partial:null});}
}
let detailValidation=null;
if(!legacy){
 const details=r.rows.flatMap(row=>row.facts).map(f=>f.protocolDetail).filter(Boolean);
 const d=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./test_protocol_detail.py',import.meta.url))],{input:JSON.stringify(details),encoding:'utf8',timeout:30000,maxBuffer:2*1024*1024});
 let py;try{py=JSON.parse(d.stdout);}catch{py={pass:0,fail:1};}
 const require=createRequire(import.meta.url),Ajv=require('ajv'),ajv=new Ajv({allErrors:true});
 const schema=ajv.compile(JSON.parse(readFileSync(new URL('../../schemas/advanced-protocol-detail-v1.schema.json',import.meta.url),'utf8')));
 const policy=details.find(v=>v.kind==='policy-declaration'&&v.state==='declared'&&v.configuredGroups.includes('X25519MLKEM768'));
 const cert=details.find(v=>v.kind==='certificate-declaration');
 const actual=details.length>0&&details.every(v=>schema(v));
 const negatives=[{...policy,disabledGroups:['X25519MLKEM768'],state:'declared'},{...policy,observed:true},{...policy,negotiatedGroup:'X25519MLKEM768'},{...cert,reference:'CANARY'},{...cert,chainValidation:'valid'}];
 const checks=[actual,...negatives.map(v=>!schema(v))];detailValidation={python:py,ajv:{pass:checks.filter(Boolean).length,fail:checks.filter(v=>!v).length}};
}
let model=null;
if(!legacy){
 const modelPath=process.env.XXL_PROTOCOL_MODEL??fileURLToPath(new URL('./inventory_model.py',import.meta.url));
 if(existsSync(modelPath)){
  const q=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./protocol_model_roundtrip.py',import.meta.url)),modelPath],{input:JSON.stringify({facts:r.rows.flatMap(row=>row.facts),coverage:r.rows.map(row=>({ordinal:row.ordinal,language:sources.find(f=>f.ordinal===row.ordinal).language,status:row.status,reason:row.reason}))}),encoding:'utf8',timeout:30000,maxBuffer:2*1024*1024});
  try{model=JSON.parse(q.stdout);}catch{model={pass:0,fail:1};}
 }else model={skip:1,reason:'model unavailable in isolated lane'};
}
const counts=Object.fromEntries(['pass','fail','skip','baseline'].map(state=>[state,rows.filter(r=>r.state===state).length]));
console.log(JSON.stringify({mode,counts,rows,workerRows:r.rows.length,model,detailValidation}));process.exitCode=counts.fail||model?.fail||detailValidation?.python.fail||detailValidation?.ajv.fail?1:counts.skip?2:0;

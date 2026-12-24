// Distinct inert source-only controls for XXL tracks 23–25. No target code executes.
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {analyzeNodePq} from '../src/lib/pq-node.ts';
import {readPqWorkerResult} from '../src/lib/pq-inventory-types.ts';

const cases=[];
const np="import * as c from 'node:crypto';\n";
const pk=(size=768,role='Private',alias='K')=>`from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM${size}${role}Key as ${alias}\n`;
const ps=(size=65,role='Private',alias='K')=>`from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA${size}${role}Key as ${alias}\n`;
const K=n=>'ML-KEM-'+n,S=n=>'ML-DSA-'+n;
const g=a=>'key-generation:'+a,i=a=>'key-import:'+a,e=a=>'key-export:'+a;
const op=(x,a)=>x+':'+a;
const ng=a=>np+`c.generateKeyPairSync('${a.toLowerCase()}')`;
function add(id,language,source,resolved,opts={}){
  const ext=language==='python'?'py':language==='typescript'?'ts':'js';
  const files=(typeof source==='string'?[{path:'entry.'+ext,source}]:source).map((x,i)=>({...x,input:i+1}));
  cases.push({id,language,files,resolved:[...resolved].sort(),...opts});
}
const n=(id,src,r,o)=>add(id,'typescript',src,r,o);
const p=(id,src,r,o)=>add(id,'python',src,r,o);
const u=(state='operation-unknown',reason='unknown-algorithm')=>({fact:{state,reason},status:'any'});
const partial=(reason,fact={})=>({status:'partial',reason,fact});
n('23-01',ng(K(512)),[g(K(512))],{fact:{provider:'node-crypto',parameter:K(512),state:'resolved',line:2,column:1}});
p('23-02',pk(768)+'K.generate()',[g(K(768))],{fact:{provider:'python-cryptography',provenance:'documented',state:'resolved',line:2,column:1}});
p('23-03',pk(1024)+'alias=K\nalias.generate()',[g(K(1024))],{fact:{state:'resolved',line:3,column:1}});
n('23-04',np+"const selection={algorithm:'ml-kem-768'} as const; c.generateKeyPairSync(selection.algorithm);",[g(K(768))]);
n('23-05',np+"enum Selection { K='ml-kem-1024' }\nc.generateKeyPairSync(Selection.K)",[g(K(1024))]);
n('23-06',np+"const cfg={...opaque,algorithm:'ml-kem-512'}; const a=cfg.algorithm;c.generateKeyPairSync(a)",[g(K(512))]);
n('23-07',np+"c.generateKeyPairSync(runtime)",[],u());
n('23-08',np+"c.generateKeyPairSync('ml-kem-256')",[],u());
n('23-09',np+"c.generateKeyPairSync('kyber768')",[],u());
p('23-10',pk()+'factory=K.generate\nk=factory()',[g(K(768))],{fact:{operation:'key-generation',line:3,column:3}});
p('23-11',pk(1024,'Public')+'K.from_public_bytes(data)',[i(K(1024))],{fact:{operation:'key-import',state:'resolved'}});
p('23-12',pk(1024)+'k=K.from_seed_bytes(data)\nk.decapsulate(ct)',[i(K(1024)),op('decapsulation',K(1024))]);
p('23-13',pk(768,'Public')+'pub=K.from_public_bytes(data)\npub.encapsulate()',[i(K(768)),op('encapsulation',K(768))]);
n('23-14',np+"const {privateKey}=c.generateKeyPairSync('ml-kem-512'); c.decapsulate(privateKey,opaque)",[g(K(512)),op('decapsulation',K(512))]);
n('23-15',"import {generateKeyPairSync as make} from 'crypto';make('ml-kem-768')",[g(K(768))],{fact:{provider:'node-crypto',provenance:'documented',operation:'key-generation'}});
p('23-16',pk()+'K.generate().public_key().public_bytes_raw()',[g(K(768)),e(K(768))],{partial:'Serialization role only; no serialized key format/metadata inferred.'});
n('23-17',"const hybrid=['X25519','ML-KEM-768']; declare const protocol: unknown; void hybrid",[],{partial:'No documented hybrid composition API in supplied PQ worker; names are not negotiation evidence.'});
p('23-18',pk(512)+'K.generate()',[],{...partial('unknown-algorithm',{state:'unsupported'}),partial:'Python 512 is not documented by pinned provider declaration; Node 512 support separate.'});
p('23-19',"import cryptography.hazmat.primitives.asymmetric.mlkem as mod\nmod.MLKEM1024PrivateKey.generate()",[g(K(1024))]);
p('23-20', [{path:'entry.py',source:'from factory import make\nmake().public_key().encapsulate()'},{path:'factory.py',source:pk()+'def make():\n return K.generate()'}],[g(K(768)),op('encapsulation',K(768))],{fact:{input:2,line:3,column:9,state:'resolved'}});
p('23-21','if choice:\n '+pk().trim()+'\nelse:\n K=other\nK.generate()',[],partial('ambiguous-binding'));
p('23-22',pk()+'class Stub:\n def generate(self): pass\nK=Stub()\nK.generate()',[],{status:'any'});
n('23-23',np+"function f(c){ c.generateKeyPairSync('ml-kem-512') }; f(fake)",[]);
p('23-24','# Example: ML-KEM-768\nlabel="ML-KEM-1024"',[],{status:'bounded'});
p('23-25',pk()+'if False:\n K.generate()',[],{status:'bounded'});
n('23-26',"import 'node:crypto'; const deps=['pqcrypto','ml-kem-768'];",[],{fact:{state:'import',operation:'reference'}});
n('23-27',np+"const pair=c.generateKeyPairSync('ml-kem-768'); c.encapsulate(unknownEndpoint)",[g(K(768))],u());
n('24-01',ng(S(44)),[g(S(44))],{fact:{state:'resolved',provider:'node-crypto',parameter:S(44)}});
p('24-02',ps(65)+'K.generate()',[g(S(65))]);
p('24-03',ps(87)+'make=K.generate\nmake()',[g(S(87))]);
n('24-04',np+"const cfg={crypto:c}; cfg.crypto.generateKeyPairSync('ml-dsa-44')",[g(S(44))]);
n('24-05',np+"const enum SignAlgorithm { X='ml-dsa-87' }\nc.generateKeyPairSync(SignAlgorithm.X)",[g(S(87))]);
n('24-06',np+"const config={selector:'ml-dsa-65'}; const {selector}=config;c.generateKeyPairSync(selector)",[g(S(65))]);
n('24-07',np+"c.generateKeyPairSync('ml-dsa-56')",[],u());
n('24-08',np+"c.generateKeyPairSync('dilithium3')",[],u());
p('24-09',"import oqs\noqs.Signature('ML-DSA-65')",[],partial('unsupported-provider',{state:'unsupported'}));
n('24-10',np+"const pair=c.generateKeyPairSync('ml-dsa-87',{});",[g(S(87))]);
p('24-11',ps(44)+'K.from_seed_bytes(seed)',[i(S(44))]);
p('24-12',ps(65)+'key=K.generate()\nsigner=key.sign',[g(S(65))],{status:'bounded'});
n('24-13',np+"const key=c.generateKeyPairSync('ml-dsa-65').privateKey;c.sign(null,data,key)",[g(S(65)),op('sign',S(65))]);
p('24-14',ps(87)+'public=K.generate().public_key()\ncheck=public.verify',[g(S(87))],{status:'bounded'});
n('24-15',np+"const pair=c.generateKeyPairSync('ml-dsa-44');c.verify(null,data,pair.publicKey,sig)",[g(S(44)),op('verify',S(44))]);
p('24-16',ps(65)+'K.generate().sign(data,context=opaque)',[g(S(65)),op('sign',S(65))],{partial:'Context-bearing API call identified; raw context and its value intentionally unavailable.'});
p('24-17',ps(87)+'K.generate().sign_mu(mu)',[g(S(87)),op('sign',S(87))],{partial:'Exact offline documented sign_mu role recognized; no distinct prehash proof or value exported.'});
n('24-18',np+"const pair=c.generateKeyPairSync('ml-dsa-44');pair.publicKey.export()",[g(S(44)),e(S(44))]);
p('24-19',ps(65)+'def release_sign(data):\n return K.generate().sign(data)\nrelease_sign(blob)',[g(S(65)),op('sign',S(65))],{partial:'Static fixture wrapper only; release/artifact purpose not inferred from function name.'});
n('24-20',np+"function documentSigner(data){const key=c.generateKeyPairSync('ml-dsa-87').privateKey;return c.sign(null,data,key)} documentSigner(doc)",[g(S(87)),op('sign',S(87))],{partial:'Bound source operation, document purpose not independently verified.'});
p('24-21',ps(44)+'builder.sign(K.generate())',[g(S(44))],{partial:'Opaque CSR signing consumer not recognized; key generation only.'});
n('24-22',np+"const pair=c.generateKeyPairSync('ml-dsa-65'); jwt.sign(payload,pair.privateKey)",[g(S(65))],{partial:'Opaque token consumer not attributed to PQ signing.'});
n('24-23',"const manifest={dependency:'opaque-ml-dsa'}; const policy='ML-DSA-65'",[],{partial:'Package manifest/declared policy is not bound provider usage.'});
p('24-24',ps(87)+'public=K.generate().public_key()\npublic.verify(vector, data)',[g(S(87)),op('verify',S(87))],{partial:'Test-vector verification source, no executed vector or runtime validation.'});
n('24-25',np+"function f(service){service.sign(null,data,key)}f(fake)",[]);
n('24-26',np+"if(false){c.generateKeyPairSync('ml-dsa-44')}",[]);
n('24-27',np+"c.sign(null,data,unknownKey)",[],u());
for(const [i,suffix] of ['128s','128f','192s','192f','256s','256f'].entries()){
 const a='SLH-DSA-SHA2-'+suffix;
 n('25-'+String(i+1).padStart(2,'0'),ng(a),[g(a)],{fact:{line:2,column:1,state:'resolved',parameter:a,provider:'node-crypto'}});
}
n('25-07',np+"c.generateKeyPairSync('slh-dsa-sha2-128')",[],u());
n('25-08',np+"c.generateKeyPairSync('slh-dsa-sha3-128s')",[],u());
n('25-09',np+"c.generateKeyPairSync('sphincs-sha2-128s')",[],u());
for(const [i,suffix] of ['128s','128f','192s','192f','256s','256f'].entries()){
 const a='SLH-DSA-SHAKE-'+suffix;
 n('25-'+String(i+10).padStart(2,'0'),np+`const opts={selected:'${a.toLowerCase()}'};c.generateKeyPairSync(opts.selected)`,[g(a)],{fact:{state:'resolved',parameter:a,family:'SLH-DSA'}});
}
n('25-16',np+"c.generateKeyPairSync('SLH_DSA_SHAKE_128F')",[],u());
n('25-17',np+"const p=flag?'slh-dsa-sha2-128f':'slh-dsa-shake-128f';c.generateKeyPairSync(p)",[],{...u(),status:'any'});
n('25-18',np+"const PLACEHOLDER='slh-dsa-unknown';c.generateKeyPairSync(PLACEHOLDER)",[],u());
n('25-19',np+"const handle=c.generateKeyPairSync('slh-dsa-shake-256s');handle.publicKey.export()",[g('SLH-DSA-SHAKE-256s'),e('SLH-DSA-SHAKE-256s')]);
n('25-20',np+"const key=c.generateKeyPairSync('slh-dsa-sha2-192s').privateKey;c.sign(null,data,key)",[g('SLH-DSA-SHA2-192s')],{...u(),partial:'Node SLH signing declaration unavailable in supplied offline evidence; unknown retained.'});
n('25-21',np+"const key=c.generateKeyPairSync('slh-dsa-shake-192f').publicKey;c.verify(null,data,key,sig)",[g('SLH-DSA-SHAKE-192f')],{...u(),partial:'Node SLH verification declaration not verified; explicit unknown.'});
p('25-22',"from cryptography.hazmat.primitives.asymmetric import slhdsa\nslhdsa.sign_prehash(data)",[],{partial:'No verified Python SLH prehash provider/API declaration.'});
n('25-23',ng('SLH-DSA-SHAKE-256f'),[g('SLH-DSA-SHAKE-256f')],{fact:{provider:'node-crypto',provenance:'documented',parameter:'SLH-DSA-SHAKE-256f'},partial:'Closed family/parameter/provider evidence; runtime registry metadata/version not independently verified.'});
p('25-24',"import pyspx\npyspx.sha2.sign(message,key)",[],partial('unsupported-provider',{state:'unsupported'}));
n('25-25',np+"c.generateKeyPairSync('sphincs+-shake-192s')",[],u());
p('25-26',"import qs_pq_experimental as p\np.signature('SLH-DSA-SHA2-128s').sign(data)",[op('sign','SLH-DSA-SHA2-128s')],{fact:{provider:'experimental',provenance:'experimental',reason:'experimental-provider',state:'resolved'}});
p('25-27',"import qs_pq_experimental as p\n# advertised SLH-DSA-SHAKE-256s\np.signature('SLH-DSA-SHA2-128f')",[],{fact:{state:'configured',operation:'configuration',parameter:'SLH-DSA-SHA2-128f',provenance:'experimental'},partial:'Experimental configuration only; advertised group comment is not a provider or negotiation observation.'});
// Independent adversarial controls for new generalized authority and argument evaluation.
n('PQC-E01',np+"enum A { X='ml-kem-512' }; A.X=unknown; c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E02',np+"enum A {X='ml-dsa-65'}; opaque(A); c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E03',np+"enum A{X='ml-dsa-65'}; enum A{Y='ml-dsa-87'}; c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E04',np+"export enum A{X='ml-kem-512'};c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E05',np+"enum A{X='ml-kem-512'}; eval(opaque);c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E06',np+"enum A{X='ml-dsa-65'};c.generateKeyPairSync(A[dynamic])",[],u());
n('PQC-E07',np+"enum A{['__proto__']='ml-dsa-65'};c.generateKeyPairSync(A['__proto__'])",[],{status:'partial'});
n('PQC-E08',np+"const pair=c.generateKeyPairSync('ml-kem-512'); eval(code); c.encapsulate(pair.publicKey)",[g(K(512))],{status:'partial'});
n('PQC-E09',np+"const pair=c.generateKeyPairSync('ml-kem-768');pair.publicKey.export(opaque(pair));c.encapsulate(pair.publicKey)",[g(K(768)),e(K(768))],{status:'partial'});
n('PQC-E10',np+"const pair=c.generateKeyPairSync('ml-kem-768');pair.publicKey.export(c.generateKeyPairSync('ml-dsa-65'))",[g(K(768)),e(K(768)),g(S(65))]);
n('PQC-E11',np+"enum A{X='ml-kem-768'};const value=A.X; c.generateKeyPairSync(value)",[g(K(768))]);
n('PQC-E12',np+"enum A{X='ml-kem-768'}; (eval)(code);c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E13',np+"const pair=c.generateKeyPairSync('ml-dsa-44');(eval)(code);c.sign(null,data,pair.privateKey)",[g(S(44))],{status:'partial'});
n('PQC-E14',np+"enum A {X='ml-kem-512'};const f=()=>A.X; c.generateKeyPairSync(f())",[g(K(512))]);

n('PQC-E15',np+"enum A{X='ml-kem-768'}; A.X++;c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E16',np+"enum A{X='ml-kem-768'}; delete A.X;c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E17',np+"enum A{X='ml-kem-768'}; ({v:A.X}=unknown);c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E18',np+"const pair=c.generateKeyPairSync('ml-kem-768');other.export(pair);c.encapsulate(pair.publicKey)",[g(K(768))],{status:'partial'});
n('PQC-E19',np+"enum A{X='ml-kem-768'};export {A};c.generateKeyPairSync(A.X)",[],{status:'partial'});
n('PQC-E21',np+"const p=flag?'ml-dsa-44':'ml-dsa-44';c.generateKeyPairSync(p)",[g(S(44))]);
n('PQC-E22',np+"const p=true?'ml-dsa-65':opaque(c);c.generateKeyPairSync(p)",[g(S(65))]);
n('PQC-E23',np+"const pair=c.generateKeyPairSync('ml-dsa-65');pair.publicKey.export(...opaque);c.verify(null,data,pair.publicKey,sig)",[g(S(65))],{status:'partial',fact:{state:'ambiguous',operation:'key-export'}});

p('PQC-P01',pk(768)+'from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey as L\na,b=(K,L)\na.generate()\nb.generate()',[g(K(768)),g(K(1024))]);
p('PQC-P02',ps(44)+'from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey as L\nK,L=(L,K)\nK.generate()\nL.generate()',[g(S(44)),g(S(87))],{fact:{operation:'key-generation',parameter:S(87),line:4,column:1}});
p('PQC-P03',pk()+'a,b=(K,opaque(K))\na.generate()',[],{status:'partial'});
p('PQC-P04',pk()+'a,b=K\na.generate()',[]);
p('PQC-P05',pk()+'a,*b=(K,other)\na.generate()',[]);
p('PQC-P06',pk()+'a,b=(K,other)\na=b\na.generate()',[]);
p('PQC-P07',pk()+'a,b=(K,)\na.generate()',[]);
p('PQC-P08',pk()+'x,y=(K,None)\nx.generate()',[g(K(768))]);

n('PQC-E24',np+"c.generateKeyPairSync('SECRET_CANARY_ALGORITHM');",[],u());
p('PQC-P09',pk()+'K.from_seed_bytes("SECRET_CANARY_SEED").private_bytes_raw()',[i(K(768)),e(K(768))]);

const python=process.argv[2]; if(!python)throw Error('explicit trusted Python required');
const pyCases=cases.filter(c=>c.language==='python');
const q=spawnSync(python,['-I','-S','-B',fileURLToPath(new URL('./xxl-pq-python-batch.py',import.meta.url))],{input:JSON.stringify(pyCases.map(c=>({files:c.files}))),encoding:'utf8',timeout:60000,maxBuffer:4*1024*1024});
if(q.status!==0)throw Error('Python batch failed');
const py=JSON.parse(q.stdout);if(py.length!==pyCases.length)throw Error('wrong Python result count');
let cursor=0;const rows=[];
for(const c of cases){
 const r=c.language==='python'?py[cursor++]:analyzeNodePq(c.files);
 const got=r.facts.filter(f=>f.state==='resolved').map(f=>f.operation+':'+f.parameter).sort();
 const matches=c.fact?r.facts.some(f=>Object.entries(c.fact).every(([k,v])=>f[k]===v)):true;
 const status=c.status??'any';
 const ok=!!readPqWorkerResult(r)&&JSON.stringify(got)===JSON.stringify(c.resolved)&&matches&&(!c.reason||r.reasons.includes(c.reason))&&(status==='any'||r.status===status)&&!JSON.stringify(r).includes('SECRET_CANARY');
 const expected=JSON.stringify({resolved:c.resolved,status,fact:c.fact??null,reason:c.reason??null});
 const observed=JSON.stringify({resolved:got,status:r.status,factMatches:matches,reasons:r.reasons,nonresolved:r.facts.filter(f=>f.state!=='resolved').map(f=>[f.state,f.reason,f.operation,f.parameter])});
 rows.push({id:c.id,state:ok?'pass':r.status==='unavailable'?'skip':'fail',expected,observed,mode:'native',language:c.language,partial:c.partial??null,fixtureSha256:createHash('sha256').update(JSON.stringify(c.files)).digest('hex')});
}
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(x=>x.state===s).length]));
console.log(JSON.stringify({version:1,mode:'real trusted CPython AST and supplied TypeScript AST; synthetic inert source fixtures',counts,rows}));process.exitCode=counts.fail?1:counts.skip?2:0;

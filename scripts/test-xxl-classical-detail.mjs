import {fileURLToPath,pathToFileURL} from 'node:url';import {join,resolve} from 'node:path';import {readFileSync} from 'node:fs';import {createRequire} from 'node:module';import {spawnSync} from 'node:child_process';
const root=resolve(process.env.XXL_CLASSICAL_ROOT??fileURLToPath(new URL('../',import.meta.url))),python=process.argv[2]??'python3';
let ok,validate;try{({detailFamilyOk:ok}=await import(pathToFileURL(join(root,'src/lib/advanced-classical.ts')).href));const req=createRequire(pathToFileURL(join(root,'package.json')));validate=new (req('ajv'))().compile(JSON.parse(readFileSync(join(root,'schemas/advanced-classical-detail-v1.schema.json'),'utf8')));}catch(e){if(e.code!=='ERR_MODULE_NOT_FOUND'&&e.code!=='ENOENT')throw e;}
const d={kind:'digest',family:'SHA-256',role:'digest',purpose:'digest-consumer-unknown',keyEvidence:'not-applicable'};
const k={kind:'kdf',family:'PBKDF2 API',purpose:'password-based-derivation',passwordStorage:'unknown',parameters:{iterations:200,outputBytes:32,saltLiteral:false,digest:'sha256'},unknownParameters:[]};
const jwt={kind:'jwt',role:'token-decoding',algorithmSelection:'explicit',algorithms:['RS256']};
const jose={kind:'jose',role:'jws-signing',algorithmState:'explicit',algorithms:['RS256'],contentEncryptionState:'omitted',contentEncryptionAlgorithms:[],keyIdState:'omitted'};
const cases=[
 ['XXL-DETAIL-FAMILY-01','SHA-256','digest',d,true],['XXL-DETAIL-FAMILY-02','PBKDF2 API','key-derivation',k,true],
 ['XXL-DETAIL-FAMILY-03','PyJWT API','token-decoding',jwt,true],['XXL-DETAIL-FAMILY-04','JWT','signing',jose,true],
 ['XXL-DETAIL-FAMILY-05','SHA-256','digest',jwt,false],['XXL-DETAIL-FAMILY-06','SHA-256','digest',k,false],
 ['XXL-DETAIL-FAMILY-07','HMAC-SHA256','digest',d,false],['XXL-DETAIL-FAMILY-08','JWT','verification',jose,false],
 ['XXL-DETAIL-FAMILY-09','PBKDF2 API','key-derivation',{...k,parameters:{...k.parameters,N:2048}},false],
 ['XXL-DETAIL-FAMILY-10','PBKDF2 API','key-derivation',{...k,unknownParameters:['digest']},false],
 ['XXL-DETAIL-FAMILY-11','PyJWT API','token-decoding',{...jwt,algorithmSelection:'omitted'},false],
 ['XXL-DETAIL-FAMILY-12','JWT','signing',{...jose,contentEncryptionState:'explicit',contentEncryptionAlgorithms:['A256GCM']},false],
 ['XXL-DETAIL-FAMILY-13','SHA-256','digest',{...d,purpose:'authentication-role'},false],
 ['XXL-DETAIL-FAMILY-14','JWT','signing',{...jose,clockToleranceSeconds:0},false],
 ['XXL-DETAIL-FAMILY-15','SHA-256','digest',null,true],
];
let py=[];if(ok){const r=spawnSync(python,['-I','-B','-c','import json,runpy,sys;m=runpy.run_path(sys.argv[1]); print(json.dumps([m["detail_family_ok"](*v) for v in json.load(sys.stdin)]))',join(root,'scripts/xxl/classical_detail.py')],{input:JSON.stringify(cases.map(c=>c.slice(1,4))),encoding:'utf8',timeout:30000});if(r.status===0)py=JSON.parse(r.stdout);}
const rows=cases.map(([id,f,o,d,expected],i)=>{if(!ok)return {id,state:'skip',expected,actual:'adapter-unavailable'};const v=(d===null||validate(d))&&ok(f,o,d);return {id,state:v===expected&&py[i]===expected?'pass':'fail',expected,actual:{ts:v,python:py[i]}};});
const counts=Object.fromEntries(['pass','fail','skip'].map(s=>[s,rows.filter(r=>r.state===s).length]));console.log(JSON.stringify({version:1,counts,rows}));process.exitCode=counts.fail?1:counts.skip?2:0;

import {resolve} from 'node:path';import {pathToFileURL} from 'node:url';import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]??'.');const {scanRecoveryJavaScript:scan}=await import(pathToFileURL(resolve(root,'src/lib/recovery-javascript.mjs')));
const head="import {subtle as engine, hash} from 'node:crypto';hash('sha384',sentinel);",tail="const get=async()=>engine;const selected=await get();selected.digest('SHA-256',data);",target="selected.digest('SHA-256',data)";
const cases=[
 ['prototype-string-alias',"const O=Object;const name='prototype';const p=O[name];p.then=unknown;",false],
 ['reflect-get-prototype',"const p=Reflect.get(Object,'prototype');p.then=unknown;",false],
 ['reflect-get-escaped',"const get=Reflect.get;const p=get(Object,'prototype');opaque(p);",false],
 ['reflect-setter-alias',"const q=unknown;const write=Reflect.set;write(q,'then',foreign);",false],
 ['define-properties-unknown-proto',"Object.defineProperties(unknown,{then:{value:foreign}});",false],
 ['global-prototype-override',"globalThis.Object=foreign;",false],
 ['prototype-unknown-select',"const O=Object;const p=O[unknown];opaque(p);",false],
 ['async-object-proto-unknown-mutation',"const p=unknown;const key='then';p[key]=foreign;",false],
 ['prototype-data-only',"const metadata={then:unknown,prototype:unknown};",true],
 ['safe-sentinel-then-data',"const description={then:unknown};const copy=description.then;",true],
 ['ordinary-hash-after-hazard',"Object.prototype.then=foreign;hash('sha512',bytes);",false]
];
const rows=[];for(const[id,body,want]of cases){const source=head+body+tail,r=scan(source,'javascript'),start=[...source.slice(0,source.indexOf(target))].length,end=start+target.length;const claims=r.facts.filter(f=>f.start===start&&f.end===end).map(f=>[f.provider,f.family,f.role]);const sent=r.facts.filter(f=>f.provider==='node:crypto'&&f.family==='SHA-384'&&f.role==='digest').length;const ordinary=r.facts.filter(f=>f.provider==='node:crypto'&&f.family==='SHA-512'&&f.role==='digest').length;const pass=sent===1&&(want?JSON.stringify(claims)===JSON.stringify([['webcrypto','SHA-256','digest']]):claims.length===0)&& (id!=='ordinary-hash-after-hazard'||ordinary===1);rows.push({id,state:pass?'pass':'fail',want,claims,sentinel:sent,ordinary,status:r.status,fixtureSha256:createHash('sha256').update(source).digest('hex')})}
console.log(JSON.stringify({rows,pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length}));if(rows.some(x=>x.state==='fail'))process.exitCode=1;

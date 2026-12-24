// Native TS parser; inert synthetic source. Distinct supplemental regression IDs.
import {analyzeNodePq} from '../src/lib/pq-node.ts';
import {readPqWorkerResult} from '../src/lib/pq-inventory-types.ts';
const p="import * as c from 'node:crypto';", k="const pair=c.generateKeyPairSync('ml-kem-768');";
const cases=[
 ['PQR-01-unrelated-fresh',"import * as tls from 'node:tls';tls.connect({rejectUnauthorized:true});",'bounded',[]],
 ['PQR-02-pure-fresh-retains',p+k+"opaque({flag:true,count:2,text:'normal'});c.encapsulate(pair.publicKey);",'bounded',['key-generation:ML-KEM-768','encapsulation:ML-KEM-768']],
 ['PQR-03-nested-pure',p+k+"opaque({settings:{flag:false}});c.decapsulate(pair.privateKey,blob);",'bounded',['key-generation:ML-KEM-768','decapsulation:ML-KEM-768']],
 ['PQR-04-pq-selector',p+k+"other.create({mode:'ML-KEM-768'});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-05-legacy-selector',p+k+"other.create({mode:'kyber768'});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-06-unknown-selector',p+k+"other.create({algorithm:'opaque'});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-07-alias-escape',p+"const opts={selected:'ml-kem-512'};opaque(opts);c.generateKeyPairSync(opts.selected);",'partial',[]],
 ['PQR-08-nested-handle-escape',p+k+"opaque({handle:pair.privateKey});c.decapsulate(pair.privateKey,blob);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-09-opaque-spread',p+k+"opaque({...dynamic,flag:true});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-10-getter',p+k+"opaque({get flag(){return true}});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-11-computed-key',p+k+"opaque({[key]:true});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-12-prototype',p+k+"opaque({__proto__:null});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-13-exporter-pure',p+k+"other.export({enabled:false});c.encapsulate(pair.publicKey);",'bounded',['key-generation:ML-KEM-768','encapsulation:ML-KEM-768']],
 ['PQR-14-exporter-alias',p+k+"other.export({key:pair.publicKey});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-15-dynamic-value',p+k+"opaque({flag:dynamic});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-16-shorthand',p+k+"opaque({pair});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-17-PQ-token-in-ordinary-key',p+k+"opaque({value:'ML-KEM-768'});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
 ['PQR-18-fresh-no-key-reference',p+k+"opaque({ca:['value']});c.encapsulate(pair.publicKey);",'partial',['key-generation:ML-KEM-768']],
];
const rows=[];
for(const [id,source,status,expected] of cases){
 const r=analyzeNodePq([{path:'entry.ts',input:1,source}]);
 const actual=r.facts.filter(f=>f.state==='resolved').map(f=>f.operation+':'+f.parameter).sort();
 const pass=!!readPqWorkerResult(r)&&r.status===status&&JSON.stringify(actual)===JSON.stringify([...expected].sort());
 rows.push({id,state:pass?'pass':'fail',expected:{status,resolved:[...expected].sort()},observed:{status:r.status,resolved:actual,reasons:r.reasons}});
}
console.log(JSON.stringify({counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length},rows}));process.exitCode=rows.some(r=>r.state==='fail')?1:0;

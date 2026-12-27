// Independent second-wave local-context counterexamples, synthetic and inert.
import {scanConfigurationProof as scan} from '../src/lib/configproof-analyzer.mjs';
import {createHash} from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest('hex');
const cases=[
 ['PC01-level-enum',"const gameLevels=['HS256','RS256']; if(!gameLevels.includes(level)) throw Error('invalid level');",false],
 ['PC02-generic-default',"const a=['RS256']; function f(o,x){if(!o.algorithms)o.algorithms=a; if(o.algorithms.includes(x.alg))throw Error('blocked')}",false],
 ['PC03-unrelated-header',"const allowed=['HS256']; const header={alg:'level'}; if(!allowed.includes(header.alg))throw Error('bad')",false],
 ['PC04-opaque-key-type-map',"const map={rsa:['RS256']}; function f(x,q){const a=map[q];if(!a.includes(x))throw Error()}",false],
 ['PC05-qualified-local-key-map',"const map={rsa:['RS256']}; function check(algorithm,key){const a=map[key.asymmetricKeyType]; if(!a.includes(algorithm))throw Error()}",true],
 ['PC06-actual-jws-sink',"const jws=require('jws'); const a=['RS256']; function f(o,x,k){if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",true],
 ['PC07-fake-jws-sink',"const jws=require('fake-jws'); const a=['RS256']; function f(o,x,k){if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",false],
 ['PC08-escaped-collection',"const jws=require('jws'); const a=['RS256']; mutate(a); function f(o,x,k){if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",false],
 ['PC09-shadowed-sink',"const jws=require('jws'); const a=['RS256']; function f(o,x,k,jws){if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",false],
 ['PC10-opaque-prefix-map',"const map={RS256:'prime256v1'}; function f(x,y){ const a=map[x]; if(a!==y.namedCurve)throw Error()}",false],
 ['PC11-key-curve-map',"const map={ES256:'prime256v1'}; function f(alg,k){ const a=map[alg]; if(a!==k.asymmetricKeyDetails.namedCurve)throw Error()}",true],
 ['PC12-proxy-option',"const jws=require('jws'); const a=['RS256']; function f(x,k){const o=new Proxy({},handler); if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",false],
 ['PC13-accessor-option',"const jws=require('jws'); const a=['RS256']; function f(x,k){const o={get algorithms(){return arbitrary},set algorithms(v){}}; if(!o.algorithms)o.algorithms=a; if(o.algorithms.indexOf(x.header.alg)===-1)throw Error(); return jws.verify(x,x.header.alg,k)}",false],
];
const rows=[];
for(const mode of ['isolated','project'])for(const [id,s,expect] of cases){
 let report=scan(s,'javascript',mode==='project'?{mode,modulePath:'a.js',moduleSources:new Map([['a.js',s]])}:{mode});
 let facts=report.facts.filter(x=>x.operationKind.startsWith('policy-')&&x.completeness!=='uncertain');
 rows.push({id,mode,expectExplicit:expect,explicit:facts.length,sourceSha256:hash(s),status:(facts.length>0)===expect?'pass':'fail'});
}
console.log(JSON.stringify({tests:rows,pass:rows.filter(x=>x.status==='pass').length,fail:rows.filter(x=>x.status==='fail').length}));
process.exitCode=rows.some(x=>x.status==='fail')?1:0;

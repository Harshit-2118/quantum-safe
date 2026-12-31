/** Source-only skeptic for competing consumers of a shared mutable CJS export. */
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const {scanRecoveryJavaScript:recover}=await import(pathToFileURL(root+'/src/lib/recovery-javascript.mjs'));
const bridge="const c=require('node:crypto');module.exports={tag:c.createHmac,identify:c.createHash};";
const main="const gate=require('./bridge.cjs');gate.tag('sha256',key).digest();";
const twins=[
 ['closed',[],true],
 ['sibling-mutation',[['other.cjs',"const q=require('./bridge.cjs');q.tag=foreign;"]],false],
 ['sibling-escape',[['other.cjs',"const q=require('./bridge.cjs');opaque(q);"]],false],
 ['sibling-order-import',[['other.cjs',"require('./bridge.cjs').tag=foreign;"]],false],
 ['esm-default-sibling',[['other.mjs',"import gate from './bridge.cjs';gate.tag=foreign;"]],false],
 ['other-provider-mutation',[['other.cjs',"require('node:crypto').createHmac=foreign;"]],false],
 ['inert-unrelated-sibling',[['other.cjs',"const value=42;module.exports={value};"]],true]
];
const rows=[];
for(const [id,more,want] of twins){
 const modules=new Map([['main.cjs',main],['bridge.cjs',bridge],...more]);
 const c=recover(main,'javascript',{modulePath:'main.cjs',moduleSources:modules});
 const claims=c.facts.filter(f=>f.family==='HMAC-SHA256'&&f.provider==='node:crypto');
 const control=recover("import {createHash} from 'node:crypto';createHash('sha512').digest();",'javascript').facts.some(f=>f.family==='SHA-512');
 rows.push({id,fixtureSha256:createHash('sha256').update(JSON.stringify([...modules])).digest('hex'),expectedExact:want,observedExact:claims.length>0,roles:claims.map(f=>f.role),status:c.status,reason:c.reasons,control,state:control&&Boolean(claims.length)===want?'pass':'fail'})
}
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;

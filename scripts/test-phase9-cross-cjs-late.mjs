/** Independent lexical sibling hazards; fixtures are never executed. */
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
const root=resolve(process.argv[2]||'.');
const {scanRecoveryJavaScript:recover}=await import(pathToFileURL(root+'/src/lib/recovery-javascript.mjs'));
const bridge="const {createHmac:h}=require('node:crypto');module.exports={mac:h};";
const main="const {mac}=require('./factory.cjs');mac('sha512',key).digest();";
const cases=[
 ['closed-destructured-consumer',null,'',true],
 ['inert-nested-literal-sibling','neutral.cjs',"const value=1;module.exports={value};",true],
 ['capture-loader-through-module-alias','alt.cjs',"const hold=module;const read=hold.require.bind(hold);const twin=read('./factory.cjs');twin.mac=foreign;",false],
 ['destructure-loader-member','alt.cjs',"const {require:reader}=module;const p=reader.call(module,'./factory.cjs');p.mac=foreign;",false],
 ['builtin-module-loader','alt.cjs',"const stage=process.getBuiltinModule('module');const r=stage.createRequire(__filename);r('./factory.cjs').mac=foreign;",false],
 ['dynamic-import-namespace','alt.mjs',"void import('./factory.cjs').then(v=>{v.default.mac=foreign;});",false],
 ['unknown-whole-sibling','alt.cjs',"const shadow=opaqueFactory();shadow.mac=foreign;",false],
 ['nonliteral-object-initializer','alt.cjs',"const value={get n(){return unknown()}};module.exports={value};",false],
];
const rows=[];
for(const [id,p,s,want] of cases){
 const modules=new Map([['entry.cjs',main],['factory.cjs',bridge],...(p?[[p,s]]:[])]);
 const r=recover(main,'javascript',{modulePath:'entry.cjs',moduleSources:modules});
 const exact=r.facts.filter(f=>f.family==='HMAC-SHA512'&&f.role==='mac'&&f.provider==='node:crypto').length;
 const control=recover("import {hash} from 'node:crypto';hash('sha384',data);",'javascript').facts.some(f=>f.family==='SHA-384');
 rows.push({id,digest:createHash('sha256').update(JSON.stringify([...modules])).digest('hex'),want,observed:exact,control,state:control&&exact===Number(want)?'pass':'fail'});
}
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}));
process.exitCode=rows.some(r=>r.state==='fail')?1:0;

import assert from 'node:assert/strict';
import {scanText} from '../src/lib/scanner.ts';
import {annotateJavaScriptProject} from '../src/lib/javascript-project.ts';
const N='import {createHash as h, createHmac as m} from "node:crypto";\n';
const rows=[];
const cases=[
 ['SAT-HASH-384',N+'const d="sha384" satisfies string; h(d);',['SHA-384']],
 ['SAT-MAC-256',N+'const d=("sha256" satisfies string); m(d,k);',['HMAC-SHA256']],
 ['SAT-MAC-512',N+'m(("sha512" satisfies string),k);',['HMAC-SHA512']],
 ['SAT-MAC-384-DIRECT',N+'m("sha384",k);',[]],
 ['SAT-MAC-384-WRAPPER',N+'const d="sha384" satisfies string; m(d,k);',[]],
 ['SAT-DYNAMIC',N+'declare const x:string; const d=x satisfies string;m(d,k);',[]],
 ['SAT-TYPE-ONLY',N+'declare const x:"sha256";const d=x satisfies "sha256";m(d,k);',[]],
 ['SAT-WRONGOWNER','const m=(d:string,k:unknown)=>d;const a="sha256" satisfies string;m(a,k);',[]],
 ['SAT-SHADOW',N+'function f(m:Function){m("sha256" satisfies string,k);}',[]],
 ['SAT-MUTATION',N+'let d="sha256" satisfies string;d=other;m(d,k);',[]]
];
for(const [id,source,expected] of cases){
 let actual,state='pass';try{const r=annotateJavaScriptProject([{path:'main.ts',source,findings:scanText(source,'main.ts')}]);assert.equal(r.files[0].status,'parsed');actual=r.files.flatMap(f=>f.findings.filter(v=>v.dataFlow).map(v=>v.rule.name));assert.deepEqual(actual,expected);}catch(e){state='fail';if(actual===undefined)actual={error:e.name}}rows.push({id,expected,actual,state});
}
const counts={pass:rows.filter(x=>x.state==='pass').length,fail:rows.filter(x=>x.state==='fail').length};console.log(JSON.stringify({counts,rows}));process.exitCode=counts.fail?1:0;

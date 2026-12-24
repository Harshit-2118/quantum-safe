// Native closed-privacy metadata control; no target source executed.
import {resolve,join} from 'node:path';import {pathToFileURL} from 'node:url';
const [root,python]=process.argv.slice(2);if(!root||!python)throw Error('explicit root/python');
globalThis.__dirname=join(resolve(root),'src/lib');
const imp=n=>import(pathToFileURL(join(root,'src/lib',n)).href);
const {scanText}=await imp('scanner.ts'),{annotateSource}=await imp('source-context.ts'),{annotatePython}=await imp('python-source-context.ts');
const {privateFindingMetadata}=await imp('private-flow.ts'),{discloseBrowserAesScope}=await imp('aes-disclosure.ts');
const {SHA384_API_RULE}=await imp('crypto-rules.ts');
const rows=[];const add=(id,expected,actual,ok)=>rows.push({id,state:ok?'pass':'fail',expected,observed:actual});
const j='const c=require("node:crypto"); c.createHash("sha384");';
const py='import hmac\nhmac.digest(key,data,"sha512")\n';const py256='import hmac\nhmac.digest(key,data,"sha256")\n';const digestPy='import hashlib\nhashlib.sha384(data)\n';
const js=annotateSource(j,'a.js',scanText(j,'a.js')).findings.find(x=>x.rule.name==='SHA-384');
const p=async(s,name)=> (await annotatePython(s,python,scanText(s,name),name)).findings.find(x=>x.dataFlow&&['HMAC-SHA512','HMAC-SHA256','SHA-384'].includes(x.rule.name));
for(const [id,hit,name] of [['PRIVATE-DIGEST-JS',js,'SHA-384'],['PRIVATE-DIGEST-PY',await p(digestPy,'d.py'),'SHA-384'],['PRIVATE-MAC-256',await p(py256,'e.py'),'HMAC-SHA256'],['PRIVATE-MAC-512',await p(py,'f.py'),'HMAC-SHA512']]){
 const actual=hit?privateFindingMetadata(hit):null;
 add(id,'canonical metadata-only inventory label; no raw source or flow trace',actual?{label:actual.rule.name,assessment:actual.assessment,flow:!!actual.dataFlow,excerpt:actual.matchedText}:null,actual?.rule.name===name&&actual?.assessment==='inventory-only'&&actual?.matchedText==='Source excerpt withheld'&&!actual.dataFlow);
}
const b=js&&discloseBrowserAesScope(js,1,1);add('PRIVATE-DIGEST-BROWSER-ADAPTER','closed browser projection retains typed-only canonical label without source trace',b?{label:b.rule.name,flow:!!b.dataFlow,text:b.matchedText}:null,b?.rule.name==='SHA-384'&&!b.dataFlow&&b.matchedText==='SHA-384');
const forged=js&&{...js,assessment:'inventory-only',dataFlow:{...js.dataFlow,resolvedCallee:'user.customDigest'},rule:{...SHA384_API_RULE,explanation:'PRIVATE-CANARY'}};
const m=forged&&privateFindingMetadata(forged);add('PRIVATE-DIGEST-UNKNOWN','unknown caller cannot gain canonical label or export forged rule text',m?{label:m.rule.name,explanationLeaked:JSON.stringify(m).includes('PRIVATE-CANARY')}:null,m?.rule.name!=='SHA-384'&&!JSON.stringify(m).includes('PRIVATE-CANARY'));
const wrong=js&&{...js,dataFlow:{...js.dataFlow,algorithm:'SHA-512'}};const w=wrong&&privateFindingMetadata(wrong);add('PRIVATE-DIGEST-CONTRADICTION','mismatched evidence family cannot retain typed claim',w?.rule.name,w?.rule.name!=='SHA-384');
const hostile=js&&{...js,rule:{...js.rule,explanation:'PRIVATE-RULE'},matchedText:'PRIVATE-SOURCE',dataFlow:{...js.dataFlow,evidence:[{line:1,kind:'literal',path:'PRIVATE-PATH',v:'PRIVATE-SECRET'}]}};
const h=hostile&&privateFindingMetadata(hostile);add('PRIVATE-DIGEST-REDUCTION','fixed public rule and no arbitrary source-derived text',h?{label:h.rule.name,canary:JSON.stringify(h).includes('PRIVATE-')}:null,h?.rule.name==='SHA-384'&&!JSON.stringify(h).includes('PRIVATE-'));
console.log(JSON.stringify({version:1,results:rows,counts:{pass:rows.filter(r=>r.state==='pass').length,fail:rows.filter(r=>r.state==='fail').length}}));if(rows.some(r=>r.state==='fail'))process.exitCode=1;

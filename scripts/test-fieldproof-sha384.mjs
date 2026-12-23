// Typed-only SHA-384 source inventory and legacy identity guards. Inert fixtures.
import {scanText,aggregateResults} from'../src/lib/scanner';import{annotateSource}from'../src/lib/source-context';import{DETECTION_RULES}from'../src/lib/crypto-rules';import{ruleSetVersion,identifyFindings}from'../src/lib/cli-evidence';
import{createHash}from'node:crypto';
const prefix='import * as c from "node:crypto";\n';
const cases=[
 ['FP04-SHA384-NODE',prefix+'c.createHash("sha384");',1],
 ['FP04-SHA384-ONE-SHOT',prefix+'c.hash("sha384",data);',1],
 ['FP04-SHA384-ALIAS',prefix+'const n="sha-384";c.createHash(n);',1],
 ['FP04-SHA384-WEB','const s=globalThis.crypto.subtle;s.digest("SHA-384",data);',1],
 ['FP04-SHA384-WEB-NODE','import {webcrypto} from "node:crypto";webcrypto.subtle.digest({name:"SHA-384"},data);',1],
 ['FP04-SHA384-SHADOW',prefix+'function f(c){c.createHash("sha384")}',0],
 ['FP04-SHA384-UNKNOWN',prefix+'c.createHash(runtime);',0],
 ['FP04-SHA384-HMAC-NODE',prefix+'c.createHmac("sha384",key);',0],
 ['FP04-SHA384-HMAC-WEB','const s=globalThis.crypto.subtle;s.generateKey({name:"HMAC",hash:"SHA-384"},false,["sign"]);',0],
 ['FP04-SHA384-RAW','// SHA-384\nconst text="SHA-384";',0],
 ['FP04-SHA384-FOREIGN','const c={createHash:custom};c.createHash("sha384");',0],
 ['FP04-SHA384-WEB-SHADOW','function f(crypto){crypto.subtle.digest("SHA-384",data)}',0]
];
const records=[];
for(const [id,source,want] of cases){
 let facts=[],raw=0,status;try{const text=scanText(source,'fixture.ts');raw=text.filter(f=>f.rule.name==='SHA-384').length;
 const r=annotateSource(source,'fixture.ts',text);status=r.status;
 facts=r.findings.flatMap((f,i)=>f.rule.name==='SHA-384'&&f.dataFlow?[{callee:f.dataFlow.resolvedCallee,assessment:f.assessment,anchor:r.boundSourceSites?.find(s=>s.ordinal===i+1)??null}]:[]);}catch{status='error'}
 const pass=status==='parsed'&&raw===0&&facts.length===want&&facts.every(f=>f.assessment==='inventory-only'&&f.anchor!==null&&/^(node:crypto\.(createHash|hash)|webcrypto\.subtle\.digest)$/.test(f.callee));
 records.push({id,state:pass?'pass':'fail',mode:'actual-typescript-parser',expectedBound:want,observedBound:facts.length,rawRegex:raw,facts,status});
}
const oldSource=prefix+'c.createHash("sha256");c.createHash("sha1");';
const old=annotateSource(oldSource,'legacy.ts',scanText(oldSource,'legacy.ts'));
const identities=identifyFindings(old.findings,oldSource).map(f=>({id:f.id,evidenceHash:f.evidenceHash}));
const extended=oldSource+'c.createHash("sha384");';
const r=annotateSource(extended,'legacy.ts',scanText(extended,'legacy.ts'));
const oldReadiness=aggregateResults(old.findings,1).readiness,newReadiness=aggregateResults(r.findings,1).readiness;
records.push({id:'FP04-SHA384-SCORE-PARITY',state:JSON.stringify(oldReadiness)===JSON.stringify(newReadiness)?'pass':'fail',mode:'native-score-guard',oldScore:oldReadiness.score,newScore:newReadiness.score});
const lexicalHash=createHash('sha256').update(JSON.stringify(DETECTION_RULES)).digest('hex');
records.push({id:'FP04-SHA384-CATALOG-ABSENT',state:!DETECTION_RULES.some(r=>r.name==='SHA-384')&&lexicalHash===ruleSetVersion?'pass':'fail',mode:'native-catalog-guard',ruleSetVersion,lexicalHash});
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));
console.log(JSON.stringify({version:'fieldproof-sha384-v1',summary,records,legacy:{ruleSetVersion,lexicalHash,identities}},null,2));if(summary.fail)process.exitCode=1;

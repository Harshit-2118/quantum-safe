// Inert source declaration, invocation, optional and dynamic dispatch controls.
import{annotateSource}from'../src/lib/source-context';import{scanText}from'../src/lib/scanner';
const p='import * as c from "node:crypto";\n';
const cases=[
 {id:'FP04-CTX-DECLARED-LITERAL',source:p+'function f(){c.createHash("sha256")}',count:1,caller:false},
 {id:'FP04-CTX-INVOKED-LITERAL',source:p+'function f(){c.createHash("sha256")}\nf();',count:1,caller:true},
 {id:'FP04-CTX-CALLBACK-UNKNOWN',source:p+'function f(a){c.createHash(a)}\nregister(f);',count:0},
 {id:'FP04-CTX-CALLBACK-BOUND',source:p+'function f(a){c.createHash(a)}\nf("sha256");',count:1,caller:true},
 {id:'FP04-CTX-OPTIONAL-BOUND',source:p+'c?.createHash("sha256");',count:1,conditional:true},
 {id:'FP04-CTX-OPTIONAL-SHADOW',source:p+'function f(c){c?.createHash("sha256")}',count:0},
 {id:'FP04-CTX-DYNAMIC-COMPUTED',source:p+'c[unknown]("sha256");',count:0},
];
const records=[];
for(const c of cases){let facts=[],status;try{const r=annotateSource(c.source,'fixture.ts',scanText(c.source,'fixture.ts'));status=r.status;
 facts=r.findings.flatMap((f,i)=>f.dataFlow?[{rule:f.rule.name,callee:f.dataFlow.resolvedCallee,conditional:f.dataFlow.conditional,hasCaller:Boolean(r.boundCallerSites?.find(x=>x.ordinal===i+1)?.callers?.length)}]:[]);}catch{status='error'}
 const pass=status==='parsed'&&facts.length===c.count&&facts.every(f=>(c.caller===undefined||f.hasCaller===c.caller)&&(c.conditional===undefined||f.conditional===c.conditional));
 records.push({id:c.id,state:pass?'pass':'fail',mode:'actual-typescript-parser',expected:{count:c.count,caller:c.caller,conditional:c.conditional},facts,status});}
const summary=Object.fromEntries(['pass','fail','skip'].map(s=>[s,records.filter(r=>r.state===s).length]));console.log(JSON.stringify({summary,records},null,2));if(summary.fail)process.exitCode=1;

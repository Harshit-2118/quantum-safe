// Actual local CLI report is provided on stdin; mutate only synthetic cases.
// The redactor must fail closed before projecting malformed typed labels.
import {readFileSync} from'node:fs';import{redactReport}from'../src/lib/redacted-report';
const report=JSON.parse(readFileSync(0,'utf8')),records=[];
const cases=[
 ['FP04-SHA384-REDACT-INVENTORY',r=>r,false],
 ['FP04-SHA384-REDACT-NEEDS-REVIEW',r=>{r.inventory.find(x=>x.algorithm==='SHA-384').locations[0].assessment='needs-review';return r;},true],
 ['FP04-SHA384-REDACT-EMPTY',r=>{r.inventory.find(x=>x.algorithm==='SHA-384').locations=[];return r;},true],
 ['FP04-SHA384-REDACT-UNKNOWN',r=>{r.inventory.find(x=>x.algorithm==='SHA-384').algorithm='PRIVATE_UNKNOWN_LABEL';return r;},true]
];
for(const[id,mutate,reject]of cases){let failed=false,canaryAbsent=true;
 try{const result=redactReport(mutate(structuredClone(report)));canaryAbsent=!JSON.stringify(result).includes('PRIVATE_SHA384_CANARY')&&!JSON.stringify(result).includes('PRIVATE_UNKNOWN_LABEL');}catch{failed=true;}
 records.push({id,state:failed===reject&&canaryAbsent?'pass':'fail',expectedRejected:reject,actualRejected:failed,canaryAbsent});}
const summary={pass:records.filter(r=>r.state==='pass').length,fail:records.filter(r=>r.state==='fail').length,skip:0};console.log(JSON.stringify({summary,records,mode:'actual-redactor-on-native-synthetic-cli-report'},null,2));if(summary.fail)process.exitCode=1;

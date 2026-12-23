/** Fail-closed projection controls on actual synthetic native local CLI report. */
import {readFileSync} from 'node:fs';
import {redactReport} from '../src/lib/redacted-report.ts';
const report=JSON.parse(readFileSync(0,'utf8'));
const cases=[
 ['P-REDACT-VALID',r=>r,false],
 ['P-REDACT-HMAC-REVIEW',r=>{r.inventory.find(x=>x.algorithm==='HMAC-SHA256').locations[0].assessment='needs-review';return r},true],
 ['P-REDACT-HMAC-EMPTY',r=>{r.inventory.find(x=>x.algorithm==='HMAC-SHA256').locations=[];return r},true],
 ['P-REDACT-HMAC-UNKNOWN',r=>{r.inventory.find(x=>x.algorithm==='HMAC-SHA256').algorithm='PRIVATE_UNKNOWN_LABEL';return r},true],
];
const rows=[];
for(const [id,mutate,reject] of cases){
 let failed=false,canaryAbsent=true;
 try{const result=redactReport(mutate(structuredClone(report)));canaryAbsent=!JSON.stringify(result).includes('PRIVATE_SHA384_CANARY')&&!JSON.stringify(result).includes('PRIVATE_UNKNOWN_LABEL');}catch{failed=true}
 rows.push({id:'FP03-'+id,status:failed===reject&&canaryAbsent?'pass':'fail',expectedRejected:reject,actualRejected:failed,canaryAbsent});
}
console.log(JSON.stringify({rows,pass:rows.filter(r=>r.status==='pass').length,fail:rows.filter(r=>r.status==='fail').length},null,2));process.exitCode=rows.some(r=>r.status==='fail')?1:0;

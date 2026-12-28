// Independent adversarial validation of aggregate-only receipts (not target inputs).
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {assertScaleSummary} from '../src/lib/project-scale-report.mjs';
const paths=process.argv.slice(2);
assert(paths.length>0);
const all=paths.flatMap(p=>fs.readFileSync(p,'utf8').split('\n').filter(Boolean).map(x=>JSON.parse(x)))
 .filter(r=>r.reportKind==='aggregate'&&r.reduced&&r.reduced.kind==='scale-coverage');
const valid=all.find(r=>r.language==='javascript'&&r.files===65&&r.shape==='sparse');
assert(valid,'missing authentic boundary aggregate');
for(const r of all)assertScaleSummary(r.reduced);
const check=(mutate)=>{
 const x=structuredClone(valid.reduced);mutate(x);
 assert.throws(()=>assertScaleSummary(x));
};
const cases={
 'totals-mismatch':x=>x.totals.read++,
 'authority-exceeds-admission':x=>x.languages.javascript.graphAnalyzed=x.languages.javascript.graphAdmitted+1,
 'contradictory-partial-graph-count':x=>x.languages.javascript.graphPartial=x.languages.javascript.graphAdmitted+1,
 'unknown-terminal':x=>x.languages.javascript.verifiedRuntime=1,
 'source-path-field':x=>x.sourcePath='SYNTHETIC_REVIEW_MARKER',
 'arbitrary-reason-field':x=>x.reasons.SYNTHETIC_REVIEW_MARKER=1,
 'privacy-withheld-mismatch':x=>x.totals.withheld=x.totals.withheld+1,
 'impossible-resource-cap':x=>x.resources.workFiles=2001,
 'uncharged-graph-work':x=>x.resources.workFiles=0,
 'bytes-retained-outside-read':x=>x.resources.retainedBytes=x.resources.bytesRead+1,
 'repeated-work-unaccounted':x=>x.resources.workFiles=2*x.resources.retainedFiles+1,
 'findings-budget-impossible':x=>x.reportedFindings=4097,
 'negative-counter':x=>x.totals.parsed=-1,
 'discovery-complete-contradiction':x=>{x.discoveryComplete=false;x.incomplete=false;}
};
for(const mutate of Object.values(cases))check(mutate);
console.log(JSON.stringify({results:{'15-05':{state:'pass',observed:{actualAggregateRowsVerified:all.length,mutationsRejected:Object.keys(cases).length,mutationKinds:Object.keys(cases)}}},runtime:process.version}));

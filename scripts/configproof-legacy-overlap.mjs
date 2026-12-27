// Re-run only the historical nested-call dispute; no target source execution.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {resolve,join} from 'node:path';
import {pathToFileURL} from 'node:url';
const root=resolve(process.argv[2]??'.');
const sha=b=>createHash('sha256').update(b).digest('hex');
const plan=readFileSync(join(root,'scripts/jsproof-challenge-plan.json'));
assert.equal(sha(plan),'71706c41bba1760622ea56e1d6f9467c293a3715d1b27d82d647e325ec819b99');
const cases=JSON.parse(plan).cases.filter(x=>x.id==='JP-046N');
assert.equal(cases.length,1);
const sample=cases[0];
assert.equal(sha(sample.source),sample.sha256);
const {collectAuthorityFacts}=await import(pathToFileURL(join(root,'src/lib/recovery-authority.mjs')).href);
let failed=false;
for(const mode of ['isolated','project']){
 const result=await collectAuthorityFacts([{id:'historical-negative',path:sample.path,source:sample.source,language:sample.language}],{mode});
 const facts=result.precision.files[0].facts;
 const overlaps=facts.filter(f=>f.start<sample.end&&f.end>sample.start);
 const anchorOverlaps=facts.filter(f=>f.anchorStart<sample.end&&f.anchorEnd>sample.start);
 const row={id:'legacy-overlap-'+mode,mode,sourceSha256:sample.sha256,target:[sample.start,sample.end],
  outer:overlaps.map(f=>({span:[f.start,f.end],selector:[f.anchorStart,f.anchorEnd],operation:f.operation})),
  originalWholeIntervalNegative:overlaps.length===0,targetAnchorNegative:anchorOverlaps.length===0,
  authenticatedAuthority:result.authenticatedAuthority};
 const expectedOuter=row.outer.length===1&&JSON.stringify(row.outer[0].span)==='[39,81]'&&JSON.stringify(row.outer[0].selector)==='[39,49]';
 const pass=!row.originalWholeIntervalNegative&&row.targetAnchorNegative&&JSON.stringify(row.target)==='[62,80]'&&expectedOuter&&row.authenticatedAuthority==='not-established';
 console.log(JSON.stringify({...row,expectedContradictoryGeometry:true,state:pass?'pass':'fail'}));
 failed ||= !pass;
}
process.exitCode=Number(failed);

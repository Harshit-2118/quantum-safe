import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';

// Pinned development receipts from 5aa18d5. This is a regression gate only.
// Fail on changed inputs, expected results, partial observations or new gaps.
const hash = data => createHash('sha256').update(JSON.stringify(data)).digest('hex');
const baseline = JSON.parse(readFileSync(new URL('../tests/xxl/phase11-regression.json',import.meta.url)));
assert.deepEqual(Object.keys(baseline),['flow','library']);
for (const name of ['flow','library']) {
  const run = spawnSync(process.execPath,['--import','tsx','scripts/test-phase8-'+name+'-matrix.mjs','.'],
    {encoding:'utf8',timeout:180000,maxBuffer:4194304});
  if (run.error) throw run.error;
  const rows = run.stdout.trim().split(/\r?\n/).map(line=>JSON.parse(line));
  const {fixtures,partials} = baseline[name];
  assert.equal(rows.length,name==='flow'?160:192);
  assert.equal(hash(rows.map(r=>[r.id,r.fixtureDigest??r.sourceSha256,r.expected])),fixtures);
  const remaining = [];
  for(const row of rows){
    if(row.state==='pass') continue;
    assert.equal(row.state,'partial',row.id);
    assert.equal(hash(row),partials[row.id],name+' changed unresolved case '+row.id);
    remaining.push(row.id);
  }
  assert.equal(run.status,name==='flow'&&remaining.length?2:0,run.stderr.slice(-300));
  console.log(JSON.stringify({name,passed:rows.length-remaining.length,remaining,rawExit:run.status}));
}

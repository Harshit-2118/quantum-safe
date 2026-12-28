// Native same-path replacement regression. Disposable data, no user files.
import assert from 'node:assert/strict';
import * as fs from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {writePrivateArtifact as write} from '../../src/lib/private-atomic-writer.mjs';

const dir = await fs.mkdtemp(path.join(tmpdir(), 'qs-concurrency-'));
const dest = path.join(dir, 'report.json');
const values = ['A'.repeat(200000), 'B'.repeat(200000)];
try {
  await fs.writeFile(dest, 'previous', {mode: 0o600});
  for (let i = 0; i < 150; i++) {
    const done = await Promise.allSettled(values.map(value => write(dest, value, {policy:'replace'})));
    assert.deepEqual(done.map(r => r.status), ['fulfilled','fulfilled']);
    const bytes = await fs.readFile(dest, 'utf8');
    assert(values.includes(bytes));
    if (process.platform === 'win32') assert.equal(bytes, values[1]);
    assert.deepEqual(await fs.readdir(dir), ['report.json']);
  }
  // A rejected publish cannot poison the next queued write.
  const broken = {...fs, rename:async () => {throw Object.assign(new Error(), {code:'EPERM'});}};
  const [first, second] = await Promise.allSettled([
    write(dest, 'never', {policy:'replace', fs:broken}),
    write(dest, 'next', {policy:'replace'})
  ]);
  assert.equal(first.status, 'rejected');
  assert.equal(first.reason.stage, 'publish');
  assert.equal(first.reason.code, 'EPERM');
  assert.equal(second.status, 'fulfilled');
  assert.equal(await fs.readFile(dest, 'utf8'), 'next');
  await assert.rejects(write(dest, 'collision'), {code:'EEXIST'});
  assert.deepEqual(await fs.readdir(dir), ['report.json']);
  console.log('150 replacement pairs, failure recovery and create-only collision passed');
} finally {
  await fs.rm(dir, {recursive:true, force:true});
}

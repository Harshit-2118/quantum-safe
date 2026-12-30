// Independent runtime witness for the static HMAC family boundary.
// Only an ephemeral non-extractable local key and inert bytes are used.
import assert from 'node:assert/strict';
import {webcrypto} from 'node:crypto';
import {scanRecoveryJavaScript} from '../src/lib/recovery-javascript.mjs';

const {subtle} = webcrypto;
const data = new Uint8Array([1, 2, 3]);
for (const [digest, other, bytes] of [['SHA-256','SHA-512',32],['SHA-512','SHA-256',64]]) {
  const key = await subtle.generateKey({name:'HMAC',hash:digest},false,['sign','verify']);
  const supplied = {name:'HMAC',hash:other};
  const tag = await subtle.sign(supplied,key,data);
  assert.equal(tag.byteLength,bytes);
  assert.deepEqual(tag,await subtle.sign('HMAC',key,data));
  assert(await subtle.verify(supplied,key,tag,data));
  const prefix = "import {subtle} from 'node:crypto'; ";
  for (const [call,family,role] of [
    ["sign({name:'HMAC',hash:'"+other+"'},key,data)",'HMAC','mac-signing'],
    ["verify({name:'HMAC',hash:'"+other+"'},key,tag,data)",'HMAC','mac-verification'],
    ["generateKey({name:'HMAC',hash:'"+digest+"'},false,['sign'])",'HMAC-'+digest.replace('-','')],
    ["importKey('raw',data,{name:'HMAC',hash:'"+digest+"'},false,['sign'])",'HMAC-'+digest.replace('-','')],
  ]) {
    const result=scanRecoveryJavaScript(prefix+'subtle.'+call+';', 'javascript');
    assert.equal(result.status,'parsed');
    assert.deepEqual(result.facts.map(f=>f.family),[family]);
    const fact=result.facts[0];
    assert.equal(fact.provider,'webcrypto');
    assert.equal(fact.evidenceTier,'source-only');
    if (role) assert.deepEqual([fact.operation,fact.role],['mac',role]);
  }
}
console.log('HMAC key digest boundary passed for both key variants and eight source cases');

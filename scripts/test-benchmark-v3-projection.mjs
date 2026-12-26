import assert from 'node:assert/strict';
import {projectBoundPoint as project, codepointOffset} from './benchmark-v3-scan.mjs';

function observation(callee, family, operation, at, anchor, prefix = '') {
 const provider = callee.split('.')[0];
 const line = 1;
 const raw = {resolvedCallee:callee, rule:family, algorithm:family, line, anchorLine:line,
   column:prefix.length+at+1, anchorColumn:prefix.length+anchor+1};
 return {provider, operation, family, raw, evidenceTier:'bound-static', inclusion:'eligible',
   start:[...prefix].length+at, anchorStart:[...prefix].length+anchor};
}
const prefix = '/*😀*/ ';
const md5 = observation('hashlib.md5','MD5','digest',8,0,prefix);
const fixed = project(md5,prefix+'hashlib.md5(x)');
assert.equal(fixed.start, [...prefix].length);
assert.equal(fixed.anchorStart, fixed.start+8);
assert.equal(fixed.raw.nativeColumn,md5.raw.column);
assert.equal(fixed.raw.nativeAnchorColumn,md5.raw.anchorColumn);
assert.equal(codepointOffset(prefix+'hashlib.md5(x)',1,fixed.raw.column),fixed.start);
assert.equal(md5.start,fixed.anchorStart);
const s = observation('hashlib.scrypt','scrypt API','kdf',0,0);
const py = project(s,'hashlib.scrypt(value)');
assert.equal(py.family,'scrypt');
assert.equal(py.anchorStart,8);
assert.equal(py.raw.algorithm,'scrypt API');
const pb = observation('hashlib.pbkdf2_hmac','PBKDF2 API','kdf',0,0);
assert.equal(project(pb,'hashlib.pbkdf2_hmac(x)').family,'PBKDF2');
for(const callee of ['node:crypto.pbkdf2','node:crypto.pbkdf2Sync']){
 assert.equal(project(observation(callee,'PBKDF2 API','kdf',0,0),'derive()').family,'PBKDF2');
}
for(const change of [{provider:'other'},{operation:'signing'},{evidenceTier:'text'},{inclusion:'excluded'},
 {raw:{...s.raw,algorithm:'unknown'}},{raw:{...s.raw,resolvedCallee:'hashlib.scryptFake'}}]){
 const altered={...s,...change};
 assert.equal(project(altered,'hashlib.scrypt(x)').family,'scrypt API');
}
for(const source of ['hashlib.md5Fake(x)','hashlib.md5','other.md5(x)','hashlib.md5 # decoy']){
 assert.deepEqual(project(md5,prefix+source),md5);
}
for (const suffix of ['sign','verify']) {
 const r=observation('node:crypto.'+suffix,'unknown',suffix,0,0);
 assert.deepEqual(project(r,'crypto.'+suffix+'()'),r);
}
console.log('Canonical projection checks passed with native provenance and unknowns preserved.');

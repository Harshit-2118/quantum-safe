import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { annotatePython, annotatePythonProject } from "../src/lib/python-source-context";

const python = process.env.QS_TEST_PYTHON || "python";
async function scan(source:string) {
  const result = await annotatePython(source, python, [], "providers.py");
  assert.equal(result.status, "parsed");
  return result.findings.flatMap(f => f.dataFlow ? [f.dataFlow] : []);
}

async function main() {
  const instances = await scan(readFileSync("tests/kdf-development/instances.py", "utf8"));
  assert.deepEqual(instances.map(c => [c.algorithm, c.operation]), [
    ["Ed25519","key-generation"], ["Ed25519","signing"], ["Ed25519","verification"],
    ["PyNaCl Box API","encryption"], ["PyNaCl Box API","decryption"], ["PyNaCl Box API","encryption"],
    ["PyNaCl SecretBox API","encryption"], ["PyNaCl SecretBox API","decryption"],
    ["PyJWT API","token-encoding"], ["PyJWT API","token-decoding"], ["PyJWT API","token-decoding"],
    ["bcrypt API","salt-generation"], ["bcrypt API","password-hashing"], ["bcrypt API","password-verification"],
    ["Argon2 API","password-hashing"], ["Argon2 API","password-verification"], ["Argon2 API","rehash-check"],
    ["Argon2 API","password-hashing"],
  ]);
  for (const call of instances.filter(c => c.algorithm === "PyJWT API"))
    assert.equal(call.algorithmStatus, "unresolved-key-type");
  for (const source of [
    "from nacl.public import Box\nBox.encrypt(message)",
    "from nacl.secret import SecretBox\nb=SecretBox(k)\na=b\na.encrypt=custom\nb.encrypt(m)",
    "from argon2 import PasswordHasher\nh=PasswordHasher()\nf=h.verify\nunknown(h)\nf(d,p)",
    "import jwt\njwt=custom\njwt.decode(token)",
    "import bcrypt\nbcrypt.hashpw=other\nbcrypt.hashpw(p,s)",
    "obj.verify(m)\nobj.sign(m)\nobj.hash(p)\nobj.decrypt(m)",
  ]) assert.deepEqual(await scan(source), [], source);
  const fixture = readFileSync("tests/kdf-development/providers.py", "utf8");
  for (const root of ["Crypto", "Cryptodome"]) {
    const calls = await scan(fixture.replaceAll("from Crypto.", "from "+root+"."));
    assert.equal(calls.length, 10);
    const get = (suffix:string) => {
      const call = calls.find(c => c.resolvedCallee.endsWith(suffix));
      assert(call, suffix);
      return call;
    };
    assert.equal(get("RSA.generate").keySizeBits, 2048);
    assert.equal(get("ECC.generate").algorithm, "EC key generation");
    assert.equal(get("AES.new").algorithm, "AES-GCM");
    assert.equal(get("ChaCha20_Poly1305.new").algorithm, "ChaCha20-Poly1305");
    assert.equal(get("SigningKey.generate").algorithm, "Ed25519");
    assert.equal(get("PrivateKey.generate").algorithm, "X25519");
    assert.equal(get("SigningKey").operation, "signature-configuration");
    assert.equal(get("VerifyKey").operation, "verification-configuration");
    assert.deepEqual(get("PBKDF2").kdf?.parameters, {iterations:100000,outputBytes:32});
    assert.deepEqual(get("scrypt").kdf?.parameters, {N:16384,r:8,p:5,outputBytes:32});
  }
  const [rsa] = await scan("from Crypto.PublicKey import RSA as R\nmake=R.generate\nmake(bits=3072)");
  assert.equal(rsa.keySizeBits,3072);
  const [aes] = await scan("import Cryptodome.Cipher.AES as A\nmode=A.MODE_GCM\nA.new(key,mode=mode)");
  assert.equal(aes.algorithm,"AES-GCM");
  const [kdf] = await scan('from Crypto.Protocol.KDF import scrypt as derive\nparams={"N":1024,"r":8,"p":1,"key_len":32}\nderive(pw,b"test",**params)');
  assert.equal(kdf.kdf?.parameters.N,1024);
  assert.equal(kdf.kdf?.parameters.saltBytes,4);
  assert.equal(kdf.kdf?.passwordStorage,"unknown");
  for (const source of [
    "from Crypto.Cipher import AES\nAES.new(key,AES.MODE_CBC)",
    "from Crypto.Cipher import AES\nAES.new(key,mode=runtime)",
    "from Crypto.Cipher import AES\nAES.new(key,11)",
    "from nacl.signing import SigningKey\nSigningKey=custom\nSigningKey.generate()",
    "from Crypto.PublicKey import RSA\nRSA.generate=custom\nRSA.generate(2048)",
    "from other import PrivateKey\nPrivateKey.generate()",
    "from nacl.public import PrivateKey\n# PrivateKey.generate()",
  ]) assert.equal((await scan(source)).length,0,source);
  const low = await scan("import argon2.low_level as ll\nll.hash_secret(p,s,t,m,n,l,v)\nll.verify_secret(d,p,v)");
  assert.deepEqual(low.map(c => c.operation), ["password-hashing","password-verification"]);
  const project = await annotatePythonProject([
    {path:"nacl/signing.py",source:"class SigningKey: pass",findings:[]},
    {path:"jwt.py",source:"def decode(token): pass",findings:[]},
    {path:"app.py",source:"import jwt\njwt.decode(token)\nfrom nacl.signing import SigningKey\nSigningKey.generate()",findings:[]}
  ],python);
  assert.equal(project.summary.status,"parsed");
  assert(!project.files.some(file=>file.findings.some(f=>f.dataFlow)));
  console.log("Python provider checks passed for PyCryptodome, Cryptodome, PyNaCl, PyJWT, bcrypt and Argon2");
}
main().catch(error=>{console.error(error);process.exitCode=1;});

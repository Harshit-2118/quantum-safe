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
  const boxes = (await scan(readFileSync("tests/kdf-development/nacl_settings.py","utf8"))).map(c=>c.nacl!);
  assert.equal(boxes.length,16);
  const reuse = "possible-nonce-reuse";
  assert.deepEqual(boxes.flatMap((b,i)=>b.warnings.includes(reuse)?[i]:[]),[1,6,12]);
  assert.deepEqual(boxes[0],{keySource:"literal",nonceSource:"random",warnings:["hardcoded-key"]});
  assert.deepEqual(boxes[2].warnings,["hardcoded-key"]);
  assert.equal(boxes[3].nonceSource,"provider-managed");
  assert.equal(boxes[4].nonceSource,"embedded");
  assert.deepEqual(boxes[7].warnings,["predictable-nonce-source"]);
  assert.equal(boxes[7].keySource,"random");
  assert.deepEqual(boxes[8].warnings,[]);
  assert.deepEqual(boxes[9].warnings,[]);
  assert.deepEqual(boxes[10].warnings,["predictable-nonce-source"]);
  assert.equal(boxes[11].keySource,"literal");
  assert.deepEqual(boxes[13],{keySource:"public-key",nonceSource:"provider-managed",warnings:[]});
  assert.deepEqual(boxes[14].warnings,["hardcoded-key"]);
  assert.deepEqual(boxes[15],{keySource:"unknown",nonceSource:"unknown",warnings:[]});
  const [seed,sign] = await scan("from nacl.signing import SigningKey\ns=SigningKey(b'private-material'*2)\ns.sign(m)");
  assert.deepEqual(seed.nacl?.warnings,["hardcoded-key"]);
  assert.equal(sign.nacl?.keySource,"literal");
  assert(!JSON.stringify([seed,sign]).includes("private-material"));
  const [zeros,shadow] = await scan("from nacl.secret import SecretBox\nb=SecretBox(key)\nb.encrypt(m,bytes(24))\nbytes=custom\nb.encrypt(m,bytes(24))");
  assert.equal(zeros.nacl?.nonceSource,"literal");
  assert.equal(shadow.nacl?.nonceSource,"unknown");
  const [generated,deterministic] = await scan("import random\nfrom nacl.secret import SecretBox\nfrom nacl.utils import randombytes_deterministic as draw\nb=SecretBox(random.randbytes(32))\nb.encrypt(m)\nb.encrypt(n, draw(24,seed))");
  assert.deepEqual(generated.nacl?.warnings,["review-key-generator"]);
  assert.equal(deterministic.nacl?.nonceSource,"deterministic");
  assert(deterministic.nacl?.warnings.includes("predictable-nonce-source"));
  const passwordCalls = await scan(readFileSync("tests/kdf-development/password_settings.py", "utf8"));
  const settings = passwordCalls.map(c => c.password!);
  assert.equal(settings.length,14);
  assert(settings.every(s => s.passwordStorage === "unknown"));
  const codes = (index:number) => settings[index].warnings.map(w => w.code);
  assert.deepEqual(settings[0].parameters,{rounds:8,saltSource:"generated"});
  assert.deepEqual(settings[1].parameters,settings[0].parameters);
  assert.deepEqual(codes(1),["bcrypt-low-cost"]);
  assert.deepEqual(settings[2].parameters,{saltSource:"encoded-hash"});
  assert.deepEqual(passwordCalls.slice(3,5).map(c=>c.resolvedCallee),["bcrypt.hashpw","bcrypt.gensalt"]);
  assert.equal(settings[3].parameters.rounds,10);
  assert.deepEqual(codes(3),[]);
  assert.equal(settings[5].parameters.rounds,9);
  assert.deepEqual(codes(5),["literal-salt","bcrypt-low-cost"]);
  assert(!JSON.stringify(settings).includes("$2b$"));
  assert.deepEqual(settings[6].parameters,{timeCost:1,memoryKiB:8192,parallelism:1,variant:"Argon2id",
    outputBytes:32,saltBytes:16,saltSource:"provider-managed"});
  assert.deepEqual(codes(6),["argon2id-profile-review"]);
  assert.deepEqual(settings[7].parameters,{saltSource:"encoded-hash"});
  assert.deepEqual(codes(7),[]);
  assert.equal(settings[8].purpose,"rehash-policy");
  assert.equal(settings[8].parameters.saltSource,"rehash-target");
  assert.equal(settings[9].parameters.saltBytes,4);
  assert(codes(9).includes("short-salt"));
  assert(!JSON.stringify(settings).includes("weak"));
  assert.deepEqual(codes(10),[]);
  assert.equal(settings[11].purpose,"raw-derivation");
  assert.deepEqual(codes(11),[]);
  assert.deepEqual(codes(12),["invalid-memory"]);
  assert.deepEqual(settings[13].parameters,{saltSource:"unknown"});
  const uncertain = await scan("import bcrypt\nbcrypt.gensalt()\nbcrypt.hashpw(p, external)\nbcrypt.gensalt(rounds=variable)");
  assert(uncertain.every(c => c.password && c.password.parameters.rounds === undefined && !c.password.warnings.length));
  const [other] = await scan("from argon2.low_level import Type, hash_secret\nhash_secret(p,s,0,512,0,16,Type.I)");
  assert.deepEqual(other.password?.warnings.map(w=>w.code),["invalid-parallelism","invalid-time-cost","review-variant"]);
  const jwt = (await scan(readFileSync("tests/kdf-development/jwt_settings.py", "utf8"))).map(c => c.jwt!);
  assert.equal(jwt.length, 7);
  assert.deepEqual(jwt[0].algorithms, ["HS256"]);
  assert.deepEqual(jwt[1].algorithms, ["ES256"]);
  assert.equal(jwt[1].verifySignature, undefined);
  assert.deepEqual(jwt[2].algorithms, ["RS256","PS256"]);
  assert.equal(jwt[2].verifySignature, "enabled");
  assert.equal(jwt[2].claimChecks?.exp, "enabled");
  assert.equal(jwt[2].strictAudience, "enabled");
  assert.deepEqual(jwt[2].requiredClaims, ["exp","iss"]);
  assert.deepEqual(jwt[2].claimArguments, {audience:"supplied",issuer:"supplied",subject:"omitted"});
  assert.deepEqual(jwt[2].warnings, ["claim-check-disabled-aud"]);
  assert.deepEqual(jwt[3].warnings, ["unsigned-algorithm-selected","signature-verification-disabled"]);
  assert.equal(jwt[3].claimChecks?.exp, "omitted");
  assert.equal(jwt[4].algorithmSelection, "unknown");
  assert.equal(jwt[4].claimChecks?.exp, "unknown");
  assert.deepEqual(jwt[4].warnings, []);
  assert.equal(jwt[5].claimChecks?.iss, "enabled");
  assert.deepEqual(jwt[5].warnings, ["claim-check-disabled-exp"]);
  assert.equal(jwt[6].requiredClaimsStatus, "unknown");
  assert.deepEqual(jwt[6].requiredClaims, ["sub"]);
  assert(!JSON.stringify(jwt).includes("private-"));
  for (const source of [
    "opts={'verify_signature':False}\nopts.update(runtime)\njwt.decode(t,options=opts)",
    "jwt.decode(t,**dynamic)", "jwt.decode(t,options={'verify_signature':flag})",
  ]) {
    const [call] = await scan("import jwt\n"+source);
    assert.equal(call.jwt?.verifySignature,"unknown");
    assert.deepEqual(call.jwt?.warnings,[]);
  }
  const sequence = async (setup:string) => (await scan("import jwt\n"+setup+"\njwt.decode(t, k, algorithms=algs)"))[0].jwt!;
  assert.deepEqual((await sequence("algs=('ES256','RS256')")).algorithms,["ES256","RS256"]);
  for (const setup of ["algs=['HS256']\nalgs.append(other)", "algs=['HS256']\nother=algs",
    "algs=['HS256']\nalgs=runtime", "algs=['HS256']\nunknown(algs)", "if flag:\n    algs=['HS256']"]) {
    assert.equal((await sequence(setup)).algorithmSelection,"unknown",setup);
  }
  const [omitted] = await scan("import jwt\njwt.decode(t,verify=False)");
  assert.equal(omitted.jwt?.verifySignature,"omitted");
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
  // The AES lane now retains known-family configuration without guessing a mode.
  for (const [mode, expected] of [["AES.MODE_CBC", "CBC"], ["runtime", "unknown"], ["11", "unknown"]]) {
    const [configuration, ...other] = await scan("from Crypto.Cipher import AES\nAES.new(key,mode=" + mode + ")");
    assert.equal(other.length, 0);
    assert.equal(configuration.algorithm, "AES API");
    assert.equal(configuration.aes?.role, "configuration");
    assert.equal(configuration.aes?.mode, expected);
  }
  for (const source of [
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

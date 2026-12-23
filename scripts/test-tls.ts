import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import net from "node:net";
import { parseHandshake, parseTarget, probeTLS, runOpenSSL, connectionReferences, type HandshakeContext } from "../src/lib/tls-inventory";

async function main() {
  const context: HandshakeContext = { identityVerification: { host: "localhost", mode: "required" } };
  const success = "CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nPeer Temp Key: X25519MLKEM768, 128 bits\nPeer certificate: CN=localhost\nVerification: OK";
  assert.equal(parseHandshake({ output: success, exitCode: 0, errorCode: null }, context).verifiedHybridKeyExchange, true);
  const legacy = parseHandshake({ output: "CONNECTION ESTABLISHED\nProtocol version: TLSv1.2\nCiphersuite: AES256-GCM-SHA384\nPeer certificate: CN=localhost\nVerification: OK", exitCode: 0, errorCode: null }, context);
  assert.equal(legacy.outcome, "validated");
  assert.equal(legacy.negotiatedGroup, null);
  assert.equal(legacy.verifiedHybridKeyExchange, false);
  for (const failure of ["verify error:num=10:certificate has expired", "verify error:num=62:hostname mismatch", "certificate verify failed"]) {
    const result = parseHandshake({ output: success + "\n" + failure, exitCode: 1, errorCode: null });
    assert.equal(result.outcome, "certificate-failure");
    assert.equal(result.verifiedHybridKeyExchange, false);
  }
  assert.equal(parseHandshake({ output: success, exitCode: null, errorCode: "TIMEOUT" }).verifiedHybridKeyExchange, false);
  assert.equal(parseHandshake({ output: "alert handshake failure", exitCode: 1, errorCode: null }).outcome, "protocol-rejected");
  for (const target of ["http://localhost", "https://user:pass@localhost", "https://localhost/path", "https://localhost/?secret=x"]) assert.throws(() => parseTarget(target));
  assert.equal(parseTarget("https://[::1]:444").host, "::1");
  const refs = connectionReferences("fetch('https://example.com/path?lat=1');", "templates/index.html");
  assert.equal(refs[0].source, "browser");
  assert.equal(refs[0].url, "https://example.com");

  const openssl = process.env.QS_TEST_OPENSSL;
  if (!openssl) { console.log("TLS parser tests passed; set QS_TEST_OPENSSL for controlled handshake tests"); return; }
  const directory = await mkdtemp(path.join(tmpdir(), "qs-tls-"));
  try {
    const cert = path.join(directory, "cert.pem");
    const key = path.join(directory, "key.pem");
    const created = await runOpenSSL(openssl, ["req", "-x509", "-newkey", "rsa:2048", "-noenc", "-keyout", key,
      "-out", cert, "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], 15000);
    assert.equal(created.exitCode, 0, created.output);
    for (const group of ["X25519", "X25519MLKEM768"]) {
      const listener = net.createServer();
      await new Promise<void>(resolve => listener.listen(0, "127.0.0.1", resolve));
      const port = (listener.address() as net.AddressInfo).port;
      await new Promise<void>(resolve => listener.close(() => resolve()));
      const server = spawn(openssl, ["s_server", "-accept", "127.0.0.1:" + port, "-cert", cert, "-key", key,
        "-tls1_3", "-groups", group, "-quiet"], { stdio: "ignore", windowsHide: true });
      try {
        let ready = false;
        for (let attempt = 0; attempt < 30 && !ready; attempt++) {
          ready = await new Promise<boolean>(resolve => {
            const socket = net.connect(port, "127.0.0.1");
            socket.once("connect", () => { socket.destroy(); resolve(true); });
            socket.once("error", () => resolve(false));
          });
          if (!ready) await new Promise(resolve => setTimeout(resolve, 100));
        }
        assert(ready, "Controlled TLS server did not start");
        // localhost is checked against the generated certificate SAN.
        const result = await probeTLS("https://localhost:" + port, openssl, cert, 5000);
        assert.equal(result.baseline.outcome, "validated", JSON.stringify(result));
        assert.equal(result.hybrid.verifiedHybridKeyExchange, group === "X25519MLKEM768", JSON.stringify(result));
        if (group === "X25519") assert.equal(result.hybrid.outcome, "protocol-rejected");
        const wrongHost = await probeTLS("https://127.0.0.1:" + port, openssl, cert, 5000);
        assert.equal(wrongHost.baseline.outcome, "certificate-failure");
        const untrusted = await probeTLS("https://localhost:" + port, openssl, undefined, 5000);
        assert.equal(untrusted.baseline.outcome, "certificate-failure");
        const future = Math.floor(Date.now() / 1000) + 3 * 86400;
        const expired = parseHandshake(await runOpenSSL(openssl, ["s_client", "-connect", "localhost:" + port,
          "-servername", "localhost", "-brief", "-verify_return_error", "-verify_hostname", "localhost",
          "-CAfile", cert, "-attime", String(future)], 5000));
        assert.equal(expired.outcome, "certificate-failure");
        assert.match(expired.rawEvidence, /expired/i);
      } finally {
        server.kill();
        await new Promise<void>(resolve => server.once("close", () => resolve()));
      }
    }
    console.log("TLS parser and controlled classical, hybrid, hostname, and trust tests passed");
  } finally { await rm(directory, { recursive: true, force: true }); }
}
void main().catch(error => { console.error(error); process.exitCode = 1; });

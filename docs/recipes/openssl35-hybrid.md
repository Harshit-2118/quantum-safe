# OpenSSL 3.5 hybrid TLS staging recipe

Recipe openssl35-hybrid-tls version 1.0.0
Configuration owner — TLS termination operator
Supported server — OpenSSL 3.5.x s_server
Supported protocol — TLS 1.3

## Purpose and scope

This recipe migrates an ephemeral local TLS server from classical X25519 and
P-256 key agreement to a configuration that offers X25519MLKEM768 first and
retains classical compatibility. The runner collects authenticated before and
after observations, checks HTTPS behavior, restores the original configuration,
and verifies rollback.

The staging server binds only to 127.0.0.1. It uses a temporary, one-day RSA
certificate with localhost in its subject alternative name. Clients trust that
certificate explicitly and validate the hostname. RSA certificate authentication
remains classical. The report describes key agreement on the tested connection.

This is a reference staging harness for the OpenSSL server CLI. It establishes a
reproducible migration on a controlled termination process. A production web
server, browser fleet, reverse proxy, or hosting edge needs its own supported
recipe and tests. Hex Quirky remains a discovery pilot. Its latest public probe
already negotiated hybrid key agreement, and Render controls its public TLS edge.

## Prerequisites and compatibility policy

Use Node.js 20.9 or newer, the repository dependencies, and an OpenSSL 3.5.x
executable that lists X25519MLKEM768 among its TLS 1.3 groups. The runner validates
the version and group availability before starting staging.

The operator needs permission to launch local processes and bind loopback ports.
Use a new report path in an existing writable directory. The command creates
temporary certificate material, starts servers, makes local TLS and HTTPS
connections, and removes the server and certificate material afterward.

The compatibility policy permits classical TLS 1.3 X25519 clients. Reports record
those connections as classical. TLS 1.2 clients and public browser deployments
are outside this recipe's tested matrix.

## Reviewable configuration change

The machine-readable recipe lives in recipes/openssl35-hybrid.json.

| State | TLS version | Server group list | Server preference |
|---|---|---|---|
| Before | 1.3 | X25519:P-256 | enabled |
| After | 1.3 | X25519MLKEM768:X25519:P-256 | enabled |
| Rollback | 1.3 | X25519:P-256 | enabled |

The server certificate, trusted CA, hostname, port, TLS version, and HTTP test
remain the same across all stages. Each stage stops the previous staging process
and starts a process using the selected group configuration. This harness involves
a restart and makes no zero-downtime claim.

## Run the migration and verification

From the repository root, run the following with the actual OpenSSL path.

~~~powershell
npm run migrate:staging -- --openssl "C:\path\to\openssl.exe" --output staging-migration.json
~~~

The runner executes these stages in order.

1. Start the classical configuration. Require successful certificate validation,
   rejection of the hybrid-only offer, successful X25519-only negotiation, and a
   certificate-validated HTTPS GET returning 200.
2. Apply the hybrid configuration. Require a validated X25519MLKEM768 handshake,
   a successful compatible default handshake, successful X25519-only negotiation,
   and the same HTTPS smoke result.
3. Restore the original group list. Repeat the before-stage checks to verify the
   rollback configuration. Stop staging and remove temporary certificate material.

The default client and hybrid-only client use the Phase 3 probe implementation.
The classical compatibility client explicitly offers X25519 using OpenSSL. The
HTTP smoke client uses Node.js HTTPS with certificate verification enabled. These
are simulated capability profiles, with exact tool versions recorded in the
report. The classical-only OpenSSL profile does not establish interoperability
with a separately installed historical OpenSSL release.

## Failure and rollback rehearsal

Any failed negotiation, certificate, compatibility, or smoke gate triggers an
attempt to restore and verify the original configuration. The runner also
performs rollback after a successful migration to demonstrate recoverability.

Run an intentional failure exercise with a new report path.

~~~powershell
npm run migrate:staging -- --openssl "C:\path\to\openssl.exe" --exercise-rollback --output staging-rollback-exercise.json
~~~

The exercise injects a failure after applying and checking the hybrid
configuration. It should exit 1, preserve that intentional failure in the report,
and include a successful rollback stage. Verify that rollback passed before
considering the exercise successful. A report with failed migration gates
retains passed=false even when rollback succeeds.

Exit 0 means all normal migration gates passed. Exit 1 means staging gates failed
or the intentional failure was exercised. Exit 2 means invocation or setup failed
before a complete report could be produced. Existing output files are preserved.

## Evidence and acceptance gates

The JSON report includes the full recipe and its hash, tool and client versions,
Node.js version, start and finish timestamps, loopback port, temporary certificate
PEM hash, per-stage group configuration, raw TLS probe output, compatibility
negotiation, HTTP result, gate results, and failures. It excludes the private key.

The migration passes only when all three stages are present and all their gates
pass. A certificate error, missing negotiated hybrid group, unsupported local
client, rejected compatible client, or failed HTTP response prevents success.

The rollback exercise passes operational review when the intentional failure is
recorded, the rollback stage passes, and staging cleanup completes. It does not
produce a successful migration result.

Keep before, after, rollback, and compatibility evidence together. A successful
result establishes the tested key exchange behavior in this environment at this
time. It does not establish post-quantum certificate authentication or encrypted
transport across an untested hosting path.

## Reproduce the validation

~~~powershell
$env:QS_TEST_OPENSSL="C:\path\to\openssl.exe"
npm run test:tls
npm run migrate:staging -- --openssl "$env:QS_TEST_OPENSSL" --output fresh-staging-result.json
npm run migrate:staging -- --openssl "$env:QS_TEST_OPENSSL" --exercise-rollback --output fresh-rollback-result.json
~~~

The TLS suite supplies the wrong-hostname, untrusted-chain, and expiry negative
controls. The staging commands supply the actual before/apply/rollback sequence
and the compatibility and HTTPS smoke gates. Compare configurations and gate
outcomes when repeating runs, allowing certificate hashes, ports, and timestamps
to vary.

A second operator should reproduce this workflow on Linux and Windows before
claiming both platforms verified. Record the actual platform used for each result.

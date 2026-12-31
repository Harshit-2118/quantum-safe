# Installation and supported environments

**Just trying the scanner?** [Run the no-clone smoke test](phase12/FIRST_RUN.md) on seven bundled development files. It requires no evaluation data or npm installation.

The default clone below opens main. For the integrated scanner use the [development installation](ENGINEERING_START.md#branches-and-sources-of-truth). For the [offline assignment](phase12/README.md), use the packaged parser instead of npm.

Use a repository checkout with Node.js 24 and npm. The application minimum is
Node.js 20.9. Python is optional for runtime collection. OpenSSL 3.5.x is required
for the supported staging migration recipe. Other OpenSSL versions may support
a subset of probes, with missing capabilities reported explicitly.

## Install from the public repository

Run
these commands in PowerShell or a Linux shell.

~~~sh
git clone https://github.com/Harshit-2118/quantum-safe.git
cd quantum-safe
npm ci --legacy-peer-deps
npm run scan -- --help
~~~

The lockfile is maintained with npm's legacy peer dependency resolution mode.
Use the same flag with npm ci. Installation contacts the package registry and may
run package installation scripts. A default source scan runs locally without
network requests. The project is used from its checkout and has no published
global npm command.

On Debian, install Python and OpenSSL through the system package manager if needed.
Check the installed OpenSSL version before running the staging recipe. Debian
Trixie is the Linux validation environment. A distribution shipping OpenSSL 3.0
can still run source inventory but does not meet this recipe's version gate.

## First scan

~~~powershell
npm run scan -- "C:\path\to\project" --format json --output inventory.json
~~~

~~~sh
npm run scan -- /path/to/project --format json --output inventory.json
~~~

Output paths are relative to the current working directory. Exit 0 means completed,
1 means a requested severity threshold was met, and 2 means error or incomplete
coverage. Read the coverage section even when the command succeeds.

For migration action records, contract validation and restricted sharing, follow
[Reports and actions](REPORTS_AND_ACTIONS.md). Run `npm run test:acceptance` to
check the committed contracts and CLI privacy/state boundaries. Automated clean
installation checks cover Node 24 on Windows and Debian Trixie; independent
operator reproduction is tracked separately in [MVP acceptance](MVP_ACCEPTANCE.md).

Add --python with an interpreter path and --environment-id for explicit local
runtime collection. Snapshot import uses --python-snapshot. Neither a local
interpreter nor dependency declarations establish deployed runtime versions.

## TLS and staging

~~~sh
npm run scan -- /path/to/project --tls https://example.com --openssl openssl --ca-file /path/to/ca-bundle.pem --format json --output tls.json
npm run migrate:staging -- --openssl openssl --output staging.json
~~~

Use actual authorized endpoint origins and the correct CA bundle. Windows can use
a verified OpenSSL installation such as the one supplied with Git for Windows.
Supply executable paths explicitly when multiple installations are available.
TLS probes do not disable certificate validation to recover from trust failures.

The staging command starts temporary loopback processes and creates temporary
certificate material. It requires a new output filename. See the
[recipe runbook](recipes/openssl35-hybrid.md) for compatibility and rollback.

## Verification and browser application

~~~sh
npm test
npm run test:cli
npm run test:python
npm run lint
npx tsc --noEmit --incremental false
npm run build
~~~

For full TLS controls set QS_TEST_OPENSSL to your OpenSSL executable, using
$env:QS_TEST_OPENSSL in PowerShell or export QS_TEST_OPENSSL in a Linux shell,
then run npm run test:tls.

Start the optional browser UI with npm run dev and open localhost:3000. Production
startup uses npm run build followed by npm start. Optional model configuration is
documented in .env.example. Keep credentials out of Git and use explicit provider
analysis only with code you are authorized to share.

## Troubleshooting and update policy

If npm reports a peer resolution problem, confirm that npm ci includes
--legacy-peer-deps. For registry failures, retry with normal network access and
inspect npm's error. The repository's .npmrc increases network retry limits and
disables automatic audit requests. Run an explicit advisory audit when preparing
a release if needed.

If OpenSSL lacks X25519MLKEM768, select an OpenSSL 3.5.x build for the recipe.
If certificate validation fails, check hostname, chain, system time, and the trust
bundle. Preserve the failure in the report until resolved.

Update by reviewing and pulling repository changes, then repeat npm ci with the
same peer resolution flag. Keep previous reports and review records. Changed
evidence may require renewed review.

# Contributing to QuantumSafe

Start with the [PRD](docs/PRD.md) and [installation guide](docs/INSTALLATION.md).
Use GitHub issues and pull requests for collaboration. Follow SECURITY.md for sensitive reports.

## Changes and evidence

Use a focused branch and pull request. Describe the behavior changed, the affected
inputs, validation commands, and remaining limitations. Preserve existing callers
and report schema compatibility, or document an intentional schema change.

For detector changes, include a real or minimal sanitized example, expected
classification, and a regression that distinguishes a valid finding from a false
migration recommendation. Keep algorithm mentions, active use, and verified
runtime behavior distinct. Attach primary references for cryptographic guidance
with the applicable protocol and version scope. Preserve uncertainty.

For dependency collectors, test unsupported syntax, cycles, exclusions, and the
distinction between declarations and observed versions. For review records, test
stable identity and stale-decision behavior. For TLS or migration changes, include
trust failure controls, compatible clients, rollback, and evidence from the
supported platform. Use controlled endpoints unless an operator authorizes a live
target. Redact source secrets and personal data from fixtures and reports.

## Required checks

Run npm test, npm run test:cli, npm run test:python, npm run lint,
npx tsc --noEmit --incremental false, and npm run build.

Run npm run test:context for changes affecting source classification or review
evidence. Preserve regex findings when parsing fails and include both executable
and inert-context cases in regressions.

For Python syntax changes, set QS_TEST_PYTHON to the interpreter under test, run
npm run test:python-context and npm run test:cli, and cover docstrings, aliases,
Unicode positions, invalid input, and unavailable-interpreter fallback.

Run npm run test:python-flow for Python binding changes. Cover reassignment,
shadowing, branch disagreement, unsupported scopes, and the generated CLI findings.
Run npm run test:python-interprocedural for cross-function changes. Cover argument
binding, return summaries, call-chain provenance, mutation, recursion, and budget
exhaustion with incomplete-report behavior.
Run npm run test:python-modules for local-import changes. Cover relative imports,
packages and re-exports, defining-module globals, provider shadowing, exclusion
boundaries, cycle/ambiguity diagnostics, and stale reviews after dependency changes.
Run npm run test:python-dynamic for dynamic-import changes. Cover importer aliases,
shadowing and mutation, relative packages, __import__ fromlist semantics, unresolved
names, dependency evidence, and the record limit. Preserve source-only processing.
Run npm run test:python-getattr for reflective dispatch changes. Cover positional
arguments and defaults, aliases and shadowing, module export boundaries, known
setattr/delattr mutation, lookup versus invocation, provenance, and record limits.
Run npm run test:python-classes for class/instance changes. Cover method binding
modes, constructor fields, receiver aliases and escape/mutation, lexical globals,
cross-file provenance, unsupported object protocols, and each resource cap.
Run npm run test:python-inheritance for hierarchy changes. Cover C3 diamonds,
overrides, concrete classmethod receivers, lexical and explicit super anchors,
cooperative initializers, ancestor mutation, descriptor shadowing, and MRO/super caps.

Run npm run test:tls with QS_TEST_OPENSSL set for TLS changes. Run the normal
staging recipe and intentional rollback exercise for migration changes. The
rollback exercise must exit 1 and its report must show a passing rollback stage.

The Linux workflow runs these checks and uploads staging evidence. Review CI
results for the actual commit before claiming cross-platform verification.
Installation follows npm ci --legacy-peer-deps.

## Licensing and attribution

Contribute work that you have permission to submit under the repository's MIT
license. Preserve copyright, license, and attribution notices. Identify imported
code, assets, data, and their exact origins and terms in the pull request.
Dependency license metadata requires review against the package's actual license.
Consult the [license review](docs/LICENSE_REVIEW.md) before preparing redistributed
binaries, containers, or bundled assets.

## Reporting issues

Use normal issues for bugs with sanitized reproductions. Follow
[SECURITY.md](SECURITY.md) for sensitive reports. Maintainers should triage impact,
reproduce reported behavior, and agree on disclosure before publishing details.

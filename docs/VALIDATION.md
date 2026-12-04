# Public release validation

Version 0.1.0 is built from a current-tree snapshot with a new root commit.

Implementation commit 2dbd50fc4a74dc7d6e433d434f527f639428b55b passed the
[release validation run](https://github.com/Harshit-2118/quantum-safe/actions/runs/47293384444).
Subsequent release-preparation commits changed documentation only.

The Linux validation workflow performs a clean dependency installation, 62 scanner
assertions, CLI and Python tests, isolated virtual-environment collection, controlled
TLS trust and negotiation tests, hybrid staging migration, classical compatibility,
rollback rehearsal, lint, TypeScript, and a production build.

Consult the successful workflow for the release commit through the repository's
[Actions page](https://github.com/Harshit-2118/quantum-safe/actions). Its staging
evidence artifact contains migration and rollback reports. Artifacts have finite
retention, so retain the evidence needed for your own deployment review.

The source implementation was also exercised on Windows during development.
The staging recipe verifies key agreement and fallback on loopback. It does not
establish protection for an unrelated deployed application or post-quantum
certificate authentication.

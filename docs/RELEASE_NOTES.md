# QuantumSafe v0.1.0

First public source release of QuantumSafe, with a fresh repository history.

- Local source and configuration inventory with 126 authored detection rules.
- Scan provenance, stable finding identifiers, and persistent review records.
- Python requirements and runtime evidence with separate environment provenance.
- Explicit certificate-validated TLS probes and hybrid PQC negotiation checks.
- Connection mapping with declared, observed, and inferred evidence.
- OpenSSL 3.5 staging migration with compatibility and rollback verification.

Install Node.js 24, clone the repository, and run npm ci --legacy-peer-deps.
See docs/INSTALLATION.md and the recipe runbook for usage.

This release distributes project source. Dependencies are installed separately.
No old rule expressions, unowned logo, demo PDF, private reports, or prior Git
history are included. The package remains marked private to prevent accidental
npm publication. This release is published on GitHub.

Source matches need context review. Review IDs can change when the matched line
or file path changes. Deployed TLS observations describe one endpoint and time.
The supported migration recipe is a loopback staging harness with classical
certificate authentication. It requires OpenSSL 3.5.x.

Report vulnerabilities through the private link in SECURITY.md.

The clean snapshot passed its Linux validation, including a production build,
62 scanner assertions, CLI and Python checks, certificate failure controls,
hybrid migration, classical compatibility, and the rollback exercise.
[Validation evidence](https://github.com/Harshit-2118/quantum-safe/actions/runs/47293384444)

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

## Frozen acceptance and live pilot evidence

QuantumSafe `36f9f47` passed clean Windows onboarding and full Linux acceptance in
[run 47389185425](https://github.com/Harshit-2118/quantum-safe/actions/runs/47389185425).
The [current acceptance ledger](MVP_ACCEPTANCE.md) separates those automated gates
from independent developer reproduction.

The December 5 (IST) [live pilot review](PILOT_ACCEPTANCE.md) records the deployed
logging fix, actual runtime inventory, public TLS probes and compatibility checks.
[Application merge CI](https://github.com/Harshit-2118/quasi-hex-project/actions/runs/47411680502)
passed. The [public evidence summary](evidence/hex-render-2026-12-05.json) is reviewed
metadata; raw owner-held logs and inventories are not included. The Render HTTP
boundary stays blocked and a real deployed PQ change remains open. Production
artifact rollback and independent human reproduction have not been rehearsed by
these observations.

The evidence cleanup applies two current dismissed source reviews while retaining
all 18 findings. The severity gate passes after review; a changed-evidence control
reopens one finding and fails the gate as expected. The
[portable source decisions](evidence/hex-source-reviews-2026-12-05.json) and
[image investigation](evidence/hex-image-identity-2026-12-05.json) record the checks.
The final application-image digest remains blocked; the observed base reference
does not satisfy that identity field. No detector code or production configuration
changed in this cleanup.

## Connection, client and data review - December 5, 2026

The [scoped review](PILOT_CONNECTIONS_CLIENTS_DATA.md) and
[public metadata](evidence/hex-connections-clients-data-2026-12-05.json) cover
declared connections, observed Chrome lookup/resources and six live header checks.
The owner approved the sensitivity/retention baseline and required browser scope.
Firefox, Safari, real mobile and Edge remain pending. The retention review found
URL persistence, absent API no-store controls and third-party disclosure/retention
boundaries. These are documented findings, not deployed fixes. Render HTTP and
final application-image identity remain blocked. No analyzer or app code changed.

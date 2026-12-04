# Hex Quirky acceptance review

Reviewed December 4, 2026 against clean application commit
`d85319d65087ee13dcd1282379c0ef3738fd3ec8`. The frozen Python analyzer is
`python-ast-flow-7`; no language support was added at this checkpoint.

The fresh scan inventories 50 files, 27 Python modules and 16 findings. Fifteen
are inventory observations, including SHA-256 uses. One requires review:
the dynamic HTTP URL in the development-server startup message at `app.py:376`.
Coverage is complete within the declared source scope. This does not establish
complete application cryptographic coverage or protection of runtime connections.

## Action and deployment decision

The outstanding HTTP finding is recorded as **blocked** in the local pilot action
store, with its source evidence hash, prerequisites, version assumptions,
compatibility checks and rollback requirements. This is the acceptance reviewer’s
assessment; application-owner confirmation and assignment remain pending.
No code migration is prescribed merely because a development log contains HTTP.
The action remains subject to the severity gate and is not marked implemented
or verified. Changed evidence invalidates the declaration.

Declared versions are `python:3.12-slim`, Flask >=3.0, PyYAML >=6.0 and Gunicorn
>=21.2. These are constraints, not resolved deployed versions. The Render config
declares a web service; it does not identify the currently deployed artifact or
prove which traffic uses it. The connection map preserves source-declared
browser/CDN/tile and application geocoder connections, an unresolved dynamic URL,
loopback/test references, and the inferred provider hop. Unknown owners and
runtime use remain explicit.

Historical Phase 3 evidence recorded authenticated X25519MLKEM768 at the public
edge. This checkpoint's source scan makes no fresh external connections. Do not
use the original PRD's earlier failed probe to invent an edge migration need.
Neither historical edge result establishes all hops or application E2E encryption.

## Next real-deployment milestone

Before choosing a change, collect the deployed commit/image identity, resolved
Python/OpenSSL/package versions, termination ownership, and approved relevant-hop
list. Confirm sensitivity, retention and required clients with the application
owner. Gather authenticated before evidence for each relevant connection.

Select one necessary change within an operator-controlled component and supported
version range. Produce a concrete configuration/code patch, staging deployment,
client compatibility matrix, authenticated after evidence, and rehearsed rollback
to the recorded previous artifact. A developer must be able to reproduce the
commands and compare the observations. If the desired connection is already
hybrid, record that result and select a different observed gap; do not downgrade
it to manufacture a migration demonstration.

The current OpenSSL loopback recipe proves its own before/after/fallback/rollback
behavior. It is not evidence of a Hex Quirky deployed migration. Provider-owned
hops and unsupported runtime changes remain prerequisites rather than automated
fixes.

Raw pilot inventories and operator records stay outside this public repository.
Only synthetic schema fixtures are committed. Restricted exports remove project
identity and endpoints as documented in `REPORTS_AND_ACTIONS.md`.

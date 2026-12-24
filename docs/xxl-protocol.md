# Opt-in TLS evidence bridge and declaration metadata

The protocol worker projects the existing bounded Python and JavaScript/TypeScript
source TLS analyzers without executing target code. It adds conservative,
parser-backed **coverage-only** signals for unsupported aiohttp, HTTPX async
body, fetch dispatcher, Undici and server-side Node forms. Those signals never
create a definite TLS operation. Unknown or conditional policy observations
remain unknown, rather than interpreted as enabled protection.

The source worker accepts a versioned in-memory request of explicit virtual
files, not a filesystem root. Each admitted file has ordinal, path, language,
source and source SHA-256; paths are never emitted. Trusted native Python is an
explicit argument. The same Node TypeScript parser kit and existing Python
versioned TLS worker are used. Output rows contain closed advanced facts and
local structured detail. One fact per consumer/setting/value preserves policy
differences even when algorithm counts do not change. Static configuration is
not a negotiated group, certificate trust result, provider capability, runtime
operation or production protection. Conditional values and unsupported consumer
boundaries produce partial coverage.

For a scanner-owned explicit metadata format, opt in to files named
`*.qs-protocol.json`. They are strict version-one declarations, not an automatic
mapping of arbitrary environment files, reverse proxy settings, ingress configs,
certificate directories or provider runtime state. One source file may declare
one certificate chain plus unchained independent metadata records. Every object
has a closed shape, duplicate JSON members and chain indices are rejected,
and certificate lineage cycles (apart from an explicitly declared self-root)
are rejected. Missing issuer references stay partial. All identity comes from
source ordinals and positions, not key bytes, certificate fingerprints or
certificate subject strings.

Example source-only declaration:

```json
{
  "version": 1,
  "kind": "quantumsafe-protocol-declaration",
  "records": [
    {"kind":"policy","role":"client","groupMode":"explicit",
     "groups":["X25519MLKEM768","X25519"],"disabledGroups":[],
     "minVersion":"TLS1.3","maxVersion":"TLS1.3",
     "override":"none","scope":"service-default"},
    {"kind":"hop","from":"browser","to":"ingress","transport":"TLS"},
    {"kind":"certificate","role":"leaf","publicKeyFamily":"EC",
     "signatureFamily":"RSA","usage":["digital-signature"],
     "extendedUsage":["server-auth"],"chainIndex":null,"issuerIndex":null,
     "validity":"declared-window",
     "validation":{"hostname":"required","chain":"required",
       "customTrust":"default","callback":"default","pins":"disabled",
       "clientAuth":"disabled","revocation":"disabled"}}
  ]
}
```

The declared group list retains preference order; disabled groups, fallback,
protocol bounds and environment override are separate declarations. Unrecognized
group names are replaced by a closed unknown marker; contradictory declarations
are partial. Optional certificate `reference` and `hosts` fields accept bounded
opaque input only. The worker never reads the references or exposes their
values; it retains only reference presence / host reference count. Subject key
family, issuer signature family, usage and extended usage remain distinct.
Validity, callback, pins, revocation and trust settings are declaration metadata,
not a validation result. A hop marked HTTP or redirect is not credited as TLS.
A redirect or unknown owner is explicitly partial.

The independent fixture-only transcript projection is not part of production
source inventory. It accepts explicit synthetic inputs, classifies them using
the already-existing OpenSSL diagnostic parser **without invoking OpenSSL**,
withholds all runtime/deployment/verification claims, and drops raw diagnostics,
host labels, certificate names and peer addresses. Configured, offered and
synthetically selected groups remain separate. Staleness/contradiction,
certificate/hostname mismatch and missing diagnostics never establish
protection. Real TLS negotiation, certificate verification and deployed topology
are outside the assignment.

## Replay

With actual offline TypeScript and a trusted local Python/JDK:

```sh
node --disable-warning=MODULE_TYPELESS_PACKAGE_JSON --import ./scripts/pq-test-register.mjs scripts/xxl/test_protocol_worker.mjs "$(command -v python)" "$(command -v java)"
```

The suite batches inert Python/Node and Java TLS source inputs, runs declared
metadata and synthetic-only diagnostic checks, plus validates the real advanced
inventory/CBOM model locally and in restricted form. One dormant HTTPX async
request case remains unmet (client configuration recognized; request body not
measured), and Go stays unavailable. Initial Java capitalization oracle mismatch
was corrected to the existing closed exact `HTTPS` value with separate unknown
negative control, retaining the first receipt. No live certificate or service is
read. Real provider/ingress configurations outside the new declaration format,
rotation/CSR execution and complete application purpose remain limited.

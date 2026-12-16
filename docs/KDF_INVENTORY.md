# Development key-derivation inventory

Reviewer recruitment is deferred while scanner development continues. This
increment lives on `development/kdf-inventory`; the independent-evaluation detector
remains frozen at `53c9027`. No holdout source was opened or used for tuning.
The local personalized reviewer shortlist is not included in this change.

The bounded binding analyzers now inventory these source API attempts:

| Provider | Supported calls |
|---|---|
| Node crypto | pbkdf2, pbkdf2Sync, scrypt, scryptSync, hkdf, hkdfSync |
| Python hashlib (optional CLI syntax analysis) | pbkdf2_hmac, scrypt |

Existing import aliases, provider shadowing/mutation checks and supported helper
flow apply. Findings use `operation: key-derivation`, known-family evidence and
unverified key size. Schema 1.13 gains this optional operation enum value. Analyzer
versions are `typescript-kdf-8` and `python-kdf-13`. The catalog is now 136 entries:
127 pattern rules and nine semantic-only rules, not 136 regex detectors.

KDF calls are inventory-only and earn no protection credit or automatic migration
recommendation. They require review of password/key purpose, entropy, salt, digest,
work/memory factors, output length, consumers and runtime support. Parameter
extraction/strength classification, successful execution and output-key tracking
are not implemented by this increment. Invalid/dynamic parameters remain unknown.
Python cryptography/PyCryptodome KDF classes, Web Crypto deriveKey/deriveBits,
Argon2, third-party wrappers and promisified KDF callbacks are not modeled here.
Separate raw digest-pattern candidates still require purpose review; they are not
automatically dismissed or treated as proven password vulnerabilities.

`npm run test:kdf` covers the Node and Python entry points, aliases/destructuring,
supported helper flow, shadowed/reassigned/mutated providers, references and no
readiness-score credit. The pinned Node development workload adds three selected
labels at lines 226, 236 and 262. Current evaluation recognizes all 35 selected API
sites with zero proposed-routing mismatches and 17 passing negative spans. These
are development labels, not an independent or representative accuracy estimate.
The new expanded KDF label set has no separately executed before-run benchmark;
historical snapshots are preserved rather than presented as that baseline.

The refreshed current queue contains 191 candidates; its three new KDF candidates
have not received the prior 189-candidate implementation review. Independent
precision, recommendation accuracy and review remain pending/null. The 40-project
reservation and frozen evaluation/handoff identities remain unchanged.

API references: [Node crypto](https://nodejs.org/docs/latest-v24.x/api/crypto.html)
and [Python hashlib key derivation](https://docs.python.org/3/library/hashlib.html#key-derivation).
Source API recognition is distinct from secure deployment evidence.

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
work/memory factors, output length, consumers and runtime support. The initial inventory increment did not extract parameters; the development
parameter-analysis increment below adds bounded literal evidence and conditional
review notes. Successful execution, output-key tracking and whole-application
strength classification remain unverified. Dynamic parameters remain unknown.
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

## Literal parameters and purpose-aware review notes

The development analyzers now attach `dataFlow.kdf` to supported calls and print
KDF review notes in CLI text output. JSON schema 1.13 adds this optional object.
Versions: `typescript-kdf-parameters-9`, `python-kdf-parameters-14` and parameter
policy `kdf-literals-1`. Source configurations remain inventory-only and earn no
readiness credit, even when a conditional warning is present.

Direct numeric/signed integer and string literals provide digest, iteration and
output-byte values. Python supports positional/keyword parameters and byte-string
salts. Node supports direct scrypt option objects including cost/blockSize/
parallelization aliases; duplicates, conflicting aliases, getters and spreads
leave affected costs unknown. Variables, arithmetic and inferred runtime defaults
are not evaluated. Missing Python dklen or Node options therefore stay unknown.

API role is recorded as password-based derivation or HKDF key expansion; actual
password-storage purpose is always unknown. Function names, password variable names,
comments and TODOs do not establish application purpose. Unknown parameter names
are explicit. Salt contents are omitted from the new metadata; only literal status
and byte length are recorded. Existing source excerpts can still contain literals;
use the existing redaction workflow before sharing source-derived reports.

Review notes cover nonpositive iterations, invalid scrypt N/r/p, negative output
lengths and literal salts. Cost notes are conditional on password storage. The
OWASP reference was checked on December 16, 2026: digest-specific PBKDF2 counts and
all five listed r=8 scrypt N/p alternatives are encoded in the policy. Scrypt r
values outside that comparison are not declared weak. Reaching a profile does not
prove safety, adequate entropy, feasible memory use or production compatibility.
Resource limits/maxmem and HKDF output bounds are not validated by this version.
HKDF is not given password-work-factor or mandatory random-salt warnings; its
input entropy and application consumers need review. See [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
and [HKDF guidance](https://www.rfc-editor.org/rfc/rfc5869).

The existing pinned Node workload now checks PBKDF2's literal count/digest/output,
scrypt's explicit cost tuple and HKDF's digest/output, as well as conditional
warning presence. The workload is not treated as deployed password storage.
Development discovery remains 35/35 selected sites with 17 passing negative spans;
independent accuracy and recommendation metrics remain null. No holdout source
was opened, and the frozen detector/handoff identities remain unchanged.

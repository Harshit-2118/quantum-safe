# Offline review package tooling

Use the reviewer from a separately reviewed, trusted checkout; never run code
from an incoming archive. All modes emit one small JSON summary. This is
consistency checking, not signature authentication, human approval or release
authorization. Exit 0 means the requested checks succeeded; exit 1 means
invalid/mismatched/failing evidence; exit 2 means required capability skipped.

```sh
python -I -S -B scripts/review-explain.py intake --result QuantumSafe-Explain-result.zip --baseline QuantumSafe-Explain-XL-input.zip
python -I -S -B scripts/review-explain.py summarize --current /tmp/current.json --reference reference.json
python -I -S -B scripts/review-explain.py focused --root /tmp/approved-copy --manifest manifest.json --baseline-tree /tmp/trusted-baseline-scope-hashes.json --output /tmp/focused.json
python -I -S -B scripts/review-explain.py strict --root /tmp/approved-copy --output /tmp/strict.json --gate-output /tmp/private-gates.json
```

For Windows substitute an absolute, quoted path outside the scanner source for
each temporary folder/file. No downloads or installation. Python 3.11+ and
Git are needed for the optional reconstruction. Scanner gates additionally
require the existing supported installed stack. Use `--pinned-source`,
`--pinned-manifest` (reviewer-owned JSON path-to-SHA256 mapping for the entire
approved original LF snapshot) and `--reconstruct` (nonexistent destination)
together with intake. The baseline and incremental patch are each applied once
in a fresh isolated copy; links, mismatched hashes and unsupported patch modes
are rejected. Reconstruction only copies explicitly approved paths. The scope
digest covers those paths, not an enumeration of the rest of a repository.

Focused planning is intentionally conservative: docs-only gives a scoped
identity check, standalone reviewer and explicit explanation test-only leaves
can run narrowly, style-only changes run viewer build, adapter and browser
consumers; all changed shared/public/unknown dependencies expand to strict gates. Without a
reviewer-owned full scope hash reference the change list cannot justify a
narrow run. A focused pass is never strict. Strict uses the established
release command with the full installed-stack and scoped-build requirements.
The optional gate-output is a local raw gate receipt; it may include command paths and must not be shared unchanged. The strict sanitized receipt keeps the reconciled workflow ledger and linked execution labels. Both compare source fingerprints before and after execution. Receipts are
written outside source. Logs stay private and temporary; share only the receipt.
The supplied historical reference is not evidence of current execution.

Reuse is optional via `--reuse-dir` on focused only. Use a private directory
you own and trust (not imported receipts); delete only the digest-named cache
files this tool created if clearing. The sole reusable suite is the local
stdlib reviewer controls: full source path+hash map, executable and Python
version, platform, environment flags, suite, argv and failure-policy version
bind its deterministic pass. Missing, malformed or nonpassing entries rerun.
Installed-stack, scanner, browser, race and strict results never reuse. This
doesn't establish tamper resistance against an adversary who can edit your
trusted local cache. Do not pass a shared or downloaded cache.

The plan deliberately favors conservative coverage over artificial speed
claims. Run intake and summarize first, inspect high-impact changed components,
then focused as appropriate. The final independent review always starts from
fresh scoped bytes and runs strict. Remove the optional reviewer source/tests
and its private cache to roll it back; product commands are independent.

## PQ inventory delivery profile

Select the versioned PQ profile explicitly; the original Explain intake
remains the default. Use the independently reviewed tool and locally trusted
preregistered PQ challenge plan, not a reviewer extracted from the result ZIP.

```sh
python -I -S -B scripts/review-explain.py intake --profile pq --result QuantumSafe-PQInventory-result.zip --baseline QuantumSafe-PQInventory-input.zip
```

The profile pins the corrected Explain baseline patch and manifest digests,
checks exact delivery members and changed-path membership, reconciles registry
rows and CSV, validates PQ first/final challenge identities and execution lanes,
and recomputes the unchanged 101-row workflow ledger. It rejects missing core
strict gates, stale workflow identities, contradictory nested outcomes and
missing stage dispositions. A consistent submitted receipt is still a claim,
not a fresh local execution or a release decision. Summarize the current and
historical Windows gate states separately; future reference-only gate IDs
remain visible as missing rather than silently becoming passes.

Reviewer version 2 invalidates earlier focused cache keys. A skipped parser
or browser does not qualify as a reused deterministic pass. Independent
reconstruction and strict runs are always fresh.

## ProjectRoots delivery profile

Use the independently reviewed reviewer and trusted, frozen ProjectRoots plan
for package intake before running approved source. The Explain default and
explicit PQ profile remain available.

```sh
python -I -S -B scripts/review-explain.py intake --profile roots --result QuantumSafe-ProjectRoots-result.zip --baseline QuantumSafe-ProjectRoots-input.zip
```

The roots profile pins the supplied PQ baseline patch and manifest digests
and exact 19-member baseline archive. It checks the eight delivery members,
strict manifest and changed-path membership, resolution binding, prior registry
and 101-row workflow ledger, roots challenge partitions and execution lanes,
mandatory gate membership and all 42 stage dispositions. Intake verifies
package consistency only, not authorship or execution. The submitted gate
counts are separate from local executions.

Version 3 preserves historical receipt reading and invalidates prior focused
cache keys. Summaries include exact passed, failed, skipped and disputed
gate counts, a bounded candidate digest and at most three safe diagnostics;
missing reference gates remain visible. Only the deterministic reviewer
controls may reuse a trusted local cache. New scanner/project, installed-stack,
browser, race and independent reconstruction runs remain fresh.

## FieldAccuracy delivery profile

Use the independently reviewed reviewer and the source-first seal recorded
before detector unblinding. Do not run code extracted from an incoming result
archive. The earlier Explain, PQ and ProjectRoots profiles remain available.

```sh
python -I -S -B scripts/review-explain.py intake --profile field --result QuantumSafe-FieldAccuracy-result.zip --baseline QuantumSafe-FieldAccuracy-input.zip
```

The profile checks the exact approved 13-member input and eight-member result,
pinned ProjectRoots patch and manifest, source-index and nested archive bytes,
Git blob identities, queue membership, reviewed source-first identities,
frozen challenge-plan and receipts, prior registry and workflow ledger, and
all 60 stage dispositions. The independent source-first labels are bound to
their sealed raw and canonical digests. The intake is consistency checking,
not external authorship verification, a fresh execution, or human adjudication.

After intake, use the explicitly approved scoped reconstruction and evaluator
commands. Run the supplied queue checker on local copies of the original
queue and the submitted ledger; it checks membership and structure only.
The compact summary keeps submitted receipts, native skips, linked gate
dispositions, stale identities and actual fresh/reused work separate.
Version 4 invalidates earlier focused cache entries. Only the local
deterministic reviewer controls may reuse a trusted immutable cache;
source evaluation, independent replay, strict gates and race checks remain
fresh.

## FieldClosure delivery profile

Use the independently reviewed version-5 local tool. Never execute incoming
archive code. Previous Explain, PQ, ProjectRoots and FieldAccuracy profiles
remain available.

```sh
python -I -S -B scripts/review-explain.py intake --profile closure --result QuantumSafe-FieldClosure-result.zip --baseline QuantumSafe-FieldClosure-input.zip
```

This profile pins all 19 original input member bytes and the exact eight
result members. It validates the unchanged 217 original queue decisions,
267 union candidate identities, 37 historical JS reconciliation pointers,
sealed source-only JS rubric, distinct frozen 96 new checks and post-unblind
supplemental crosswalk, 15 stage dispositions and current gate receipts.
Historical installed Windows outcomes stay historical. An unavailable JS
parser yields null precision/recall, not twenty measured false negatives.
Python displayed coordinates, private analyzer anchors and source-context
observations remain separate from full-purpose claims.

Intake only establishes package consistency, not execution or approval.
The local focused reviewer may reuse its deterministic stdlib controls
against an exact immutable scope; version 5 invalidates earlier cache keys.
Independent reconstruction, new evaluator replay and strict gates remain fresh.

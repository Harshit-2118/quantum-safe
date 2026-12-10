# License and provenance review

Reviewed December 4, 2026 against the repository LICENSE, package-lock.json, and
the installed package notices identified below.

## Project license

The repository contains the standard MIT permission and warranty text with
Copyright (c) 2026 QuantumSafe Scanner Contributors. Retain that notice and license
with copies or substantial portions of covered project code. The review preserves
the existing license choice. The repository's MIT declaration applies to project
contributions for which the contributors have rights to grant those permissions.
Dependencies and imported assets retain their own terms. [MIT text](https://opensource.org/license/mit)

This source release includes the current authored code and MIT license. Third-party
dependencies retain their own licenses and are installed separately.

## Dependency findings and action taken

The unused @mdxeditor/editor dependency introduced @codesandbox/nodebox 0.1.8.
Its installed LICENSE is the Sustainable Use License and contains noncommercial
distribution limitations. There were no imports of the editor in application or
script code. The unused editor dependency was removed and the lockfile regenerated.
The resulting lockfile has no nodebox entry.

The format 0.2.2 lock entry lacks a license field. Its installed package.json uses
the older licenses array declaring MIT. Its Readme.md contains a copyright notice
for Sami Samhuri, 2010–2014, and an MIT license link. Preserve that attribution when
redistributing this package. A missing lock field alone does not establish a
missing grant.

The remaining lockfile includes these noteworthy families.

| Component family | Declared terms | Distribution review |
|---|---|---|
| sharp native packages and libvips | LGPL-3.0-or-later and combined Apache/MIT expressions | Retain applicable licenses, source and notices. Check the actual distributed native build and LGPL compliance path |
| lightningcss and axe-core | MPL-2.0 | Preserve notices and applicable covered-source availability requirements |
| caniuse-lite data | CC-BY-4.0 | Preserve attribution, license link, and modification information |
| Most JavaScript dependencies | MIT, ISC, Apache-2.0, BSD, and other permissive declarations | Retain their required notices and review each included artifact |

Optional platform packages appear in the lockfile even when absent from a
particular installation. The lockfile is an inventory input. Inspect the actual
package or container contents before redistribution, including native libraries.
The review did not copy third-party packages into repository source.
[sharp licensing guidance](https://sharp.pixelplumbing.com/install/#licensing) ·
[MPL guidance](https://www.mozilla.org/en-US/MPL/2.0/FAQ/) ·
[CC BY terms](https://creativecommons.org/licenses/by/4.0/)

## Rules and bundled assets

The inherited rule patterns and advisor paragraphs have been replaced with newly
authored expressions and guidance in src/lib/rule-content.ts. Algorithm names, API
identifiers, categories, and severity labels remain as compatibility taxonomy.
Every resulting rule carries sourceReferences and contentProvenance metadata.
The references support technical review and are not copied text or code sources.
Unsupported community quotations, incident assertions, example fixes, and universal
deadlines have been removed. The missing-upload extraction script was removed.

The unused public/logo.svg and public/QA-Cheat-Sheet-Demo-Day.pdf were removed.
The current application uses text and icons supplied by its existing licensed
dependencies. Browser-generated reports remain available. The old demo guide and
version note were replaced with current, original instructions. The offline
analyst narrative was independently rewritten to describe review evidence.

These replacements resolve the identified source and asset provenance items in
the current tree. The private development repository and earlier exported reports
retain historical material. This public repository starts from the current tree
with a new root commit and excludes that development history.

New rule contributions must supply primary references, version applicability, and
permission for any copied material. New media must include an origin and license.
The MIT project license cannot establish rights that were never granted.

## Public release readiness

Private vulnerability reporting is linked in SECURITY.md. This source release
excludes node_modules and compiled dependency bundles. Produce the required
third-party notices for any later binary or container distribution.
For a source checkout whose dependencies are installed separately, preserve the
project license and source attributions. For a packaged application, image, or
binary, review everything actually bundled and satisfy its individual license
requirements.

Re-run this review when dependencies or distribution formats change. Maintain
exact package versions and artifact identities with each release review.

The acceptance checkpoint makes the existing lockfile dependency Ajv 6.15.0
a direct dependency for local Draft-07 validation. Its installed package and
lockfile declare MIT; no third-party source was copied into the repository.

## December 10 evaluation corpus

The cross-function increment additionally includes the unmodified oauth-sign source
at the manifest's pinned commit, with its Apache-2.0 license and original attribution
comments. No NOTICE file was present at the pinned upstream path. Existing source
integrity checks cover its exact bytes; the original license is preserved beside
the fixture, and the root project MIT license does not replace it.

`tests/real-sources` now deliberately includes unmodified source evaluation inputs
from Django (BSD-3-Clause), Requests (Apache-2.0, including its NOTICE), etag (MIT)
and cookie-signature (MIT). The pinned source URLs/commits and original license
texts are included with the inputs. These files retain their upstream licenses,
are excluded from application compilation/linting, and are never executed by the
benchmark. Preserve all adjacent notices when redistributing this corpus. The
repository's MIT license applies to original project code and labels/evaluator,
not as a replacement for these source licenses. No new runtime dependency is added.

## December 10 API development corpus

`tests/api-sources/manifest.json` pins source and license blobs from mitmproxy,
node-jsonwebtoken and Node.js. Unmodified source and upstream MIT notices are
retained in each directory; Node's full license includes its third-party notices.
The evaluator verifies both source and license bytes. Proposed labels and the
original detector/evaluation code are authored for QuantumSafe; independent label
review remains pending. See [coverage and review protocol](CRYPTO_API_COVERAGE.md).

## December 11 broader-family evaluation

Eight pinned files now provide 32 agent-proposed operation labels. Added Paramiko
RSA generation (LGPL-2.1-or-later upstream source; its header and license retained),
jose Node runtime generation (MIT), and PyCA X448 tests (dual BSD/Apache notices).
These copied sources remain under their upstream terms, separate from the root
license covering authored QuantumSafe code. Files are development fixtures, not
executed application dependencies. Source/license blobs and commits are pinned.

Before the X448 API model: 23/32 recognized, nine missed. After: 26/32 recognized,
six missed. Paramiko RSA retains declared-body provenance. Python now recognizes
bound `X448PrivateKey.generate` including aliases; sizes and runtime success remain
unverified. jose's promisified callback and switch-driven generation stays explicitly
unsupported. The six misses remain in the denominator; the check permits only
named deferred cases and rejects unexpected misses or silently changed resolution.
No blanket claim of Node, Python or whole-repository coverage follows from this.

`families-before.json` preserves the before run; `current.json` contains the after
run. Independent review remains pending; precision, independent accuracy and false
migration recommendation rates remain null. Next work includes safe promisify
binding semantics and more libraries/negative cases before any holdout claim.

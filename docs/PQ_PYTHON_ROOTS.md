# Python PQ inventory: explicit import roots

The isolated AST worker accepts its original closed `{"files":[...]}` request or
the additive `{"files":[...],"projectRoots":["src"]}` form. A file retains its
original input ordinal and scan-relative path; no source bytes or identities
are rewritten. The worker never reads a project file or executes input code.
The CLI must independently admit files and validate actual directory bounds.

- Roots are **import search roots**, not a list of files to execute. An entry
  file outside a root may resolve an absolute import against the selected roots;
  it has no package-relative context unless admitted under a root.
- Each selected root contributes exact module names. For example,
  `src/pkg/helper.py` becomes `pkg.helper` only under the explicit `src`
  root. A root is not implicitly a Python package. Omitted roots preserve
  the legacy scan-relative index. An unresolved nested candidate shape can now
  report partial coverage; the worker never resolves by suffix.
- Root entries must be NFC relative directories (`.` alone is permitted),
  nonoverlapping and unique after case folding, at most 16 roots, 512 characters
  and 24 path components each. Unsafe path components and device names are
  rejected. A selected root with no admitted source is an incomplete scope,
  not proof that the directory is missing.
- Multiple logical candidates, case aliases, a regular package competing with
  a module, missing or unparseable package ancestors, and dynamic search-path
  alteration do not produce a definite imported binding. Regular package
  ancestry must be admitted; namespace packages and arbitrary external package
  execution are not modeled. Unrelated bounded observations are retained.
- An admitted top-level provider-like name within the configured lookup
  roots shadows the historical external declaration mapping. A local package
  is not the documented provider merely because its names match. A bare
  package import does not make arbitrary submodules available through
  attributes; explicit submodule imports and static package re-exports can.
- Straight-line imported factories and explicitly selected rooted lexical
  closures can propagate abstract handles. Defaults are captured at declaration;
  free lexical names refer to their tracked lexical environment. Conflicting
  call sites/returns, rebinding, dynamic, decorated and opaque forms remain
  partial; return summaries never contain key data.

Bounds: 128 files, 2 MiB transport, 512 KiB source per file, 20,000 AST nodes
per source and 80,000 aggregate AST nodes/work steps, 2,048 module lookup
attempts, 256 function contexts, depth 6, and 4,096 fact records. These are
static resource controls, not a completeness guarantee. Input permutation
must not alter the result for identical ordinal-bearing files. The root
worker cannot certify the completeness of the CLI's admission, a real
interpreter search path, an installed provider, runtime calls, deployed
configuration, security strength, or migration. Existing cryptography
declaration-only evidence and experimental-provider separation are unchanged.

Run the rooted synthetic regression independently:

```console
python -I -S -B scripts/test-python-pq-roots.py
python -I -S -B scripts/test-python-pq-inventory.py
```

The first command compares exact resolved provider/operation/algorithm
multisets, expected coverage states and byte identity across reversed input
enumeration. The second is the original 65-control regression; it is not
new independent coverage.

# FieldProof 270 integration

The development branch combines the reviewed Closure, Precision, Depth and FieldProof changes. This is a development candidate. Independent human review and a deployed post-quantum migration remain open.

## What the scanner can establish

- The JS/TS analyzer resolves literal awaited imports of Node crypto and selected final string fields in local option objects. Unresolved runtime inputs, getters and escaped objects still need review. Local awaited module imports remain experimental.
- The project API accepts an explicit rootTsconfig string for a narrow, single TypeScript path mapping. The caller supplies it. No ambient configuration search, inherited settings, plugins or external package loading are involved.
- The field challenge separates caller-specific alternatives and unresolved signing keys from definitive algorithm counts when the plan permits abstention. It retains the original operation verdict and withheld operations. The companion crosswalk checks caller ownership, roles and exact anchors.
- The TypeScript enum and Java initializer checks preserve older expectations alongside current assertions for newly supported source operations. The Java reflection control requires partial coverage and the exact unsupported observation. An observed operation does not establish active runtime protection.
- The Go host protocol tests can run without Go. Native Go observations require the supported explicit Linux Go toolchain. Missing tools and unsupported files must remain visible.

## Verification

Use an isolated development-only copy with dependencies installed, Python, a compatible Node runtime and a full JDK. Ensure java and javac resolve to the intended JDK. On Windows, configure OPENSSL_CONF for the local installation if the OpenSSL binary cannot find its configuration. Browser checks need local Playwright and Chromium. Set REVIEW_DESK_CHROMIUM to the executable path when necessary. Choose new output paths outside the scanner tree.

~~~sh
npm run test:javascript-modules
python -I -S -B scripts/run-depth-gates.py --phase all --output-dir ../depth-results
python -I -S -B scripts/run-release-gates.py --require-installed-stack --scoped-build --json ../strict-results.json
~~~

Inspect individual results and nested counts. Exit 2 means some required evidence is unavailable or disputed. The strict runner retains historical disagreements, including RWT11, and separates the original ReviewPair placeholders from the combined workflow evidence. The prefixed PQ mini-project has a historical layout dispute. Windows skips the POSIX symlink and case-sensitive prefix controls. Preserve these limitations in release decisions.

The source challenges are development data. Scores after exposure to labels cannot establish accuracy on unseen projects. Keep independent evaluation separate from these commands.

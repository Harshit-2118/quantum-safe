# Phase 12 | Start a new agent here

**Just trying the scanner?** [Run the no-clone smoke test](FIRST_RUN.md) on seven bundled development files. It requires no evaluation data or npm installation.

**Purpose.** Help a new engineer improve real-source coverage in QuantumSafe without relying on private chat history or any earlier download. The work is preparatory. Phase 11 is integrated. Phase 12 is assigned for implementation.

[Download the full handoff ZIP](./QuantumSafe-Phase12-RealCompletion-XXL.zip?raw=true) · [Full prompt](PASTE.md) · [Startup instructions](START.md) · [Engineering plan](PLAN.md) · [Boundaries](CONTRACT.md) · [Return protocol](RETURN.md) · [79-command queue](incomplete.csv) · [Task index](MATRIX.md)

Give the agent the ZIP and the contents of PASTE.md. If it has repository access, a minimal instruction is enough:

> Open docs/phase12/README.md on development/kdf-inventory. Verify and extract the linked handout outside this checkout. Read PASTE.md and execute that assignment in the scoped copies only. Preserve the evaluation holdout and freeze. Return one verified incremental ZIP. No publishing or deployment.

## Verify the download before starting

[Get the pinned public ZIP directly](https://raw.githubusercontent.com/Harshit-2118/quantum-safe/88f1fd56ad26bf4d98478cd9b0ae10bff40398cd/docs/phase12/QuantumSafe-Phase12-RealCompletion-XXL.zip). The file is 10,649,402 bytes. It does not require a token. Use the [standalone verifier](verify.py) with Python 3.11+ from the trusted development checkout. It uses only the standard library and does not execute code from the ZIP.

    python -I -B docs/phase12/verify.py --extract ../phase12-kit
    cd ../phase12-kit
    python -I -B tools/accuracy.py verify

For a separate download, add --zip followed by the path to that file to the first command. Omit --extract to verify without writing. The verifier checks the pinned archive, internal member hashes, source hashes, command census and task consistency. Use a new destination. Continue with the init commands in START.md. For an installed run use npm ci --legacy-peer-deps as in [the engineering map](../ENGINEERING_START.md). The original ZIP is unchanged.

## Getting the exact package

GitHub may preview a binary instead of downloading it. Select Download raw file on the ZIP page or use the Git command below in an existing clone with the development branch fetched. Run this from the repository root. Use Git archive rather than a full project checkout for this handoff.

    git archive --format=zip -o ../phase12-delivery.zip origin/development/kdf-inventory docs/phase12
    python -m zipfile -e ../phase12-delivery.zip ../phase12-delivery

The handoff ZIP lives inside the extracted docs/phase12 folder. Compare its SHA-256 with SHA256.txt before extraction. Use Get-FileHash -Algorithm SHA256 in PowerShell or sha256sum on Linux. Extract the inner handoff into an empty directory. Run START.md from the extracted root. The Markdown files here are readable copies. The internal tools and inputs are inside the ZIP.

## What is already integrated

The scanner uses language-specific analysis, text references, optional inventory, graph-aware project analysis, policy comparison and review tools. Cryptographic inventory is evidence about source use. Runtime policy, negotiated TLS and completed migrations need their own verification. A report cannot establish post-quantum protection just because it contains an algorithm name. The current assignment does not modify deployed applications.

- [Phase 11 source baseline](https://github.com/Harshit-2118/quantum-safe/commit/bf796645db5f9ec6bf03d2b48fbbf3118e7210ba) and [Linux and Windows validation](https://github.com/Harshit-2118/quantum-safe/actions/runs/52998915177)
- [Phase 11 integration decisions](../PHASE11_INSTALLED.md) and [Phase 10 integration decisions](../PHASE10_INSTALLED.md)
- [CLI](../../scripts/cli.ts), [scanner](../../src/lib/scanner.ts), [project binder](../../src/lib/javascript-project.ts), [flow analysis](../../src/lib/javascript-flow.ts), [Python source context](../../src/lib/python-source-context.ts), [optional inventory](../../src/lib/recovery-javascript.mjs)
- [Parity runner](../../scripts/parity_runner.py), [scaled replay](../../scripts/scale-real-replay.py), [matching methodology](../../scripts/parity_matching.py), [unified gates](../../scripts/run-unified-gates.py)

## Benchmark interpretation

The 31 approved development files span Django, jose, node-jsonwebtoken, mitmproxy, Node and Requests. They are sampled inputs, not complete upstream repositories. Each command can contain multiple files and a file can appear in several commands. This is why 79 incomplete commands cannot be interpreted as 79 bugs or a percentage of language support.

| Reference measure | Value | Interpretation |
| --- | ---: | --- |
| Ordinary commands | 111 | 67 complete, 44 incomplete |
| Scaled commands | 74 | 39 complete, 35 incomplete |
| All invocations | 185 | 106 complete and 79 incomplete |
| Optional source anchors | 130 per mode | Exact matches under the historical endpoint |
| Strict historical JavaScript sites | 0/123 | Unresolved endpoint. No JS accuracy claim |
| Later generated project positives | 424/512 | Exposed development examples |
| Separate context project positives | 72/280 | Significant transfer gap |
| Context adverse cases | 0 wrong of 744 | Limited to this set |

The packaged offline replay reproduced all 185 installed per-command exit codes on Windows. That check establishes baseline portability on this machine. It does not establish equal semantics in every environment. Raw prediction comparisons and reviewer adjudication are mandatory for new accuracy claims.

## Decision log

| Decision | Rationale and consequence |
| --- | --- |
| Start from integrated Phase 11 | The offline result predates conflict resolution and the active CI contracts. The kit pins 1,504 development files from the Git commit. |
| Keep the protected evaluation separate | This is an exposed development exercise. No holdout files, reviewer labels or freeze material belong in this handoff. |
| Keep the installed and offline environments separate | The offline parser runs the development cohort. Browser, production build, platform and installed gates need independent receipts. |
| Omit a compromised key example | An unrelated upstream fixture and the obsolete nested historical source snapshot were excluded. Original parity inputs and labels were preserved. Historical full-archive verification is unavailable in this distribution. |
| Preserve raw failures | CI regression contracts and raw benchmark expectations answer different questions. Legacy partials, unknowns and failed first looks remain visible. |
| Require a small return | An incremental archive, content-addressed evidence and a fresh reconstruction reduce repeated agent review costs. Raw logs and copied repositories stay local. |

## What to do with the returned ZIP

Keep the original kit. Verify it again, then run its reviewer against the returned ZIP as documented in RETURN.md. Verify the parent commit and compare changed paths to any intervening branch changes. Inspect production diffs, privacy, changes to exit semantics and every claimed real gain before running any submitted code. Use an isolated copy for replay. Repeat all impacted installed gates. Do not apply a change that masks coverage gaps, suppresses failures or widens sensitive reporting. A successful reconstruction proves identity only. Independent human review and any future release decision remain separate.

For a short update, report complete commands, newly lost commands, verified operations gained or corrected, new adverse results, unresolved cases, performance and gate exits. If a metric is unavailable say why. Avoid a combined accuracy score.

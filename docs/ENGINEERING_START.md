# QuantumSafe engineering start

**Just trying the scanner?** [Run the no-clone smoke test](phase12/FIRST_RUN.md) on seven bundled development files. It requires no evaluation data or npm installation.

A developer should be able to take over with this repository and no chat history. The reference point for this page is the Phase 12 handoff. Check the current commit before treating historical counts as current results.

## Choose a workflow

| Goal | Start here | Finish when |
| --- | --- | --- |
| Use the product | [Installation](INSTALLATION.md), [demo](SCANNER_DEMO.md) | A local scan produces a report you can interpret, including coverage gaps |
| Change the development scanner | [Contributor guide](../CONTRIBUTING.md), then the module map below | A reproducer, negative control, implementation and relevant regression tests are reviewed |
| Run the offline engineering assignment | [Phase 12](phase12/README.md) | One verified incremental result archive with evidence is ready for review |
| Evaluate a returned archive | [Review checklist](#review-a-returned-archive) | The source diff, claims and remaining failures are explained independently |
| Understand product scope | [PRD](PRD.md), [MVP checkpoint](MVP_ACCEPTANCE.md) and [pilot](PILOT_ACCEPTANCE.md) | Requirements are distinguished from implemented and deployed behavior |
| Report a security issue | [Security policy](../SECURITY.md) | Sensitive details go through the documented private channel |

## Branches and sources of truth

GitHub opens main. The scanner work up through Phase 11 lives on development/kdf-inventory. The [integrated code](https://github.com/Harshit-2118/quantum-safe/commit/bf796645db5f9ec6bf03d2b48fbbf3118e7210ba) is the parent for the [Phase 12 assignment](phase12/PASTE.md). Its [delivery commit](https://github.com/Harshit-2118/quantum-safe/commit/88f1fd56ad26bf4d98478cd9b0ae10bff40398cd) added the handoff. A task ledger describes work requested. It is not proof of completed work. The PRD is the product specification. The [Phase 10](PHASE10_INSTALLED.md) and [Phase 11](PHASE11_INSTALLED.md) records describe implementation decisions and installed measurements. If older summaries differ, cite the exact revision and test command.

For an ordinary clean development install use Node 24 and Python 3.11 or newer. Run from a workspace outside any target application. Installing dependencies may contact npm and execute package installation scripts.

    git clone --single-branch --branch development/kdf-inventory https://github.com/Harshit-2118/quantum-safe.git quantum-safe-dev
    cd quantum-safe-dev
    git branch --show-current
    git rev-parse HEAD
    npm ci --legacy-peer-deps
    npm run scan -- --help
    npm run scan -- tests/kdf-development --python-syntax python

Use python3 if that is your interpreter name. Select the correct branch before installing. The locked installation uses the same legacy peer dependency mode as Linux CI. The published kit's generic installed instruction to use npm ci should use this flag too. For offline work skip the clone and npm steps entirely. Follow the standalone [kit instructions](phase12/START.md). Never install over the supplied parser. The optional inventory, opt-in scale mode and ordinary CLI are distinct surfaces. A result from one cannot be used as a pass for the others.

## How a scan becomes a claim

| Layer | Code entry | First question during debugging |
| --- | --- | --- |
| CLI and coverage | [CLI](../scripts/cli.ts) | Which files were requested, admitted, skipped or truncated? Which flag or reason caused exit 2? |
| Text and context | [Scanner](../src/lib/scanner.ts), [source context](../src/lib/source-context.ts) | Is this an operation, import, diagnostic, string, comment or unresolved reference? |
| Python | [Source context](../src/lib/python-source-context.ts) | Was the interpreter available, which values and callers were resolved, and was a work limit reached? |
| JS and TS | [Graph](../src/lib/javascript-project-graph.ts), [binder](../src/lib/javascript-project.ts), [flow](../src/lib/javascript-flow.ts) | Which module owns the call? Does that association survive mutation, type erasure and missing imports? |
| Optional inventory | [Recovery inventory](../src/lib/recovery-inventory.mjs), [JS](../src/lib/recovery-javascript.mjs) | Did native evidence change or only its report representation? |
| Scoring and sharing | [Scoring](../src/lib/quantum-score.ts), [reports](REPORTS_AND_ACTIONS.md) | Does the evidence justify the recommendation? Can the restricted result be shared safely? |
| Measurement | [Runner](../scripts/parity_runner.py), [matcher](../scripts/parity_matching.py), [scaled runs](../scripts/scale-real-replay.py) | Is this an identical input, command, runtime and denominator? Did any exact site disappear? |

## Read the evidence correctly

The [Phase 12 queue](phase12/incomplete.csv) lists the 79 incomplete invocations from 185 runs on 31 selected files, including repeated modes. Of the 111 ordinary runs 44 were incomplete. Of the 74 scaled runs 35 were incomplete. Within this replay an accepted exit 2 means incomplete coverage. Outside the replay check stderr and the report for refusals or errors. A zero exit does not imply every cryptographic use was discovered.

A useful first investigation is ordinary/default-python-syntax/isolated/R01. Look up that key in commands.json, use expansion.json to resolve the approved input and inspect the matching ordinary receipt. Identify the earliest decisive reason before blaming the parser. Keep a neighboring successful call as a control. Compare the file IDs, byte counts, evidence tier, source digest and operation anchors after the patch. Record unresolved causes explicitly. Do not award a recovery for changing only the exit status.

Three separate historical generated challenges recorded 630/640, 424/512 and 72/280 project positives. They measure different task distributions. Strict historical JS sites remained 0/123. An observed lexical provider does not establish runtime behavior. The independent evaluation and real deployed hybrid migration remain separate milestones. The documented Render ingress limitation and image identity gap are outside this scanner assignment.

## Test selection and failure handling

Start with a focused reproducer and a negative. Run the installed commands in [START.md](phase12/START.md) for relevant changes. The [CI workflow](../.github/workflows/linux.yml) lists current flags and onboarding. For uploaded code, never run scripts before review.

- The Phase 11 comparison gate preserves 49 partial flow and 25 partial library cases. The raw flow matrix exits 2. ConfigProof retained 72 misses. Log these separately from the regression verdict.
- For browser or platform checks, record the actual browser, platform and prerequisite. A Windows ACL check cannot be certified on Linux. Missing toolchains are skipped or blocked with the original exit.
- Keep each gate output in a fresh directory outside the scanner. Do not mutate the scanner during a run. Distinguish the initial result from a targeted retry. The original Phase 11 local release lane had a lint failure on an unused duplicate. Its separate lint retry and GitHub CI passed.
- If a ZIP download returns an HTML page, verify its byte count and SHA before extracting. Use the pinned public link or the repository copy. For an existing destination, choose a new path. Never repair a checksum by recalculating the expected value.
- The offline bundle deliberately omits an unrelated compromised-key fixture and a historical nested snapshot. The supplied cohort is runnable. Tests requiring omitted material remain unavailable there. Do not bypass those checks or claim full historical archive validation.

## Review a returned archive

Read [RETURN.md](phase12/RETURN.md) from the trusted handoff. Verify the original ZIP first. Inspect the manifest, base commit, changed files, deletions, new dependencies and any changes to tests. Reconstruct with the original accuracy.py into a fresh directory. That step checks identity and proof references, not semantic truth. Read the diff before running a candidate. Recheck each claimed recovery, all losses, each adverse finding and a fresh sample of unchanged commands. Separate the 106 existing completions from new successes, and show losses in both directions. Preserve first-look failures and list unmeasured judgments.

A useful handback includes the parent and candidate hashes, runtime and explicit flags, command-level changes, raw facts, exposure history, privacy and timing checks, gate exits, remaining blockers and rollback. Keep credentials and raw project data out of public reports. Review any intervening branch changes before integrating. Until approved, leave the branch, deployed applications and evaluation materials unchanged.

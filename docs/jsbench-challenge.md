# Independent synthetic challenge

The challenge is an authored development assay, not held-out evaluation or independent human review. Expectations were sealed before any challenge prediction or matcher implementation was examined:

- Plan SHA-256: `529bd21e6750be733e6370c5fcec11a9899c157b07f70d6e7f7a7692479bd78f`.
- 101 distinct paired semantic scenarios, 32 separately named ambiguity controls, 234 source-bundle placements, 225 distinct path/source/dependency bundles. Pairs are explicit semantic contrasts, not renamed copies. The nine reused bundles are retained and are not credited as unique inputs.
- Prompt metrics and known scanner scope were visible. The source expectations were not a blinded real-source census.
- Each placement was parsed and scanned in an independent virtual project and isolated mode, with explicitly admitted sibling source bytes only. No fixture was imported or executed.

The native assay records exact target selector, independently AST-enumerated call interval, operation/family/role expectations, lexical proof, parser coverage and every observed raw fact. An input with a forbidden target may still contain an unrelated valid operation elsewhere. A semantic contrast marked negative may itself be a different legitimate operation; it must not be dismissed as a false observation. No full-negative or complete-source census is implied.

## First look and assay correction

First look: 230/234 isolated and 227/234 project placement assertions. The author initially used codepoint display columns and a CR/LF split; frozen precision-v2 coordinates count UTF-16 code units with one-based columns and LF-only line advancement. Correcting the assay, not the scanner, removed two false coordinate failures on one astral-containing source across two modes. Every native raw fact in all 468 mode receipts remained exactly equal after excluding the assay's coordinate flag and timing.

Post: 231/234 isolated and 228/234 project placements passed all tracked assertions; coordinate checks passed all 468. Positive exact operation/role/family: 88/89 isolated and 97/101 project. All 88 prohibited target anchors and all 13 legitimate semantic contrasts passed per mode. All 32 ambiguity controls per mode withheld authenticated and runtime claims. Native source authority remains narrower than source syntax: two direct source observations lack supported lexical proof, three project forwarding scenarios are unsupported, and one parenthesized callee has a disputed punctuation interval. Production remains unchanged. The native suite exits 1 in both phases because these discrepancies are preserved; no passing native suite is claimed.

Independent evaluator tests: 585/585 first and initial post, then 587/587 after the preregistered authority/provider clarification and 591/591 after conflicting-origin rejection, including 468 case/mode report tests and 123 additional controls. The two A1 controls verify that an identical lexical qualification with conflicting provider does not match authority, while source operation remains independently matched. Four A2 controls reject same-side conflicting provider or qualification at one exact site in both modes; the original single wrong-provider prediction remains an ordinary unmatched claim. Contract matching is checked against independently chosen exact source-span/selector expectations and all actual native observations. These tests verify identity, one-use assignment, partition arithmetic, undefined ratios, no authenticated/runtime upgrade, mode-specific coverage, input shuffle, and rejection of 36 malformed/contradictory records. They do not establish full precision of the native detector. Challenge contract legacy totals are all-zero sentinels, not a synthetic frozen scorer or reported metric.

## Historical nested negative illustration

The original authored negative control (opaque ID JP-046N) still produces a genuine outer cryptographic source operation. It contains a nested unrelated call:

```text
outer operation [39,81)  : [====selector====(..........nested..........)]
nested target   [62,80)  :                 [.............]
```

Exact receipt endpoints, rather than the schematic, are authoritative. The historical whole-interval negative assay must fail when the ranges overlap. The target-anchor negative passes because the outer selector is outside the nested target. Both results are retained in both modes; the original expectation is not rewritten.

## Replay

From the scoped source root, using the native local Node and Python, a fresh sibling output directory for each invocation:

```sh
python -I -B scripts/jsbench-challenge-author.py ../recreated-plan.json
node scripts/jsbench-challenge-native.mjs . scripts/jsbench-challenge-plan.json ../challenge-first first
node scripts/jsbench-challenge-native.mjs . scripts/jsbench-challenge-plan.json ../challenge-post post
python -I -B scripts/jsbench-challenge-contract.py --root . --plan scripts/jsbench-challenge-plan.json --native ../challenge-first/detail-jsbench-challenge-native.jsonl --out ../challenge-contract-first --phase first
python -I -B scripts/jsbench-challenge-contract.py --root . --plan scripts/jsbench-challenge-plan.json --native ../challenge-post/detail-jsbench-challenge-native.jsonl --out ../challenge-contract-post --phase post
```

The two native commands exit 1 with the listed preserved differences; each independent contract command exits 0. Native timing and receipt file digests containing timings may differ; raw fact identities, selectors, operation spans, decisions and endpoint results are the deterministic comparison surface. No synthetic result is combined with V2/V3 or the approved development accuracy denominator. No published artifacts or live source inputs are used.

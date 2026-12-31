# Phase 11 installed development integration

Parent 5aa18d5. The offline review package reconstructed as 93b9f782355f4cf61c8ea853aed39d9b9b947a0fbc97307af6fe16ec45c662c6. This integration retains the development branch's optional CommonJS guard and uses the Phase 11 internal syntax-tree handoff. The ordinary annotation API does not expose the tree. The graph binder owns each parsed tree for one invocation only.

## What changed in testing

- Run the current TypeScript binding contract with `node --import tsx scripts/test-phase7-bindflow-matrix.mjs --overloads implemented --factory closed`. The closed, single-return factory requires the exact provider. The unknown factory and foreign provider remain negative. The old unsupported-factory expectations remain reproducible by omitting the factory option.
- Run `node --import tsx scripts/test-phase8-skeptic-audit.mjs . --closed-capture` to require the exact digest for a captured immutable value and withhold it after mutation, escape or getter access. Without the option the historical generic-digest expectation remains visible.
- Run `node scripts/test-phase11-regression.mjs` to compare the two full development matrices against their installed parent. This pins the inputs and expectations, rejects new partials and checks every unresolved observation against the previous result. Any changed unresolved observation requires review. A transition to a full pass is allowed. The raw flow runner still exits 2 with 111 passes and 49 partials. Library results remain 167 passes and 25 partials. These are regression comparisons only.

## Installed observations

| Check | Outcome |
| --- | --- |
| Development source | 111 ordinary and 74 scaled runs accepted. 106 complete, 79 incomplete. No exact sites gained or lost. |
| Original generated positives | 630/640 |
| Later generated positives | 424/512, up from 288. No adverse errors in 512 controls. |
| Separate project context positives | 72/280. No adverse errors in 744 controls. |
| Boundary review and adversary | 29/32 and 17/21. Three ordinary lexical claims on incomplete facades need review. Optional inventory withheld them. Four positive misses remain. |
| Compatibility and privacy | 49/49 and 20/20 |
| Binding and captured constants | 480/480 and 83/83 under current contracts |
| Focused, depth and security | 33/33, 31/31 and 6/6 |
| ConfigProof | Regression comparison passed. The raw challenge still has 72 misses. |

All three generated challenge commands exited 1. The offline reserved first look of 0/64 remains failed. The replays above use exposed development examples. No increase in real-world recall or overall precision is inferred. Independent human review remains pending.
## Release evidence

The installed Windows release run passed 171/172 with no skips. Only lint failed, on an unreferenced, divergent duplicate scanner in scripts/recovery-javascript.mjs. The duplicate was excluded. The canonical src/lib implementation was unchanged, and the full ESLint command passed on the final staging tree. The original receipt remains a failed run with a separate successful lint retry. No check was disabled. The production build, browser tests and typecheck passed in the full run.

The CI workflow runs the current binding and closure contracts above, the project-context, factory and syntax-tree controls, and the full regression comparison. The development branch is not a release approval.

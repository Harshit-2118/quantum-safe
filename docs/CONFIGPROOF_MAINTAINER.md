# Maintainer decisions and review checklist

This is an opt-in source configuration inventory, not a release verdict. Use
[the CLI guide](CONFIGPROOF_CLI.md), [the pre-score contract](CONFIGPROOF_CONTRACT.md)
and [legacy replay](configproof-legacy-replay.md). Keep the former reports and
scorers unchanged. The independent human decision is pending.

## Design decisions

| Surface | Publishable meaning | Do not infer |
|---|---|---|
| Direct admitted public API | closed, lexical module request; recognized positional/field syntax | installed package, execution, safe configuration |
| Internal literal request | syntax and exact source relation where modeled | authentication, privileged binding resolution |
| Literal local JOSE policy | closed literal collection + structural consumer; declaration, read, mutation and defaults separate | downstream use actually executes, algorithm enabled, enforcement |
| Relative helper | request and visible membership syntax when independently linked | helper implementation or behavior absent from the admitted set |
| Option composition | order-sensitive bounded visible properties; unaffected siblings may remain | values of spreads, accessors, aliases or runtime settings |
| Dynamic source or unavailable parser | partial/unavailable status | negative observation, deployment-level assurance |
| Diagnostic endpoint | exact original reference identity + separate evidence match | language-wide accuracy or substitution for strict endpoint |

Privacy design: source digest and same-path opaque IDs support local replay but
can be used to correlate known source copies. Use restricted aggregate for
sharing, and never treat a digest or valid enrollment JSON as provenance.
The new output has no source slices, arbitrary option keys/values, credentials,
environment values, absolute paths, payloads or recommendation. CLI error is fixed
text. Old CLI compare rejects this new scope; no implicit report widening.

Decision log:
1. Two neutral-coordinate readers sealed source observations before the previous
   prediction ledger was examined. Source A/B original records are retained.
2. The new explicit sidecar was preregistered independently of scores. Old
   projection intentionally stays unavailable for configuration evidence.
3. First wave was field export only at already observed operation geometry;
   raw counts are not label gains. Second wave handled general structural policy
   syntax, then independent test findings were addressed. No score threshold was
   allowed to justify broad source inference.
4. Distinguish exact newly recognized geometry from additional explicit facts on
   a prior operation. A joint sidecar/projection match never changes V3 strict.
5. Conditional evaluation excludes disagreements over relation/category; every
   original 26 identity remains in the full count; unassessed extras remain visible.
6. Historical source observations, synthetic contrast results and installed
   dependency availability are separate. A passing integrity verifier only checks
   consistency, not whether source interpretations are true.

## Human review before merging

- Review source semantics and negative twins, especially local policy guard
  association, shadowing, escaped aliases, option evaluation order, coordinate
  selection, call/statement distinction, project graph limits and runtime claims.
- Inspect all changed product/schema/CLI paths; confirm default byte compatibility,
  exact input identities and complete first-look failures.
- Reproduce local/restricted CLI and invalid-manifest controls from a fresh root.
- Recount both split/mode matrices independently, inspect every matched and
  unmatched reference and avoid combining overlapping or mode denominators.
- Verify the original strict/depth reports and missing dependency boundaries on an
  installed stack; no approval from partial-stack results.
- Reconstruct from trusted input using original handoff tools, review exact patch,
  and rollback to the original source map. Never run scanned target code.

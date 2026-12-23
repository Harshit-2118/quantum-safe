# Opt-in static stdlib random-source inventory (v1)

Run the trusted worker with an explicitly approved local Python executable:

    python -I -S -B src/lib/python-random-inventory.py

Provide one JSON envelope on stdin; no filesystem or environment discovery and no source imports. Exact keys: version (integer 1), files (array of 1–64 records). Each record has input (unique integer 1–64), path (unique case-folded safe relative ASCII virtual .py path), source (UTF-8 text). Example inert fixture: {"version":1,"files":[{"input":1,"path":"fixture.py","source":"import secrets\nsecrets.token_hex()\n"}]}. Stdout is a single JSON object, version/status/files/facts. Exit 0 = complete for this narrow supported syntax, 2 = partial (unknown findings, unsupported dynamic context, syntax failure, or bounded analysis), 1 = rejected input with no findings. The manager must treat malformed worker output, nonzero unknown exits and timeout as unavailable/partial, not negative coverage.

Every fact contains input, line and column (1-based original call start, column in UTF-16 units), family random-source, provider (secrets, os, or unknown), role (token-bytes, token-hex, token-urlsafe, random-bytes, unknown), state (resolved, unresolved), a closed reason, and conditional boolean. Resolved means exact static imported provider binding only; no execution, returned bytes, randomness quality, key use, entropy, deployment, policy, or security-strength claims. No source values, arguments, arbitrary identifiers, virtual paths, or exception snippets in output. Facts deterministic by input and source order. Do not combine this sidecar with existing primitive/score findings or infer positive coverage by counting unresolved lookalikes. Optional integration only; no main Python, report/schema, CLI default, readiness score or legacy identity changes.

## Covered and intentionally bounded

- Exact import secrets / import os namespace imports (including import aliases), and direct from imports and aliases.
- secrets.token_bytes, secrets.token_hex, secrets.token_urlsafe, os.urandom; name-only role recognition, no argument parsing or output-size claims.
- Module and ordinary function scopes with direct imports; lexical assignments/parameters, named rebindings, unknown order, conditional imports, wildcard imports, shadowing, dynamic lookup, global/nonlocal mutation, escapes, local virtual module collision and provider mutation are unresolved.
- Unsupported class/lambda/comprehension/default/decorator semantics are not promoted. Provider object escape in these contexts can conservatively taint later calls. This can create safe abstentions.
- File-local static authority only; no inter-file flow, real import search, package metadata, cross-file execution order, runtime monkeypatch modeling, or proof that a declared function is invoked. Local collisions conservatively rejected even if real runtime would pick standard module.
- Bounds: 2 MiB input JSON, 1 MiB total source, 256 KiB per source, 64 files, 50,000 AST nodes per file, depth 100, 4,096 facts across all files. Parse/budget failures remain partial, with unrelated valid files retained.

## Regression and first/final status

From this trusted checkout: python -I -S -B scripts/test-depth-random-inventory.py and python -I -S -B scripts/test-depth-random-boundaries.py. Frozen 22-case plan ran first against pre-sidecar baseline (explicit unsupported/unavailable, 22 skips); final native CPython AST replay passed all 22. Supplemental boundary controls passed 21/21. First run not a zero-recall baseline. No real application source executed or imported. Additive candidate, not an installed provider runtime verification or benchmark result.

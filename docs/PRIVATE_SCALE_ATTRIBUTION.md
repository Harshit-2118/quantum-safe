# Finding a protected source location in a scaled scan

Use the installed local CLI on a trusted checkout. The example uses a project with JavaScript or TypeScript sources.

```sh
npm run scan -- ./app --scale-project --format json
npm run scan -- ./app --scale-project --lookup-private-site <replace-with-one-qs1-id>
```

Replace the placeholder including its angle brackets with one exact metadata-only finding ID. If you used an explicit Python interpreter, exclusions or a file-size limit, repeat those options. Run the second command directly in a trusted interactive terminal with no CI, redirection, exports, report formatting, redaction, summary or live probing. Use a terminal without recording or screen sharing. The selected ID may remain in shell history.

The lookup runs the scanner again. A successful response displays exactly one current, quoted relative filename and position. It requires one metadata-only match, unambiguous source membership, a complete scan and a parsed, graph-analyzed file. A fallback, missing worker, excluded site, partial analysis or unknown ID can prevent disclosure. The command never infers a path from an anonymized file number. The public inventory and scale summary continue to withhold the mapping.

**What this establishes.** The position belongs to the current scan. A metadata ID can survive edits. It cannot verify that a historical site has unchanged source, approve a review, establish which caller executed, or prove runtime protection. Keep the checkout unchanged during analysis. Do not turn a private lookup into a stored crosswalk or join it to a public benchmark.

## Source inventory

The optional source inventory also recognizes integer class defaults used directly or through simple parameter fallbacks in resolved Python hashlib.scrypt calls. Supported powers of two are syntactic expressions with a literal exponent from 0 through 62. Results describe configuration declarations only. They carry source-only evidence and effective-setting-unresolved uncertainty. They do not assert the actual work factor, strength or deployment status. Calls with unrecognized bindings, opaque unpacking, ambiguous overrides or unsupported branching may have no declaration records.

## Regression commands

Run from a scoped development checkout with the installed scanner dependencies.

```sh
python -I -B scripts/test-scrypt-defaults.py
python -I -B scripts/test-scale-site-privacy.py
```

The second test uses an isolated synthetic project. The interactive portion uses a POSIX pseudo-terminal outside CI. On Windows verify a complete protected scaled project manually in a local terminal, then try an unknown ID, a duplicate scale flag, CI mode and an incomplete project. Each negative must refuse disclosure. Never use a real user's private project as a test fixture.

On the previously exposed development cohort, four Django scrypt declarations account for the change from 126 to 130 exact source-inventory matches among 258 evaluable sites in each mode. These are the same four sites observed twice. The full eligible population is 315. The comparison measures site geometry, operation and family. It does not measure independent precision or establish provider equivalence. The static inventory and ordinary scanner are separate commands.

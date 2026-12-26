# Phase 1 security and privacy boundaries

This is the standalone remediation of audit S1–S4 at development commit
`6955bb00b67d116829df9af0ea74b5af279246e6`. It is not an accuracy, evaluation,
or cryptographic detection feature project. No new source semantics, scores,
labels, evidence tiers, or default CLI policy are intended. JSBench and ConfigProof
are separate workstreams and are not included.

## Threat model and source-level audit

| Boundary | Baseline source / caller | Ownership and original assumption | Concern and required behavior |
|---|---|---|---|
| S1 | `src/app/page.tsx` browser scan → `src/app/api/route.ts` lines 26–54 and 139–176 → scanner, syntax, TLS helpers | Untrusted multipart boundary, filenames, fields and actual bytes; deployment infrastructure may buffer before app | Bound the actual body before the multipart parser, reject malformed/ambiguous requests; preserve valid small scans, bound in-flight work and release only when work finishes. No raw exceptions or partial response from a rejected input. |
| S2 | Page selects catalog entry; dialog → `src/app/api/ai-analyst/route.ts` lines 28–31, 80–94, 107–165 → offline analyst or configured provider | Browser is untrusted, even if normal client constructs canonical data; deployment administrators own configured origins and credentials | Old caller-controlled strings and consent were not authorization. Require versioned catalog ID, derive server-controlled fields, default-deny provider, bound approved mockable transport, no source or paths in prompts. |
| S3 | `scripts/cli.ts` lines 903–916 and sibling report serializers | CLI receives local paths, some reports replace and other evidence outputs are create-only; process must prove temporary path ownership | Predicted temp name and unconditional cleanup could remove a path not created by this process. Preserve prior bytes and never unlink an unowned path, including collisions and error paths. |
| S4 | Same writers and stdout | Reports/actions/reviews/snapshots can contain sensitive material, operator controls output directory and redirection | Set private permissions from first open, preserve stricter existing modes, no global umask change. POSIX permissions are not Windows ACL evidence. |

The baseline source-level finding does not establish a deployed exploit or
incident. Baseline controls use inert fixtures, mocked transports and an injected
filesystem model for the unsafe pre-fix writer. Never reproduce the old cleanup
against another process's file. The benchmark holdout and freeze are wholly
outside this project.

## Trust assumptions

- An HTTP client can lie about length, identity, consent or content type. A
  reverse proxy may enforce additional limits but is not trusted as the only
  admission mechanism. Application admission limits apply to consumed wire-body
  bytes; platform buffering, HTTP decompression, scheduler behavior and parser
  overhead are separate from the application cap.
- In-memory admission and quotas are per process/instance. They are not a
  distributed rate limiter, account system, or guaranteed wall-clock CPU
  interrupt. A shared operator must install authenticated server identity and
  distributed controls before enabling external analysis. No browser permission
  token or provider secret is an acceptable substitute.
- A user-chosen local output directory must be private and under trusted
  operator control. Node path-based filesystem APIs do not establish an
  adversarial directory capability on all platforms. Concurrent independent
  legitimate writers must be safe; a directory controlled by another principal
  may defeat pathname checks. Atomic visibility and durability are different
  guarantees, and a set of multiple artifacts is not itself transactional.
- Report contents are not automatically safe to disclose because their
  permissions are private. Redaction remains explicit, raw stdout goes to the
  invoking process, and shell-created redirection targets/use of shared
  directories are the operator's responsibility. Windows ACLs require actual
  Windows validation; POSIX mode checks do not prove them.

## Review and rollout

Human review is required before shared hosting or distribution for sensitive
use. Review the threat assumptions, every changed route/writer and every
nonpassing or partial receipt. Re-run the original handoff verification and
scoped tests in a disposable reconstructed checkout. Confirm deployment limits
and identity controls on the actual intended platform without using real source
or credentials during development.

This file is a threat-model overview; the returned REVIEW, REPLAY and LIMITS
documents contain actual measured outcomes, changed contract details, operational
configuration decisions and residual risks. Security evidence is not a security
score or a claim of independent human certification.

## Admission and migration quick reference

- Scan route accepts browser-style multipart POST only (one optional pasted
  text and static-TLS flag, repeated file parts). Shared admission limits:
  2 MiB per file, 4 MiB total file bytes, 256 KiB pasted UTF-8, 32 files;
  bounded wire body including a 64 KiB framing allowance and a 50,000
  aggregate logical-line cap. TLS-opt-in JS/TS files have tighter 256 KiB
  individual and 1 MiB aggregate source-only limits. A body or structural
  analysis-budget rejection is whole-request 413; malformed request 400;
  busy per-instance capacity 503; internal unavailable 500. Small valid
  ordinary and static TLS requests retain the report semantics. Parser
  disagreement or unsupported malformed framing is refused rather than
  silently truncating/reinterpreting a file. The native multipart parser
  can reject some uncommon delimiter-like payloads; this is an availability
  limitation, not permission to alter source bytes.
- Analyst clients send exactly a version 1 JSON object with `catalogId`
  (canonical rule name) and `action` (`offline` or `provider`). Do not
  send historical free-form fields, match text, paths, line numbers,
  adjacent code, caller identity or recommendation strings. Default
  public endpoint is local-only, and server identity integration is
  still required for any external authorization. Existing old clients
  must migrate; there is no unsafe compatibility toggle.
- Private output locations should be canonical existing directories under
  the operator's control, not a symlinked or shared group/world-writable
  immediate parent. Use a separate private report folder for replacing
  text reports. Never select a project source/configuration or input
  evidence path as a report destination. Create-only evidence exports
  reject existing destination entries; replacing report output uses the
  atomic rename contract, not a delete-then-write fallback. On some
  filesystems hardlink-based atomic create-only publication is unavailable;
  the writer refuses instead of falling back to a partial direct write.
- After interruption, a private temporary artifact can remain (for
  example if the process cannot establish pathname ownership, cleanup
  fails, or the process dies). Review only artifacts known to belong to
  the interrupted operation in a private directory; never bulk-delete
  another writer's temporary files. A create-only output may already be
  fully published when cleanup itself fails; examine the complete output
  before retrying. Multiple output artifacts are published individually,
  not as a transaction.

See the analyst- and sibling-specific Phase 1 guides for the exact approved
provider configuration, trust boundary, sibling scope and negative controls.

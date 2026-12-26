# Phase 1 private CLI artifact publication (S3/S4)

The dependency-free shared writer is src/lib/private-atomic-writer.mjs. Normal
inventory reports replace, while action templates, review templates and Python
runtime snapshot outputs are create-only. Comparison reports, optional source
inventory and staging report serialization also use create-only publication.
None of these changes alters scanner analysis or schemas.

## Safe destination and compatibility

Use a **canonical, owner-controlled private output directory outside the
scanned project**. On POSIX the immediate parent must be owned by the effective
user and not group/other writable. All ancestors must be real directories, not
symlinks (on macOS resolve the actual private parent instead of a symlinked
/tmp). The writer rejects existing symbolic links and nonregular destination
files. Shared, group-writable directories that formerly accepted a report now
fail closed; use a private directory. A 0755 owner-controlled parent is
accepted, but 0700 is recommended to hide directory contents and names.
Inherited ACLs and ancillary filesystem features are not verified by mode bits.

Explicit report/review/action/snapshot path collisions are rejected, including
hardlink aliases and conservatively equivalent NFC/lowercase path keys. Explicit
CA files and path-like interpreter/OpenSSL arguments are also guarded without
PATH probing. Existing arbitrary files inside the scanned project, even
excluded text/configuration files, may not be used as replacement report
destinations. The narrow exception is a non-manifest .json file accepted by
the current actual inventory or restricted report schema/integrity contract;
the read is explicitly selected, no-follow, regular, bounded to 16 MiB and
rechecked before artifact publication. A local inventory's project identity
must match the current project root. Restricted report schema validation
does not authenticate prior source provenance. Existing in-project text
reports cannot be reliably distinguished from source text, so choose a new
destination or an external private report folder to replace text reports.
An external replacing output that aliases a supported source, configuration,
manifest or lockfile seen in the already-authorized project walk is refused.
No additional enumeration is done: excluded, unvisited and inaccessible files
are outside this identity check. This is a deliberate safety tightening.
A new destination in the project still receives the existing report exclusion
semantics. Output selection by an authorized user is not a guarantee that
external arbitrary files are safe to replace; select a dedicated report path.

## Publication and failure behavior

The writer exclusively obtains a random 128-bit temporary basename in the
same directory (at most eight justified EEXIST collisions). A requested mode
0600 or narrower is applied on the first open, not by a later broad chmod.
Known restrictive previous POSIX owner permission bits are never widened
(the requested and final observed mode may be narrower because of umask).
Only an exclusively opened and identified regular inode is owned. The handle
writes complete bytes, verifies size/identity/link count, then closes before
publication. Replace uses a single rename, never an unlink fallback; create-only
uses a hard link which atomically fails if the final name already exists, with
no check-then-unconditional-overwrite fallback. A filesystem without
the required operation fails closed.

Error messages preserve the primary stage and finite system code without raw
paths or source. Cleanup is limited to a still-identified owned pathname; a
failed exclusive acquisition cannot authorize deletion. After successful rename,
the previous temporary pathname is never unlinked. If an identity cannot be
established or the path/parent was replaced, leave the uncertain artifact
rather than delete an unrelated file. A failed close gets one best-effort retry
on the retained handle. If a complete create-only output was linked before a
cleanup failure, the output is already published; verify it and make an
explicit operator decision before retrying, never overwrite it automatically.

Atomic visibility is **not crash durability**; no file/directory fsync
guarantee is made. Unexpected process termination may leave a private temporary
orphan. Inspect known temporary artifacts in the private output directory
manually; do not indiscriminately delete names matching a prefix. Multiple
template/snapshot/report outputs in one CLI call are individually atomic, not
a group transaction. Earlier create-only outputs can remain after a later
output fails. Use new destinations on retry or consciously inspect/remove
only files you authorized.

Portable Node directory APIs cannot combine identity checks and path operations
into one atomic CAS against a hostile hierarchy. The parent and ancestors,
permissions/ACL administration, and cooperating writers must be trusted.
Known parent/temporary replacement and tightening of observed destination mode
are refused or narrowed, but an adversarial rename/chmod after the final
identity/mode check may race publication. Concurrent trusted writers targeting
the same report can atomically replace one another (last complete winner), not
merge reports; create-only concurrent writers have at most one winner. On
filesystems with unreliable inode identity, refuse rather than guess.

Stdout remains an explicit local export; redirection permissions, shell pipe
consumers and terminal visibility are the operator's responsibility. Restricted
report write diagnostics suppress path disclosure; ordinary local output
retains intended successful destination diagnostics.

## Reproduce scoped controls

From the candidate, with the verified optional local parser/validator kit in
an isolated directory and explicit absolute Python:

    node scripts/test-phase1-writer-core.mjs
    node scripts/test-phase1-writer-permissions.mjs
    node scripts/test-phase1-writer-cli.mjs /absolute/runtime /absolute/python3

The CLI test loader uses real Node native TypeScript stripping and the kit's
real Ajv/TypeScript, not installed tsx/Next. It supplies the scanner's two
known CommonJS-style dirname bindings as actual ESM module directories.
It runs the ordinary CLI on inert temporary projects, and the runtime snapshot
is from a disposable offline empty-package venv. No targets, provider endpoints,
migrations or real sensitive files are used.

Windows: POSIX mode bits do not establish confidentiality. On an authorized
native Windows Node host choose a disposable scratch directory (not a user
project) and run:

    node scripts/test-phase1-writer-windows.mjs C:\\approved-disposable-scratch

The harness creates and replaces only its synthetic file, measures read-only
Get-Acl summaries without sharing raw owner or group identifiers, and removes
its own temporary directory. It does not change ACLs. Broad or other non-owner
read allows, unavailable ACL evidence, inherited policy or uncertain effective
permissions remain review limitations. Use a private Windows directory with
administrator-reviewed ACLs. A successful case does not establish other
hosts' ACL behavior.

### Windows verification
A native test of creation and replacement in an owner-only temporary directory observed a single inherited owner rule, complete bytes and no remaining temporary entries. A normal shared scratch directory inherited five additional read allows in the same environment. Use a private parent directory. The writer cannot guarantee confidentiality in a shared Windows directory.

The reviewed CLI SHA-256 changed from 3bcf62165d49eb56333f577336f7bbf38c83a59741e9bfdcd3b2b3c0c1e5dfbe to 849745728783e6e5a9bd2fd256e42c3aa0017c65c904e924a0fb41e50aca6913. The original PQ byte comparison remains historical. The current pin requires help and the 130-file spill and isolation test.

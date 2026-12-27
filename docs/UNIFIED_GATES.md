# Unified regression entrypoint

Run from a scoped development checkout with the installed dependencies and existing release/depth toolchains. Use a fresh, private output path outside the source tree.

    python -I -B scripts/test-unified-gates.py
    npm run verify:unified -- --out ../verification

On Windows, set QS_PRIVATE_SCRATCH to an existing private absolute scratch directory for the native ACL test. Use the Windows PowerShell system modules for Get-Acl. The suite does not edit ACLs. On POSIX the native private-mode suite runs instead. Neither system proves behavior on the other.

The default runs the security, pinned JSProof, depth and installed release lanes. Use --lane focused, security, depth or release only for diagnostics. A single lane is insufficient for release. Treat partial progress without summary.json as interrupted. A missing tool, skipped nested suite, timeout or nonzero child blocks the combined run. Inspect progress.jsonl, the failing log and the two nested JSON receipts. Keep raw logs private.

Before changing the focused plan review the suite list, arguments, expected count and normalized SHA-256 in run-unified-gates.py together. New scope must not displace previous tests. Run the orchestrator tests after changes. This command verifies engineering regressions only. Separate development accuracy and independent human review remain necessary.
### ConfigProof development lane
Set QS_PRE_CONFIG_ROOT to an installed scoped checkout of a450358 (or the identical pre-ConfigProof Phase 1 source inventory). The CLI compares actual output against this baseline. The development lane retains the raw challenge exit and lists missed IDs. It rejects any new miss, negative, ambiguity, coordinate or privacy failure. A successful regression check does not mean every development positive matched.

# Security reporting

Report vulnerabilities privately through GitHub private vulnerability reporting.

[Report a vulnerability](https://github.com/Harshit-2118/quantum-safe/security/advisories/new)

Include the affected version or commit, platform, tool versions, impact, and a
minimal sanitized reproduction. Use temporary certificates and exclude credentials,
private keys, proprietary source, and personal location data. Ask for an appropriate
transfer method before sending sensitive evidence.

If GitHub reporting is unavailable, open a public issue requesting a private
contact channel without vulnerability details. Public issues are visible to everyone.

The current release line is 0.1.x. This early project has no guaranteed response
or support window. Maintainers should acknowledge reports, assess impact, reproduce
the behavior in controlled staging, prepare regression coverage, and coordinate
disclosure with the reporter.

Relevant reports include secret exposure, unintended network requests, arbitrary
execution, false certificate-validation success, forged verification status, and
unsafe migration or rollback. Obtain authorization before probing systems.

Source scans run locally by default. Explicit runtime collection starts the selected
interpreter. Explicit TLS probes contact the specified endpoints. Reports can contain
paths, endpoints, package versions, and reviewer identities. Review before sharing.

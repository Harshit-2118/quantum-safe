# QuantumSafe demonstration

Install using docs/INSTALLATION.md. Use a project you are authorized to inspect.

1. Run npm run scan with the project path and JSON output.
2. Inspect coverage, source evidence, Python declarations, and unknown runtime fields.
3. Export review records, record a justified decision, and repeat the scan.
4. Probe only explicit authorized HTTPS origins with the correct CA bundle.
5. Run the OpenSSL 3.5 staging recipe and inspect its before, after, and rollback stages.

The full recipe is in docs/recipes/openssl35-hybrid.md. Use its intentional failure
exercise to demonstrate recovery. Each report states the environment and verification
scope. A source match and a PQC mention each need context review.

The offline analyst provides review guidance. Optional provider analysis shares code
context with the configured endpoint only when explicitly selected.

Rule authorship and reference policy are documented in docs/CONTENT_PROVENANCE.md.
The former bundled logo and demo PDF have been removed from the current tree.

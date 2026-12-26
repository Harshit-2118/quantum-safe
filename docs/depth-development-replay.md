# Reproducing the development depth checks

Use a scoped development copy with the installed Node dependencies, Python 3.11+, a compatible JDK and a trusted Go toolchain on PATH. The Windows verification used JDK 22 and Go 1.27.5. No compiler is bundled. Set GOROOT only when needed for the selected Go installation. Use a fresh output directory outside the copy.

```sh
python -X utf8 -I -S -B scripts/run-depth-gates.py --phase all --output-dir ../depth-results
```

Inspect summary.json and sealed-depth-challenge.stdout. The development fixtures have been exposed to maintainers. Their checks are regression evidence only. The fixture hashes and original expected observations are unchanged.

- The bridge builds the scanner-owned Go parser offline in a temporary directory. Java runs each fixture separately so duplicate class names across independent examples cannot suppress other results. The Java adapter permits one recovery for a timeout or invalid response. A recovered result remains partial and records a restart reason. Missing compilers leave their lanes unavailable.
- The selected JSON digest profile uses a narrow AST grammar. The JavaScript TLS lane reads high-confidence client configuration from the source analyzer. Neither establishes live behavior.
- Raw source-only Go and Java observations retain their original evidence alongside the comparison vocabulary. Context describes lexical placement. A route-shaped callback or directive does not prove activation.
- Expected unknowns are non-assertion controls. They require analyzed inputs and zero definite findings. Their semantic state remains abstention. Never count them as true negatives. Report unsupported-input controls separately too.
- The release suite starts the Node TLS wrapper check directly with the installed tsx loader, disables its transformation cache and requires output. Its existing deadline and assertion failures remain enforced.
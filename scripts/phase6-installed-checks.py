"""Compact installed Phase 6 receipts. Any incomplete suite keeps a nonzero exit."""
from pathlib import Path
import hashlib
import json
import os
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SUITES = (
    "syntax binding-adjudicated binding-challenge binding-family-skeptic binding-final-skeptic "
    "binding-path-boundary binding-seams clean-seams configproof-reason-compatibility "
    "configproof-reason-skeptic family-adjudicated family-crossreview family-oracle "
    "optional scale-native web-origin web-receiver-crossreview"
).split()
NO_ROOT = {"syntax", "binding-challenge", "binding-adjudicated", "binding-path-boundary", "optional"}


def summarize(name, raw):
    if name == "syntax":
        if not raw.startswith(b"JS/TS syntax boundaries passed"):
            raise ValueError("missing syntax result")
        return {"status": "pass"}
    if name in ("scale-native", "configproof-reason-compatibility"):
        rows = [json.loads(line) for line in raw.splitlines()]
        if not rows or len(set(r["id"] for r in rows)) != len(rows):
            raise ValueError("empty or duplicate controls")
        return {"total": len(rows), "pass": sum(r["state"] == "pass" for r in rows)}
    doc = json.loads(raw)
    fields = {k: doc[k] for k in ("pass", "fail", "count", "total", "counts", "ordinary", "optional") if k in doc}
    if not fields:
        raise ValueError("missing counters")
    return fields


def main():
    node = shutil.which("node")
    loader = ROOT / "node_modules/tsx/dist/loader.mjs"
    if not node or not loader.is_file():
        raise SystemExit("Installed Node and tsx required")
    failed = False
    for name in SUITES:
        ext = "ts" if name == "syntax" else "mjs"
        path = ROOT / "scripts" / f"test-phase6-{name}.{ext}"
        args = [] if name in NO_ROOT else ["."]
        if name == "scale-native":
            args.append(sys.executable)
        try:
            proc = subprocess.run([node, "--import", "tsx", str(path), *args], cwd=ROOT,
                                  env={**os.environ, "TSX_DISABLE_CACHE": "1"},
                                  timeout=300, capture_output=True)
            counts = summarize(name, proc.stdout)
            row = dict(suite=name, exit=proc.returncode, counts=counts,
                       sha256=hashlib.sha256(proc.stdout).hexdigest())
            failed |= proc.returncode != 0
        except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, KeyError) as exc:
            row = dict(suite=name, error=type(exc).__name__)
            failed = True
        print(json.dumps(row, separators=(",", ":")), flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())

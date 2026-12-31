"""Standalone Phase 12 startup. Runs the pinned scanner, never the target files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import urllib.request
import zipfile

NAME = "QuantumSafe-Phase12-RealCompletion-XXL.zip"
URL = ("https://raw.githubusercontent.com/Harshit-2118/quantum-safe/"
       "88f1fd56ad26bf4d98478cd9b0ae10bff40398cd/docs/phase12/" + NAME)
DIGEST = "e5a1b5a4682e48aad4b169fef5de1e195947c535be4535001cf7357430303fa4"
TREE = "c168bbbeac2b80efe5cc5ce26b15adad4b269c5765cf23d7f793df8551a30d75"
SIZE = 10649402


def require(condition, message):
    if not condition:
        raise SystemExit("STOP: " + message)


def run(command, folder, env, timeout=180):
    result = subprocess.run(command, cwd=folder, env=env, timeout=timeout,
                            stdout=subprocess.PIPE, check=True)
    return result.stdout.decode("utf-8").strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory outside the checkout")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--zip", type=Path, help="existing trusted Phase 12 archive")
    source.add_argument("--download", action="store_true", help="fetch only the pinned public kit")
    args = parser.parse_args()
    require(sys.version_info >= (3, 11), "use Python 3.11 or newer")
    dest = args.destination.resolve()
    require(not dest.exists(), "choose a new destination; existing files are never replaced")
    node = shutil.which("node")
    require(node, "install Node.js 24 and put node on PATH")
    env = os.environ.copy()
    for name in list(env):
        if name.upper().startswith(("QS_", "NODE_", "PYTHON")):
            del env[name]
    version = run([node, "--version"], Path.cwd(), env)
    require(version.startswith("v24."), "use Node.js 24 for this pinned replay")
    if args.download:
        with urllib.request.urlopen(URL, timeout=90) as response:
            data = response.read(SIZE + 1)
    else:
        require(args.zip.stat().st_size == SIZE, "wrong archive size")
        data = args.zip.read_bytes()
    require(hashlib.sha256(data).hexdigest() == DIGEST, "archive integrity check failed")
    dest.mkdir()
    archive = dest / NAME
    archive.write_bytes(data)
    kit = dest / "kit"
    with zipfile.ZipFile(archive) as z:
        z.extractall(kit)
    check = [sys.executable, "-I", "-B", "tools/accuracy.py"]
    print(run(check + ["verify"], kit, env), flush=True)
    ref = dest / "p12-reference"
    with zipfile.ZipFile(kit / "development-reference.zip") as z:
        z.extractall(ref)
    for folder in ("p12-clean", "p12-work"):
        root = dest / folder
        run(check + ["init", str(root)], kit, env)
        with zipfile.ZipFile(ref / "parser-kit.zip") as z:
            z.extractall(root)
        require(run(check + ["tree", str(root)], kit, env) == TREE, "scanner copy mismatch")
        print(folder, TREE, flush=True)
    scanner = dest / "p12-clean"
    env["QS_PHASE1_SOURCE_ROOT"] = env["QS_PHASE1_RUNTIME"] = str(scanner)
    raw = run([node, "--disable-warning=MODULE_TYPELESS_PACKAGE_JSON", "--import",
               "./scripts/test-phase1-writer-loader.mjs", "scripts/cli.ts",
               "tests/kdf-development", "--python-syntax", sys.executable,
               "--format", "json"], scanner, env)
    result = json.loads(raw)
    summary = result["summary"]
    files = result["syntaxAnalysis"]["files"]
    require(summary["incomplete"] is False and summary["totalFilesScanned"] == 7
            and summary["totalFindings"] == 71 and len(files) == 7
            and all(row["status"] == "parsed" for row in files)
            and not result["coverage"]["errors"], "unexpected development smoke result")
    (dest / "smoke.json").write_text(raw + "\n", encoding="utf-8")
    print(version, "PASS: 7 parsed development files, 71 findings, complete.")
    print("Read", kit / "START.md", "and continue at Baseline and candidate.")


if __name__ == "__main__":
    main()

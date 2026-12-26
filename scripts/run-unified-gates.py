"""Run from a scoped development checkout. Receipts always go outside the source tree."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "scripts/jsproof-targeted-plan.json"
PIN = "8fe95f13a111057dd041ef13c672f77a5d8162d72db2406df2b6df8e0698b10f"
PY = [sys.executable, "-I", "-B"]
NODE = ["node", "--import", "tsx"]


def focused(plan, root=ROOT):
    args = {"ROOT": str(root), "PYTHON": sys.executable,
            "PY_WORKER": str(root / "src/lib/recovery-python.py")}
    commands = {}
    for row in plan:
        script = row["script"]
        if (not re.fullmatch(r"scripts/test-[a-z0-9-]+\.(py|mjs)", script)
                or script in commands or not (root / script).is_file()
                or (root / script).resolve().parent != root / "scripts"):
            raise ValueError("missing, duplicate or unsafe suite: " + script)
        prefix = PY if script.endswith(".py") else ["node"]
        if script.endswith("test-precision-python-coordinates.mjs"):
            prefix = NODE
        commands[script] = prefix + [script] + [args[x] for x in row.get("args", [])]
    if len(commands) != 33:
        raise ValueError("incomplete JSProof suite plan")
    return commands


def jobs(lane, out):
    if lane == "focused":
        data = PLAN.read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(data).hexdigest() != PIN:
            raise ValueError("review JSProof plan changes before updating the pin")
        return focused(json.loads(data))
    if lane == "security":
        items = ["upload", "analyst", "writer-core", "integration"]
        if os.name != "nt":
            items.append("writer-permissions")
        commands = {s: NODE + ["scripts/test-phase1-" + s + ".mjs"] for s in items}
        commands["web"] = NODE + ["scripts/test-web-scan-coverage.ts"]
        if os.name == "nt":
            commands["windows-acl"] = ["node", "scripts/test-phase1-writer-windows.mjs",
                                       os.environ.get("QS_PRIVATE_SCRATCH", "")]
        return commands
    if lane == "release":
        return {"installed": PY + ["-S", "scripts/run-release-gates.py",
                "--require-installed-stack", "--scoped-build", "--json", str(out / "installed.json")]}
    if lane == "depth":
        return {"depth": PY + ["-S", "scripts/run-depth-gates.py", "--phase", "all",
                                "--output-dir", str(out / "depth")]}
    return {"configproof": ["node", "scripts/test-configproof-development.mjs"]}


def verify_receipt(path, minimum):
    rows = json.loads(path.read_bytes())["results"]
    if len(rows) < minimum or len(set(r["id"] for r in rows)) != len(rows):
        raise ValueError("missing or duplicate gate results")
    if any(r["state"] != "pass" for r in rows):
        raise ValueError("nested gate incomplete")
    return len(rows)


def execute(cmd, log, timeout):
    try:
        with log.open("xb") as f:
            return subprocess.run(cmd, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                                  timeout=timeout, check=False).returncode
    except subprocess.TimeoutExpired:
        return 124
    except OSError:
        return 127


def main():
    parser = argparse.ArgumentParser()
    lanes = ["security", "focused", "depth", "release"]
    if (ROOT / "src/lib/configproof-analyzer.mjs").exists():
        lanes.append("configproof")
    parser.add_argument("--lane", choices=lanes + ["all"], default="all")
    parser.add_argument("--out", required=True, type=Path)
    opts = parser.parse_args()
    out = opts.out.resolve()
    if out == ROOT or ROOT in out.parents:
        parser.error("choose a new output directory outside the checkout")
    out.mkdir(parents=True, mode=0o700)
    os.environ["QS_PHASE1_PYTHON"] = sys.executable
    os.environ["QS_PHASE1_RUNTIME"] = str(ROOT)
    results = []
    for lane in lanes if opts.lane == "all" else [opts.lane]:
        for key, cmd in jobs(lane, out).items():
            log = out / (lane + "-" + Path(key).name + ".log")
            print("RUN", lane, key, flush=True)
            start = time.monotonic()
            code = execute(cmd, log, {"release": 10800, "depth": 3600}.get(lane, 900))
            row = dict(lane=lane, suite=key, exit=code, seconds=round(time.monotonic()-start, 2))
            if log.exists():
                row["sha256"] = hashlib.sha256(log.read_bytes()).hexdigest()
            if code == 0 and lane in ("depth", "release"):
                try:
                    path = out / ("installed.json" if lane == "release" else "depth/summary.json")
                    row["checks"] = verify_receipt(path, 172 if lane == "release" else 31)
                    if lane == "depth" and json.loads(path.read_bytes())["sameScopeBytes"] is not True:
                        raise ValueError("depth scope changed")
                except (OSError, KeyError, TypeError, ValueError):
                    row["exit"] = 1
                    row["invalidReceipt"] = True
            results.append(row)
            with (out / "progress.jsonl").open("a", encoding="utf8") as f:
                print(json.dumps(row), file=f)
    failures = [r["suite"] for r in results if r["exit"]]
    summary = dict(lane=opts.lane, count=len(results), failures=failures, results=results)
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf8")
    print(len(results), "suites, failures", failures)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())

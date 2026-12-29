"""Observe the installed mixed scanner and its Python children on Linux."""
import json
from pathlib import Path
import runpy
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
measure = runpy.run_path(str(root / "scripts/test-phase6-scale-measure.py"))


def main():
    if sys.platform != "linux":
        raise SystemExit("Linux /proc required")
    files = measure["workload"]("medium-mixed")
    with tempfile.TemporaryDirectory() as scratch:
        home = Path(scratch)
        fixture = home / "project"
        fixture.mkdir()
        measure["stage"](fixture, files)
        original = measure["fixture_check"](fixture, files)
        cmd = [measure["NODE"], "--import", "tsx", "scripts/cli.ts", str(fixture),
               "--format", "json", "--scale-project", "--scale-summary",
               "--python-syntax", sys.executable]
        totals = None
        seen = 0
        for _ in range(3):
            report, stats = measure["execute"](cmd, root, measure["environment"](root, home), 120)
            print(json.dumps({key: stats[key] for key in (
                "exit", "stop", "childTraversalVisible", "observedPythonChildren",
                "peakSampledObservableRssKiB", "peakSampledParentRssKiB", "kernelWait4MaxRssKiB")}))
            if stats["exit"] or stats["stop"] or not report or not stats["childTraversalVisible"]:
                raise RuntimeError("incomplete mixed scan or unavailable child traversal")
            measure["reduce"](report, "aggregate")
            if report["incomplete"] or report["totals"]["graphAnalyzed"] != len(files):
                raise RuntimeError("missing graph coverage")
            if totals is not None and totals != report["totals"]:
                raise RuntimeError("unequal repeated work")
            totals = report["totals"]
            if measure["fixture_check"](fixture, files) != original:
                raise RuntimeError("input mutation")
            seen += stats["observedPythonChildren"]
        if not seen:
            raise RuntimeError("no Python child observed")


if __name__ == "__main__":
    main()

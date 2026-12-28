"""Real CLI privacy checks. Uses a disposable synthetic project, never user source."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CLI = ["node", "--import", "tsx", "scripts/cli.ts"]
SECRET = "private-canary-8472"
NAME = "owner-only-file.js"


def invoke(*args):
    return subprocess.run([*CLI, *args], cwd=ROOT, capture_output=True,
                          stdin=subprocess.DEVNULL, timeout=90, check=False)


with tempfile.TemporaryDirectory() as temp:
    root = Path(temp) / "project"
    root.mkdir()
    for i in range(64):
        (root / f"source{i}.js").write_text("export const x=1;", encoding="utf8")
    (root / NAME).write_text("import crypto from 'node:crypto'; crypto.createHash('sha256'); // " + SECRET, encoding="utf8")
    args = [str(root), "--scale-project"]
    for mode in ([], ["--redact"], ["--scale-summary"]):
        scan = invoke(*args, "--format", "json", *mode)
        assert scan.returncode == 0
        assert all(v.encode() not in scan.stdout + scan.stderr for v in (NAME, SECRET, temp))
        report = json.loads(scan.stdout)
        if not mode:
            site, = [loc for item in report["inventory"] for loc in item["locations"]]
            assert site["evidenceScope"] == "metadata-only" and site["path"].startswith("file-")
            assert not report["provenance"]["sourceFiles"]
        if "--scale-summary" in mode:
            assert report["privacyWithheld"] and report["totals"]["graphAnalyzed"] == 65
            assert site["id"].encode() not in scan.stdout
    lookup = [*args, "--lookup-private-site", site["id"]]
    target = Path(temp) / "forbidden.json"
    for extra in ([], ["--output", str(target)], ["--scale-summary"], ["--format", "json"],
                  ["--lookup-private-site", site["id"]], ["--scale-project"], ["--redact"]):
        refused = invoke(*lookup, *extra)
        assert refused.returncode == 2 and not refused.stdout and not target.exists()
        assert refused.stderr.strip() == b"quantumsafe: Private scan or lookup refused or incomplete."
    # The positive test exercises a real terminal. Never patch process.isTTY.
    if os.name == "posix" and not any(k in os.environ for k in (
            "CI","GITHUB_ACTIONS","GITLAB_CI","TF_BUILD","BUILDKITE","TEAMCITY_VERSION","JENKINS_URL","CIRCLECI")):
        import pty
        import errno

        def terminal(argv, expected, ci=False):
            master, slave = pty.openpty()
            try:
                result = subprocess.run([*CLI, *argv], cwd=ROOT, stdin=slave, stdout=slave,
                                        stderr=slave, timeout=90, env=dict(os.environ, CI="1") if ci else None)
                assert result.returncode == expected
                os.close(slave)
                slave = None
                try:
                    return os.read(master, 4096).decode().strip()
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    return ""
            finally:
                os.close(master)
                if slave is not None:
                    os.close(slave)

        row = terminal(lookup, 0)
        assert row == f'Current protected site (relative to scan root): "{NAME}", line 1, column {site["column"]}'
        for invalid, ci in ((lookup, True), (lookup + ["--scale-project"], False),
                            (lookup[:-1] + ["file-0001"], False), (lookup[:-1] + ["qs1-" + "0"*64], False)):
            assert terminal(invalid, 2, ci) == "quantumsafe: Private scan or lookup refused or incomplete."
        (root / "bad.js").write_bytes(b"\xff")
        assert terminal(lookup, 2) == "quantumsafe: Private scan or lookup refused or incomplete."
        print("interactive terminal checks passed")
    else:
        print("POSIX interactive checks unavailable, run terminal checks separately")
    print("protected JSON, redaction, aggregate and redirected lookup checks passed")

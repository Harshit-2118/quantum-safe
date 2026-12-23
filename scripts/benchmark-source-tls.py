"""Cold subprocess comparison on Linux, only disposable inert source."""
import argparse
import json
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path
from subprocess import Popen

parser = argparse.ArgumentParser()
parser.add_argument("--files", type=int, default=12, choices=range(1, 33), metavar="1..32")
parser.add_argument("--pairs", type=int, default=5, choices=range(1, 11), metavar="1..10")
parser.add_argument("--command", default='["node","node_modules/tsx/dist/cli.mjs","scripts/cli.ts"]',
                    help="JSON argv array for the local CLI entrypoint")
options = parser.parse_args()
argv = json.loads(options.command)
if not sys.platform.startswith("linux") or not isinstance(argv, list) or not argv or not all(isinstance(x, str) for x in argv):
    parser.error("Linux wait4 and a JSON argv array are required")
# Scanned text is never imported or executed. Includes ordinary alias and
# mutation evidence plus neutral text to avoid timing an empty-file shortcut.
source = """import ssl
import requests
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
conn = ctx.wrap_socket(sock, server_hostname="fixture.invalid")
req = requests.Session()
req.get("https://fixture.invalid")
""" + "# synthetic benchmark padding, not executed\n" * 60
rows = []
with tempfile.TemporaryDirectory(prefix="qs-tls-bench-") as directory:
    root = Path(directory) / "source"
    root.mkdir()
    for index in range(options.files):
        (root / f"case{index:02}.py").write_text(source, encoding="utf-8")
    for pair in range(options.pairs):
        for opt_in in (False, True) if pair % 2 == 0 else (True, False):
            cmd = argv + [str(root), "--format", "json", "--python-syntax", sys.executable]
            if opt_in:
                cmd.append("--source-tls")
            start = time.monotonic()
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                with Popen(cmd, stdout=out, stderr=err) as child:
                    _, wait_status, usage = os.wait4(child.pid, 0)
                    child.returncode = os.waitstatus_to_exitcode(wait_status)
                wall = round((time.monotonic() - start) * 1000, 2)
                if child.returncode:
                    raise SystemExit(f"CLI benchmark returned {child.returncode}; no timing claim")
                out.seek(0)
                result = json.load(out)
                assert result["summary"]["totalFilesScanned"] == options.files
                assert ("sourceTls" in result) == opt_in
                if opt_in:
                    assert len(result["sourceTls"]["observations"]) == options.files * 4
                rows.append({"pair":pair+1,"optIn":opt_in,"wallMs":wall,"wait4MaxRssKiB":usage.ru_maxrss})
summary = {}
for opt_in in (False, True):
    summary["optIn" if opt_in else "default"] = {
        key:statistics.median(row[key] for row in rows if row["optIn"] == opt_in)
        for key in ("wallMs", "wait4MaxRssKiB")
    }
print(json.dumps({"files":options.files,"bytesPerFile":len(source.encode()), "pairs":options.pairs,
                  "samples":rows,"medians":summary},indent=2))

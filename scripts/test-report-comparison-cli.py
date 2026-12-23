"""Inert local scanner→report→comparison checks; no fixture modules are executed."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CANARY = "PrivateComparisonCanary"

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", default='["node","node_modules/tsx/dist/cli.mjs"]')
    a = parser.parse_args()
    runner = json.loads(a.runner)
    if not isinstance(runner, list) or not runner or not all(isinstance(t, str) and t for t in runner):
        parser.error("expected explicit argv prefix")

    def run(script, *args, expected=0):
        proc = subprocess.run(runner + ["scripts/" + script, *map(str,args)], cwd=ROOT,
                              capture_output=True, timeout=45, encoding="utf-8")
        assert proc.returncode == expected, (proc.returncode, proc.stderr[:1000])
        return proc

    with tempfile.TemporaryDirectory(prefix="qs-comparison-") as tmp:
        base = Path(tmp)
        source = base / "inside"
        source.mkdir()
        fixture = source / (CANARY + ".py")
        before, after, red_a, red_b = [base / (key + ".json") for key in ("before","after","red-a","red-b")]
        reviews = base / "reviews.json"
        def scan(dest, *args, expected=0):
            result = run("cli.ts", source, "--format", "json", *args, expected=expected)
            dest.write_text(result.stdout, encoding="utf-8")
            return json.loads(result.stdout)

        def compare(a, b, *args, expected=0):
            result = run("compare-reports.ts", a, b, *args, expected=expected)
            assert CANARY not in result.stdout + result.stderr
            return result.stdout

        fixture.write_bytes(b"import hashlib\r\nhashlib.md5(payload)\r\n")
        scan(before,"--export-reviews",reviews)
        store = json.loads(reviews.read_text(encoding="utf-8"))
        md5 = store["records"][0]
        md5.update(decision="dismissed",reviewer=CANARY,reason=CANARY,reviewedAt="2026-01-01T00:00:00Z")
        reviews.write_text(json.dumps(store),encoding="utf-8")
        active=scan(before,"--reviews",reviews)
        rows=[row for item in active["inventory"] for row in item["locations"]]
        assert any(x["review"]["decisionApplied"] is True for x in rows)
        scan(red_a,"--redact","--reviews",reviews)
        fixture.write_bytes(b"import hashlib\r\npass\r\n")
        scan(after)
        scan(red_b,"--redact")
        observed=json.loads(compare(before,after))
        assert observed["counts"]["noLongerObserved"]==2 and observed["observationDelta"]==-2, observed
        assert "fixed" in compare(before,after,"--text")
        restricted=json.loads(compare(red_a,red_b))
        assert restricted["mode"]=="aggregate" and restricted["counts"]["noLongerObserved"]==0
        assert not compare(before,red_b,expected=2)
        written=base / "comparison.json"
        assert compare(before,after,"--output",written)==""
        assert json.loads(written.read_text(encoding="utf-8"))==observed
        assert not compare(before,after,"--output",written,expected=2)
        assert json.loads(written.read_text(encoding="utf-8"))==observed
        assert not list(base.glob(".qs-compare-*"))

        fixture.write_text("import hashlib\nhashlib.md5(payload)\n",encoding="utf-8")
        scan(before,"--python-syntax",sys.executable)
        scan(after,"--python-syntax","/missing-"+CANARY,expected=2)
        lost=json.loads(compare(before,after))
        assert lost["mode"]=="aggregate" and lost["counts"]["noLongerObserved"]==0 and "coverage-lost" in lost["reasons"]

        fixture.write_text("from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
                           "AESGCM(b'PrivateComparisonCanaryA').encrypt(nonce,body,None)\n",encoding="utf-8")
        metadata=base / "metadata.json"
        scan(before,"--python-syntax",sys.executable,"--export-reviews",metadata)
        meta_store=json.loads(metadata.read_text(encoding="utf-8"))
        for record in meta_store["records"]:
            record.update(decision="dismissed",reviewer=CANARY,reason=CANARY,reviewedAt="2026-01-01T00:00:00Z")
        metadata.write_text(json.dumps(meta_store),encoding="utf-8")
        fixture.write_text(fixture.read_text(encoding="utf-8").replace(CANARY+"A", CANARY+"B"),encoding="utf-8")
        current=scan(after,"--python-syntax",sys.executable,"--reviews",metadata)
        rows=[row for item in current["inventory"] for row in item["locations"]]
        assert rows and all(row["review"]["decisionApplied"] is False for row in rows)
        assert any(row["review"]["status"]=="metadata-match" for row in rows)
        same=json.loads(compare(before,after))
        assert same["mode"]=="aggregate" and "opaque-metadata-identity" in same["reasons"], same
        assert same["counts"]["metadataMatch"]==0 and same["counts"]["metadataChanged"]==0, same

        malformed=base / (CANARY + ".json")
        for data in (b"\xff", b'{"inventory":[],"inventory":[]}', b'{"inventory":[]}', b" " * (8*1024*1024+1)):
            malformed.write_bytes(data)
            assert not compare(before,malformed,expected=2)

    print("Actual scanner and comparator: source review, restricted profile, lost parser, private review, malformed input, and atomic output controls passed.")

if __name__ == "__main__":
    main()

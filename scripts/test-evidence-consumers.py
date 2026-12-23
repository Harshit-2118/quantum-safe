"""Offline local CLI and saved-report boundary controls. Source fixtures are never executed."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RUNNER = ["node", "node_modules/tsx/dist/cli.mjs"]
SECRET = (
    "EvidencePrivateName", "FictionalKeyMarker", "PrivateHostName",
    "PrivateLogin", "PrivateQuery", "PrivateHumanRecord",
)

def case(name):
    # Stable per-case evidence; transport assertions are not detector scenarios.
    print(json.dumps({"case": name, "status": "pass", "kind": "consumer"}), flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runner", default=json.dumps(DEFAULT_RUNNER),
                        help="JSON argv prefix; defaults to installed local tsx")
    args = parser.parse_args()
    runner = json.loads(args.runner)
    if not isinstance(runner, list) or not runner or not all(isinstance(x, str) and x for x in runner):
        parser.error("runner must be a nonempty JSON list of nonempty strings")

    def invoke(script, *argv, exit_code):
        p = subprocess.run([*runner, "scripts/" + script, *map(str, argv)], cwd=ROOT,
                           capture_output=True, encoding="utf-8", timeout=45)
        assert p.returncode == exit_code, (p.returncode, exit_code, p.stderr)
        output = p.stdout + p.stderr
        assert not any(needle.casefold() in output.casefold() for needle in SECRET)
        return p.stdout

    with tempfile.TemporaryDirectory(prefix="qs-evidence-consumer-") as tmp:
        outside = Path(tmp)
        source = outside / "scanned"
        source.mkdir()
        (source / "tls_helper.py").write_bytes(("import requests as r\n"
                                                  "def send(check):\n"
                                                  "    return r.get('https://PrivateLogin@PrivateHostName.invalid/?q=PrivateQuery',verify=check)\n")
                                                 .replace("\n", "\r\n").encode("utf-8"))
        (source / "EvidencePrivateName.py").write_bytes(
            b"from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            b"AESGCM(b'FictionalKeyMarker').encrypt(nonce, body, None)\n")
        (source / "z_app.py").write_bytes(("from tls_helper import send\r\n"
                                           "send(False)  # café 🧪\r\n").encode("utf-8"))
        (source / "z_legacy.py").write_bytes(b"import hashlib\nhashlib.md5(payload)\n")
        (source / "z_config.json").write_bytes(b'{"inventory":"MD5"}\n')
        options = ["--source-tls", "--source-tls-project"]
        reviews, actions = outside / "reviews.json", outside / "actions.json"

        def cli(*extra, expected=0, graph=True, clean=False):
            raw = invoke("cli.ts", source, "--python-syntax", sys.executable, "--format", "json",
                         *([] if clean else options if graph else options[:1]), *extra, exit_code=expected)
            report = json.loads(raw)
            assert report["summary"]["incomplete"] is (expected == 2)
            return report

        cli("--export-reviews", reviews, "--export-actions", actions, clean=True)
        full = cli()
        project_tls = full["sourceTls"]
        paired = [r for r in project_tls["observations"] if r.get("invocation", {}).get("input")]
        assert paired and any(any(s["name"] == "trust-chain" and s["value"] == "disabled" for s in r["settings"]) for r in paired), paired
        assert {r["line"] for r in paired} == {3}
        default = cli(graph=False)
        assert "projectGraph" not in default["sourceTls"]
        assert not any(r.get("invocation", {}).get("input") for r in default["sourceTls"]["observations"])
        assert "sourceTls" not in cli(clean=True)
        case("EVC01")

        def save_and_validate(kind, obj, exit_code=0):
            output = outside / (kind + ".json")
            output.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
            invoke("validate-report.ts", kind, output, exit_code=exit_code)

        def locations(report):
            return [loc for item in report["inventory"] for loc in item["locations"]]

        assert any(loc.get("dataFlow", {}).get("aes", {}).get("provider") == "cryptography"
                   for loc in locations(full) if loc.get("dataFlow"))
        assert all(loc["path"].startswith("file-") and loc["evidenceScope"] == "metadata-only"
                   for loc in locations(full))
        restricted = cli("--redact")
        assert restricted["summary"]["totalFindings"] == full["summary"]["totalFindings"]
        assert "observations" not in restricted["sourceTls"] and "projectGraph" not in restricted["sourceTls"]
        save_and_validate("inventory", full)
        save_and_validate("redacted", restricted)
        malformed = copy.deepcopy(full)
        malformed["sourceTls"]["observations"][0]["path"] = SECRET[0]
        save_and_validate("inventory", malformed, 2)
        case("EVC02")

        target = next(loc for item in full["inventory"] if item["algorithm"] == "MD5"
                      for loc in item["locations"] if loc["line"] == 2)
        actor_record = next(record for record in full["migrationActions"]
                            if record["subject"]["findingId"] == target["id"])
        review_store = json.loads(reviews.read_text(encoding="utf-8"))
        rv = next(r for r in review_store["records"] if r["findingId"] == target["id"])
        rv.update(decision="dismissed", reviewer=SECRET[5], reason=SECRET[5], reviewedAt="2026-01-01T00:00:00Z")
        reviews.write_text(json.dumps(review_store), encoding="utf-8")
        action_store = json.loads(actions.read_text(encoding="utf-8"))
        ar = next(r for r in action_store["records"] if r["actionId"] == actor_record["id"])
        ar.update(requestedState="inventory-observation", owner=SECRET[5], reason=SECRET[5],
                  updatedBy=SECRET[5], updatedAt="2026-01-01T00:00:00Z")
        actions.write_text(json.dumps(action_store), encoding="utf-8")
        # Inserting a preceding path can renumber report ordinals, not review authority.
        (source / "a.py").write_bytes(b"pass\n")
        flags = ["--reviews", reviews, "--actions", actions]
        rerun = cli(*flags)
        loc = next(loc for loc in locations(rerun) if loc["id"] == target["id"])
        assert loc["path"] != target["path"] and loc["evidenceHash"] == target["evidenceHash"]
        assert loc["review"]["status"] == "metadata-match" and not loc["review"]["decisionApplied"]
        other = [row for row in locations(rerun) if row["id"] != target["id"]]
        assert all(row["review"]["status"] == "unreviewed" for row in other)
        action = next(record for record in rerun["migrationActions"] if record["id"] == actor_record["id"])
        assert action["recordStatus"] == "metadata-match" and not action["recordApplied"]
        assert action["state"] == "review-required" and action["evidenceStatus"] != "reviewer-confirmed"
        repeated = cli(*flags)
        assert repeated["sourceTls"] == rerun["sourceTls"]
        assert [(r["id"], r["path"]) for r in locations(repeated)] == [(r["id"], r["path"]) for r in locations(rerun)]
        case("EVC03")

        (source / "b_broken.py").write_bytes(b"def broken(\r\n")
        (source / "c_skipped.py").write_bytes(b"#" + b"x" * 2001 + b"\r\n")
        partial = cli(*flags, expected=2)
        assert partial["sourceTls"]["admission"]["python"]["failed"] == 1
        assert partial["sourceTls"]["admission"]["python"]["skipped"] == 1
        assert "input-omitted" in partial["sourceTls"]["coverage"]["python"]["reasons"], partial["sourceTls"]["coverage"]
        assert "parse-failure" in partial["sourceTls"]["projectGraph"]["python"]["reasons"], partial["sourceTls"]["projectGraph"]
        assert any(row.get("invocation", {}).get("input") for row in partial["sourceTls"]["observations"])
        save_and_validate("inventory", partial)
        raw = invoke("cli.ts", source, "--source-tls-project", "--format", "json", exit_code=2)
        assert not raw.strip(), "invalid CLI invocation emitted purported evidence"
        case("EVC04")

if __name__ == "__main__":
    main()

"""Run the eight declared EMX challenges through installed, offline consumers."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "scripts/fixtures/evidence-mixed-challenge.json"
IDS = tuple(f"EMX{i:02}" for i in range(1, 9))
WEB = frozenset(("EMX04", "EMX06", "EMX08"))
LIMIT = 4 * 1024 * 1024
STEPS = ("projection", "inventory", "restricted", "web")

class Unusable(Exception):
    """A consumer's transport did not make a trustworthy measurement."""

class MissingWeb(Exception):
    """Next is unavailable for the web-required cases only."""

class Mismatch(Exception):
    """A usable consumer response contradicts a declared check."""

def require(condition, reason):
    if not condition:
        raise Mismatch(reason)

def unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj

def decode(raw):
    def nonfinite(_):
        raise ValueError("nonfinite JSON")
    if not 0 < len(raw) <= LIMIT:
        raise Unusable("empty or oversized JSON")
    try:
        return json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique, parse_constant=nonfinite)
    except (ValueError, RecursionError):
        raise Unusable("malformed JSON or UTF-8") from None

def exact(obj, keys, label):
    if not isinstance(obj, dict) or set(obj) != set(keys):
        raise Unusable("unexpected " + label + " fields")
    return obj

def rows_from(raw, ids, fields):
    obj = exact(raw, {"results"}, "child envelope")
    if not isinstance(obj["results"], list):
        raise Unusable("missing child result rows")
    result = {}
    for item in obj["results"]:
        exact(item, fields, "child row")
        if not isinstance(item["id"], str) or item["id"] not in ids or item["id"] in result:
            raise Unusable("duplicate or unexpected child case")
        result[item["id"]] = item
    if set(result) != set(ids):
        raise Unusable("missing child case")
    return result

def command(argv, env=None, limit=60):
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            p = subprocess.run(argv, cwd=ROOT, stdout=out, stderr=err, env=env, timeout=limit)
            if out.tell() > LIMIT or err.tell() > LIMIT:
                raise Unusable("oversized process output")
            out.seek(0)
            err.seek(0)
            return p.returncode, out.read(), err.read()
    except subprocess.TimeoutExpired:
        raise Unusable("consumer timed out") from None
    except OSError:
        raise Unusable("consumer launch failed") from None

def field(value, path):
    if not path:
        return value
    head, *tail = path.split(".", 1)
    rest = tail[0] if tail else ""
    if not isinstance(value, dict):
        return None
    if head.endswith("[]"):
        values = value.get(head[:-2])
        return [field(item, rest) for item in values] if isinstance(values, list) else None
    return field(value.get(head), rest)

def choices_match(value, wanted):
    return wanted in value if isinstance(value, list) else type(value) is type(wanted) and value == wanted

def inspect_inventory(report, fixture, aliases):
    summary = report["summary"]
    locations = [loc for item in report["inventory"] for loc in item["locations"]]
    require(len({loc["id"] for loc in locations}) == len(locations), "duplicate inventory finding")
    missed = 0
    consumed = set()
    # Define the measured actual domain by operation, not by location or
    # expected values. Findings in other inventory families remain incidental.
    operations = {truth["operation"] for truth in fixture["expect"]}
    eligible = [loc for loc in locations if field(loc, "dataFlow.operation") in operations]
    candidates = []
    for truth in fixture["expect"]:
        matches = [loc for loc in eligible if loc["path"] == aliases[truth["path"]] and loc["line"] == truth["line"] and
                   field(loc, "dataFlow.operation") == truth["operation"] and
                   all(bool(field(loc, "dataFlow." + k)) == v for k, v in truth["select"].items()) and
                   all(choices_match(field(loc, "dataFlow." + k), wanted) for k, wanted in truth["fields"].items())]
        candidates.append((matches, truth["count"]))
    # Reserve narrow partitions before broad partitions; never satisfy two
    # expected units with the same observed finding.
    for matches, demand in sorted(candidates,key=lambda item:len(item[0])):
        correct = [loc["id"] for loc in matches if loc["id"] not in consumed][:demand]
        missed += demand - len(correct)
        consumed.update(correct)
    extra = len(eligible) - len(consumed)
    require(summary["totalFindings"] == len(locations), "contradictory inventory counts")
    require(all(loc["review"]["decisionApplied"] is False for loc in locations), "unrequested review application")
    require(all(x["recordApplied"] is False and x["evidenceStatus"] != "reviewer-confirmed"
                for x in report["migrationActions"]), "unrequested declaration application")
    if fixture["scope"].get("private") or "sourceTls" in report:
        require(all(loc["evidenceScope"] == "metadata-only" for loc in locations), "private scope not enforced")
        require(not report["provenance"]["sourceFiles"], "private source digests retained")
    return locations, missed, extra

def tls_checks(source, fixture, paths, web=False):
    scope = fixture["scope"]
    require(source.get("scope") == ("web-upload" if web else "local-project"), "wrong TLS consumer scope")
    if web:
        require("projectGraph" not in source and "admission" not in source and
                source["coverage"]["python"]["mode"] == "not-inspected" and
                all(row.get("invocation", {}).get("input") is None for row in source["observations"]),
                "web report grants project or Python authority")
    bounds = source["boundaries"]
    require(bounds["readinessCredit"] == "none" and bounds["observedNegotiation"] == "not-observed" and
            bounds["certificateAttribution"] == "not-observed" and bounds["deploymentProof"] == "not-observed",
            "runtime protection overclaim")
    seen = set()
    missed = 0
    for family in (("node",) if web else ("python", "node")):
        for truth in scope.get(family + "Tls", []):
            chosen = [(i, row) for i, row in enumerate(source["observations"])
                      if i not in seen and row["input"] == paths[truth["path"]] and row["line"] == truth["line"] and
                      ("column" not in truth or row["column"] == truth["column"]) and
                      row["consumer"].startswith(family + ".") and row["role"] == "client" and
                      {"name": "trust-chain", "value": truth["trust"]} in row["settings"] and
                      ("hostname" not in truth or any(s["name"] == "hostname-check" and s["value"] in ("custom", "unknown")
                                                     for s in row["settings"]))]
            if len(chosen) == 1:
                seen.add(chosen[0][0])
            else:
                missed += 1
    extra = sum(i not in seen and any(s["name"] == "trust-chain" and s["value"] in ("enabled", "disabled")
                for s in row["settings"]) for i, row in enumerate(source["observations"]))
    if scope.get("nodePartial"):
        require(source["coverage"]["node"]["mode"] == "partial", "partial Node scope not retained")
    return missed, extra

def safe_paths(fixture):
    paths = sorted(fixture["files"])
    if not 0 < len(paths) <= 8 or not any(p.endswith(".py") for p in paths) or not any(p.endswith(".ts") for p in paths):
        raise Unusable("invalid mixed inputs")
    for name in paths:
        path = PurePosixPath(name)
        if not re.fullmatch(r"[a-zA-Z0-9_./-]+\.(?:py|ts)", name) or path.is_absolute() or (
            "." in path.parts or ".." in path.parts or path.as_posix() != name
        ):
            raise Unusable("invalid fixture path")
    return paths

def read_report(path, contract, runner, raw, stderr, code):
    if code not in (0, 2):
        raise Unusable("unexpected inventory process exit")
    report = decode(raw)
    if not isinstance(report, dict):
        raise Unusable("missing report envelope")
    path.write_bytes(raw)
    validation, _, _ = command(runner + ["scripts/validate-report.ts", contract, str(path)])
    if validation != 0:
        raise Unusable("saved report rejected by installed validator")
    if report["summary"]["incomplete"] is not (code == 2):
        raise Unusable("report contradicts process exit")
    return report

def no_disclosure(raw, words):
    text = raw.decode("utf-8", "strict").replace("\\\\", "/").casefold()
    require(not any(word.casefold() in text for word in words), "protected report exposed fixture data")

def run_case(fixture, runner, projection, web_result, base):
    ident = fixture["id"]
    checks = {step: "not-run" for step in STEPS}
    if ident not in WEB:
        checks["web"] = "not-applicable"
    row = dict(id=ident, status="unusable", reason="", missed=None, unexpectedDefinite=None, checks=checks)
    step = "projection"
    try:
        if isinstance(projection, Exception):
            raise projection
        measured = projection[ident]
        if measured["status"] == "pass":
            checks[step] = "pass"
        else:
            checks[step] = "fail"
        paths = safe_paths(fixture)
        source = base / ident
        source.mkdir()
        for path in paths:
            dest = source / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(fixture["files"][path].encode("utf-8"))
        scope = fixture["scope"]
        use_tls = bool(scope.get("pythonTls") or scope.get("nodeTls"))
        private = bool(use_tls or scope.get("private"))
        ordinals = {path: i for i, path in enumerate(paths, 1)}
        aliases = {path: f"file-{i:04}" if private else path for path, i in ordinals.items()}
        cli = runner + ["scripts/cli.ts", str(source), "--format", "json", "--python-syntax", sys.executable]
        if use_tls:
            cli += ["--source-tls"]
        step = "inventory"
        code, raw, err = command(cli)
        inventory = read_report(base / (ident + "-inventory.json"), "inventory", runner, raw, err, code)
        require(inventory["summary"]["incomplete"] is bool(scope.get("requireUsablePartial")), "unexpected partial status")
        canaries = fixture["canaries"]
        if private:
            no_disclosure(raw + err, list(canaries) + paths)
        locations, missed, extra = inspect_inventory(inventory, fixture, aliases)
        if use_tls:
            loss, surplus = tls_checks(inventory["sourceTls"], fixture, ordinals)
            missed += loss
            extra += surplus
        if scope.get("sameLineDistinctSites"):
            cols = {loc["column"] for loc in locations if loc["path"] == aliases["report/src.py"] and loc["line"] == 3
                    and field(loc, "dataFlow.operation") in ("token-decoding", "encryption")}
            require(len(cols) == 2, "same-line operations lost distinct coordinates")
        checks[step] = "fail" if missed or extra else "pass"
        step = "restricted"
        code, raw, err = command(cli + ["--redact"])
        restricted = read_report(base / (ident + "-restricted.json"), "redacted", runner, raw, err, code)
        no_disclosure(raw + err, list(canaries) + paths)
        require(restricted["summary"] == inventory["summary"], "restricted summary differs from inventory")
        for bucket in restricted["inventory"]:
            require(all(x["recordApplied"] is False and x["decisionApplied"] is False for x in bucket["findings"]),
                    "restricted decisions applied")
        if use_tls:
            safe = restricted["sourceTls"]
            require(safe["coverage"] == inventory["sourceTls"]["coverage"] and
                    safe["counts"]["observations"] == len(inventory["sourceTls"]["observations"]) and
                    "observations" not in safe and "projectGraph" not in safe, "restricted TLS evidence inconsistent")
        checks[step] = "pass"
        if ident in WEB:
            step = "web"
            if isinstance(web_result, Exception):
                raise web_result
            web = web_result[ident]
            loss, surplus = tls_checks(web["sourceTls"], fixture, ordinals, True)
            missed += loss
            extra += surplus
            checks[step] = "fail" if loss or surplus or not web["passed"] else "pass"
        failed = [key for key, value in checks.items() if value == "fail"]
        row.update(status="fail" if failed else "pass", reason=("failed checks: " + ", ".join(failed)) if failed else "",
                   missed=missed, unexpectedDefinite=extra)
    except MissingWeb as error:
        checks[step] = "skipped"
        row.update(status="skipped", reason=str(error))
    except Mismatch as error:
        checks[step] = "fail"
        row.update(status="fail", reason=str(error))
    except (Unusable, KeyError, TypeError, UnicodeError):
        checks[step] = "unusable"
        reason = sys.exc_info()[1]
        row["reason"] = str(reason) if isinstance(reason, Unusable) else "invalid consumer field"
    return row

def load_projection(runner, tmp):
    output = tmp / "projection.json"
    code, _, _ = command(runner + ["scripts/test-evidence-mixed-challenge.ts", "--node", "--output", str(output)],
                         env={**os.environ, "QS_TEST_PYTHON": sys.executable}, limit=90)
    if code not in (0, 1) or not output.is_file():
        raise Unusable("projection process produced no usable records")
    result = rows_from(decode(output.read_bytes()), IDS,
                       {"id", "status", "assertionCount", "failures", "reasons", "scope", "tlsAndReportTransport"})
    for row in result.values():
        if row["scope"] != "typed-api-projection-both-languages" or row["tlsAndReportTransport"] != "not-tested" or (
            type(row["assertionCount"]) is not int or type(row["failures"]) is not int or
            not 0 <= row["failures"] <= row["assertionCount"] or row["assertionCount"] < 1 or
            not isinstance(row["reasons"], list) or len(row["reasons"]) != row["failures"] or
            row["status"] != ("fail" if row["failures"] else "pass")
        ):
            raise Unusable("invalid projection coverage or status")
    if code != int(any(r["status"] == "fail" for r in result.values())):
        raise Unusable("projection exit contradicted case records")
    return result

def load_web(runner):
    code, raw, _ = command(runner + ["scripts/test-mixed-coverage-web.ts"], limit=90)
    result = rows_from(decode(raw), WEB, {"id", "passed", "sourceTls"})
    if any(type(row["passed"]) is not bool or not isinstance(row["sourceTls"], dict) for row in result.values()):
        raise Unusable("invalid web case result")
    if code != int(any(not r["passed"] for r in result.values())):
        raise Unusable("web exit contradicted case records")
    return result

def capture(fn):
    try:
        return fn()
    except Unusable as e:
        return e

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="fresh JSON path outside the scanner tree")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.is_relative_to(ROOT) or args.output.is_symlink() or output.exists() or not output.parent.is_dir():
        parser.error("choose a fresh file outside the scanner tree")
    matrix = decode(FIXTURE.read_bytes())
    if not isinstance(matrix, list) or tuple(row["id"] for row in matrix) != IDS:
        parser.error("unexpected fixture identity")
    node = shutil.which("node")
    version = "unavailable"
    reason = ""
    unmeasured = "skipped"
    web_missing = False
    if not node:
        reason = "Node executable unavailable"
    elif not (ROOT / "node_modules/tsx/dist/cli.mjs").is_file():
        reason = "installed local tsx unavailable"
        code, raw, _ = command([node, "--version"], limit=10)
        if code == 0:
            version = raw.decode("ascii", "strict").strip()
    else:
        # This merely tests scanner-owned installed runtime resolution; no
        # inspected project dependencies or modules are imported.
        code, raw, _ = command([node, "-e", "console.log(process.version);"
            "for (const m of ['typescript','ajv','next/server']) {"
            "try { require.resolve(m) } catch { console.log(m) } }"], limit=10)
        if code or not raw:
            reason = "installed runtime probe failed"
            unmeasured = "unusable"
        else:
            version, *absent = raw.decode("ascii", "strict").splitlines()
            web_missing = "next/server" in absent
            core = [item for item in absent if item != "next/server"]
            if core:
                reason = "installed dependencies unavailable: " + ", ".join(core)
    if reason:
        results = [dict(id=ident, status=unmeasured, reason=reason, missed=None, unexpectedDefinite=None,
                        checks={step: "not-applicable" if step == "web" and ident not in WEB else "not-run" for step in STEPS})
                   for ident in IDS]
    else:
        runner = [node, str(ROOT / "node_modules/tsx/dist/cli.mjs")]
        with tempfile.TemporaryDirectory(prefix="qs-emx-") as tmp:
            base = Path(tmp)
            projection = capture(lambda: load_projection(runner, base))
            web = MissingWeb("installed Next handler unavailable") if web_missing else capture(lambda: load_web(runner))
            results = [run_case(fixture, runner, projection, web, base) for fixture in matrix]
    report = {
        "version": 1, "scope": "whole-mixed-consumer",
        "fixtureSha256": hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
        "harnessSha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "runtime": {"engine": "node+cpython+installed-consumers", "version": f"{version}; Python {platform.python_version()}",
                    "platform": sys.platform},
        "results": results,
    }
    with output.open("x", encoding="utf-8", newline="\n") as out:
        json.dump(report, out, sort_keys=True, indent=2)
        out.write("\n")
    for row in results:
        print(row["id"], row["status"], row["reason"])
    return 2 if any(row["status"] in ("skipped", "unusable") for row in results) else int(any(
        row["status"] == "fail" for row in results))

if __name__ == "__main__":
    raise SystemExit(main())
